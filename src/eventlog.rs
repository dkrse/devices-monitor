//! Append-only event log written to a plain `.log` file.
//! Line format: `dd-mm-yyyy HH:MM:SS [KIND] message`

use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

const MAX_BYTES: u64 = 10 * 1024 * 1024; // rotate to <file>.1 above 10 MB
pub const TAIL_BYTES: u64 = 2 * 1024 * 1024; // the log view reads at most the last 2 MB

/// Read the last `max` bytes of a file, starting at a line boundary.
pub fn read_tail(path: &std::path::Path, max: u64) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else { return String::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = Vec::with_capacity((len - start) as usize);
    let _ = f.read_to_end(&mut buf);
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if start > 0 {
        // drop the (probably partial) first line
        text = match text.find('\n') {
            Some(i) => text[i + 1..].to_string(),
            None => String::new(),
        };
    }
    text
}

pub struct EventLog {
    path: PathBuf,
    lock: Mutex<()>,
}

impl EventLog {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        EventLog { path, lock: Mutex::new(()) }
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub fn write(&self, kind: &str, msg: &str) {
        let _g = self.lock.lock().unwrap();
        if std::fs::metadata(&self.path).map(|m| m.len() > MAX_BYTES).unwrap_or(false) {
            let mut old = self.path.clone().into_os_string();
            old.push(".1");
            let _ = std::fs::rename(&self.path, old);
        }
        let ts = chrono::Local::now().format("%d-%m-%Y %H:%M:%S");
        // keep one event per line
        let msg = msg.replace(['\n', '\r'], " ");
        let line = format!("{ts} [{kind}] {msg}\n");
        match std::fs::OpenOptions::new().create(true).append(true).open(&self.path) {
            Ok(mut f) => {
                let _ = f.write_all(line.as_bytes());
            }
            Err(e) => tracing::error!("event log {}: {e}", self.path.display()),
        }
        tracing::info!("event [{kind}] {msg}");
    }

    /// The whole current log file (for backups).
    pub fn read_all(&self) -> String {
        let _g = self.lock.lock().unwrap();
        std::fs::read_to_string(&self.path).unwrap_or_default()
    }

    /// Merge lines from a backup: lines already present are skipped, the result is sorted by time
    /// (lines with the same time keep their order). Returns the number of added lines.
    pub fn merge(&self, text: &str) -> usize {
        let _g = self.lock.lock().unwrap();
        let cur = std::fs::read_to_string(&self.path).unwrap_or_default();
        let have: std::collections::HashSet<&str> = cur.lines().collect();
        let mut add: Vec<&str> = vec![];
        let mut seen = std::collections::HashSet::new();
        for l in text.lines() {
            if parse_line(l).is_some() && !have.contains(l) && seen.insert(l) {
                add.push(l);
            }
        }
        if add.is_empty() {
            return 0;
        }
        let key = |l: &str| parse_line(l).and_then(|(ts, _, _)| chrono::NaiveDateTime::parse_from_str(&ts, "%d-%m-%Y %H:%M:%S").ok());
        let mut all: Vec<&str> = cur.lines().filter(|l| !l.is_empty()).chain(add.iter().copied()).collect();
        all.sort_by_key(|l| key(l));
        let mut out = all.join("\n");
        out.push('\n');
        let tmp = self.path.with_extension("merge.tmp");
        if std::fs::write(&tmp, out).and_then(|_| std::fs::rename(&tmp, &self.path)).is_err() {
            tracing::error!("event log merge failed: {}", self.path.display());
            return 0;
        }
        add.len()
    }

    /// Newest first, optionally filtered by kind and/or text.
    /// Only the last `TAIL_BYTES` of the file are read and no lock is held (the file is append-only),
    /// so reading never blocks the scanner from writing events.
    pub fn read(&self, limit: usize, kind: Option<&str>, q: Option<&str>) -> Vec<Value> {
        let mut text = read_tail(&self.path, TAIL_BYTES);
        if (text.len() as u64) < TAIL_BYTES {
            // just after a rotation the current file is small: also show the end of the previous one
            let mut old = self.path.clone().into_os_string();
            old.push(".1");
            let prev = read_tail(std::path::Path::new(&old), TAIL_BYTES - text.len() as u64);
            if !prev.is_empty() {
                text = prev + &text;
            }
        }
        let q = q.map(|s| s.to_lowercase()).filter(|s| !s.is_empty());
        text.lines()
            .rev()
            .filter_map(parse_line)
            .filter(|(_, k, _)| kind.map_or(true, |want| want.is_empty() || k == want))
            .filter(|(_, _, m)| q.as_ref().map_or(true, |q| m.to_lowercase().contains(q)))
            .take(limit)
            .map(|(ts, k, m)| json!({"ts": ts, "kind": k, "msg": m}))
            .collect()
    }
}

pub fn parse_line(line: &str) -> Option<(String, String, String)> {
    // "dd-mm-yyyy HH:MM:SS [KIND] msg"
    if line.len() < 22 || !line.is_char_boundary(19) {
        return None;
    }
    let (ts, rest) = line.split_at(19);
    let rest = rest.strip_prefix(" [")?;
    let end = rest.find("] ")?;
    Some((ts.to_string(), rest[..end].to_string(), rest[end + 2..].to_string()))
}
