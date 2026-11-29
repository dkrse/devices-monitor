//! Full backup as a ZIP archive: configuration + history + user accounts + event log.
//!
//! Files in the archive:
//! - `manifest.json`     – app, format, version, time, history period, row counts
//! - `config.json`       – names, notes, flags, networks, settings, wake schedules (same as the JSON backup)
//! - `users.json`        – user names with password hashes (Argon2)
//! - `presence.csv`      – device_key,start,end
//! - `ping_results.csv`  – device_key,ts,rtt_ms (empty = no answer)
//! - `ip_history.csv`    – device_key,ip,ts
//! - `scans.csv`         – network_cidr,ts,online_count,duration_ms
//! - `events.log`        – event log lines of the period

use super::*;
use futures_util::TryStreamExt;
use std::io::{Read, Write};
use std::fmt::Write as _;

pub(crate) const ARCHIVE_FORMAT: i64 = 2;
/// limits when reading an uploaded archive (zip bomb protection)
const MAX_ENTRY_BYTES: u64 = 512 * 1024 * 1024;

fn ts(t: &DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

fn parse_ts(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s.trim()).ok().map(|d| d.with_timezone(&Utc))
}

/// Start of the history period; None = everything.
pub(crate) fn history_from(days: i64, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    (days > 0).then(|| now - chrono::Duration::days(days))
}

/// Build the archive. `history_days` = 0 includes the whole history.
pub(crate) async fn build_archive(st: &AppState, history_days: i64) -> Result<Vec<u8>, String> {
    let e = |e: sqlx::Error| e.to_string();
    let db = &st.db;
    let now = Utc::now();
    let from = history_from(history_days, now);
    // everything newer than this; "all" = since the epoch
    let since = from.unwrap_or(DateTime::<Utc>::UNIX_EPOCH);

    let config = backup_json(db).await.map_err(e)?;
    let users: Vec<(String, String)> = sqlx::query_as("SELECT username, password_hash FROM users ORDER BY id").fetch_all(db).await.map_err(e)?;

    // rows are streamed straight into the CSV text (no intermediate Vec of a year of history)
    let mut presence = String::from("device_key,start,end\n");
    let mut n_presence = 0;
    let mut rows = sqlx::query_as::<_, (String, DateTime<Utc>, DateTime<Utc>)>(
        "SELECT d.device_key, p.start_ts, p.end_ts FROM presence p JOIN devices d ON d.id=p.device_id WHERE p.end_ts >= $1 ORDER BY p.start_ts, p.id",
    )
    .bind(since)
    .fetch(db);
    while let Some((k, a, b)) = rows.try_next().await.map_err(e)? {
        let _ = writeln!(presence, "{k},{},{}", ts(&a), ts(&b));
        n_presence += 1;
    }
    drop(rows);

    let mut ping = String::from("device_key,ts,rtt_ms\n");
    let mut n_ping = 0;
    let mut rows = sqlx::query_as::<_, (String, DateTime<Utc>, Option<f64>)>(
        "SELECT d.device_key, r.ts, r.rtt_ms FROM ping_results r JOIN devices d ON d.id=r.device_id WHERE r.ts >= $1 ORDER BY r.ts, r.id",
    )
    .bind(since)
    .fetch(db);
    while let Some((k, t, rtt)) = rows.try_next().await.map_err(e)? {
        let _ = writeln!(ping, "{k},{},{}", ts(&t), rtt.map(|r| r.to_string()).unwrap_or_default());
        n_ping += 1;
    }
    drop(rows);

    // IP history: the period plus the IP each device had at its start
    let mut ips = String::from("device_key,ip,ts\n");
    let rows: Vec<(String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT d.device_key, h.ip, h.ts FROM ip_history h JOIN devices d ON d.id=h.device_id
         WHERE h.ts >= $1 OR h.id = (SELECT max(x.id) FROM ip_history x WHERE x.device_id=h.device_id AND x.ts < $1)
         ORDER BY h.ts, h.id",
    )
    .bind(since)
    .fetch_all(db)
    .await
    .map_err(e)?;
    let n_ips = rows.len();
    for (k, ip, t) in &rows {
        ips.push_str(&format!("{k},{ip},{}\n", ts(t)));
    }

    let mut scans = String::from("network_cidr,ts,online_count,duration_ms\n");
    let mut n_scans = 0;
    let mut rows = sqlx::query_as::<_, (String, DateTime<Utc>, i32, i32)>(
        "SELECT n.cidr, s.ts, s.online_count, s.duration_ms FROM scans s JOIN networks n ON n.id=s.network_id WHERE s.ts >= $1 ORDER BY s.ts, s.id",
    )
    .bind(since)
    .fetch(db);
    while let Some((c, t, o, d)) = rows.try_next().await.map_err(e)? {
        let _ = writeln!(scans, "{c},{},{o},{d}", ts(&t));
        n_scans += 1;
    }
    drop(rows);

    let from_local = from.map(|f| f.with_timezone(&chrono::Local).naive_local());
    // the log file can be 10 MB: read it on a blocking thread
    let log = st.log.clone();
    let all_events = tokio::task::spawn_blocking(move || log.read_all()).await.map_err(|e| e.to_string())?;
    let events: String = all_events
        .lines()
        .filter(|l| match (from_local, eventlog::parse_line(l)) {
            (None, Some(_)) => true,
            (Some(f), Some((t, _, _))) => chrono::NaiveDateTime::parse_from_str(&t, "%d-%m-%Y %H:%M:%S").map_or(false, |t| t >= f),
            _ => false,
        })
        .map(|l| format!("{l}\n"))
        .collect();

    let manifest = json!({
        "app": BACKUP_APP,
        "format": ARCHIVE_FORMAT,
        "version": env!("CARGO_PKG_VERSION"),
        "exported_at": now,
        "history_days": history_days,
        "history_from": from,
        "counts": {
            "devices": config["devices"].as_array().map_or(0, |a| a.len()),
            "presence": n_presence, "ping_results": n_ping, "ip_history": n_ips, "scans": n_scans,
            "events": events.lines().count(), "users": users.len(),
        },
    });
    let users_json: Vec<Value> = users.iter().map(|(u, h)| json!({"username": u, "password_hash": h})).collect();

    let files: Vec<(&str, Vec<u8>)> = vec![
        ("manifest.json", serde_json::to_vec_pretty(&manifest).unwrap()),
        ("config.json", serde_json::to_vec_pretty(&config).unwrap()),
        ("users.json", serde_json::to_vec_pretty(&users_json).unwrap()),
        ("presence.csv", presence.into_bytes()),
        ("ping_results.csv", ping.into_bytes()),
        ("ip_history.csv", ips.into_bytes()),
        ("scans.csv", scans.into_bytes()),
        ("events.log", events.into_bytes()),
    ];
    tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opt = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated).large_file(false);
        for (name, data) in files {
            w.start_file(name, opt).map_err(|e| e.to_string())?;
            w.write_all(&data).map_err(|e| e.to_string())?;
        }
        Ok(w.finish().map_err(|e| e.to_string())?.into_inner())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// History part of an archive.
#[derive(Debug, Default)]
pub(crate) struct History {
    pub users: Vec<(String, String)>,
    pub presence: Vec<(String, DateTime<Utc>, DateTime<Utc>)>,
    pub ping: Vec<(String, DateTime<Utc>, Option<f64>)>,
    pub ips: Vec<(String, String, DateTime<Utc>)>,
    pub scans: Vec<(String, DateTime<Utc>, i32, i32)>,
    pub events: String,
    /// lines that could not be parsed
    pub bad_lines: usize,
}

/// Rows of a CSV file we wrote ourselves (no quoting needed); the header line is skipped.
fn csv_rows(text: &str, cols: usize, bad: &mut usize) -> Vec<Vec<String>> {
    text.lines()
        .skip(1)
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| {
            let f: Vec<String> = l.split(',').map(|x| x.trim().to_string()).collect();
            if f.len() == cols {
                Some(f)
            } else {
                *bad += 1;
                None
            }
        })
        .collect()
}

fn valid_key(k: &str) -> bool {
    ((k.starts_with("mac:") && k.len() > 4) || (k.starts_with("ip:") && k.len() > 3)) && k.len() <= 64
}

/// Read an uploaded archive: (config.json bytes, history).
pub(crate) fn read_archive(bytes: &[u8]) -> Result<(Vec<u8>, History), AppError> {
    let mut ar = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|_| bad("Not a valid ZIP archive"))?;
    let mut read = |name: &str, required: bool| -> Result<Option<String>, AppError> {
        let f = match ar.by_name(name) {
            Ok(f) => f,
            Err(_) if !required => return Ok(None),
            Err(_) => return Err(bad(&format!("{name} is missing in the archive"))),
        };
        if f.size() > MAX_ENTRY_BYTES {
            return Err(bad(&format!("{name} is too large")));
        }
        let mut s = String::new();
        f.take(MAX_ENTRY_BYTES).read_to_string(&mut s).map_err(|_| bad(&format!("{name} cannot be read")))?;
        Ok(Some(s))
    };
    let manifest: Value = serde_json::from_str(&read("manifest.json", true)?.unwrap_or_default()).map_err(|_| bad("Invalid manifest.json"))?;
    if manifest["app"] != BACKUP_APP {
        return Err(bad("Not a Devices Monitor backup archive"));
    }
    if manifest["format"].as_i64().unwrap_or(0) > ARCHIVE_FORMAT {
        return Err(bad("The archive was made by a newer version of Devices Monitor"));
    }
    let config = read("config.json", true)?.unwrap_or_default().into_bytes();
    let mut h = History::default();
    let mut bad_lines = 0;
    if let Some(u) = read("users.json", false)? {
        let v: Vec<Value> = serde_json::from_str(&u).map_err(|_| bad("Invalid users.json"))?;
        for x in v {
            match (x["username"].as_str(), x["password_hash"].as_str()) {
                (Some(u), Some(p)) if !u.trim().is_empty() && PasswordHash::new(p).is_ok() => h.users.push((u.trim().to_string(), p.to_string())),
                _ => bad_lines += 1,
            }
        }
    }
    for f in csv_rows(&read("presence.csv", false)?.unwrap_or_default(), 3, &mut bad_lines) {
        match (valid_key(&f[0]), parse_ts(&f[1]), parse_ts(&f[2])) {
            (true, Some(a), Some(b)) if a <= b => h.presence.push((f[0].clone(), a, b)),
            _ => bad_lines += 1,
        }
    }
    for f in csv_rows(&read("ping_results.csv", false)?.unwrap_or_default(), 3, &mut bad_lines) {
        let rtt = if f[2].is_empty() { Some(None) } else { f[2].parse::<f64>().ok().filter(|r| r.is_finite() && *r >= 0.0).map(Some) };
        match (valid_key(&f[0]), parse_ts(&f[1]), rtt) {
            (true, Some(t), Some(r)) => h.ping.push((f[0].clone(), t, r)),
            _ => bad_lines += 1,
        }
    }
    for f in csv_rows(&read("ip_history.csv", false)?.unwrap_or_default(), 3, &mut bad_lines) {
        match (valid_key(&f[0]), f[1].parse::<std::net::IpAddr>(), parse_ts(&f[2])) {
            (true, Ok(_), Some(t)) => h.ips.push((f[0].clone(), f[1].clone(), t)),
            _ => bad_lines += 1,
        }
    }
    for f in csv_rows(&read("scans.csv", false)?.unwrap_or_default(), 4, &mut bad_lines) {
        match (validate_cidr(&f[0]), parse_ts(&f[1]), f[2].parse::<i32>(), f[3].parse::<i32>()) {
            (Ok(c), Some(t), Ok(o), Ok(d)) if o >= 0 && d >= 0 => h.scans.push((c, t, o, d)),
            _ => bad_lines += 1,
        }
    }
    h.events = read("events.log", false)?.unwrap_or_default();
    h.bad_lines = bad_lines;
    Ok((config, h))
}

/// Insert the history rows that are not there yet (inside the restore transaction).
/// Existing data wins: a session overlapping an existing one, a ping / IP row with the same
/// time and a scan of the same network at the same time are skipped.
pub(crate) async fn restore_history(tx: &mut sqlx::PgConnection, h: &History) -> Result<Value, sqlx::Error> {
    let col = |f: fn(&(String, DateTime<Utc>, DateTime<Utc>)) -> String| h.presence.iter().map(f).collect::<Vec<_>>();
    let pk = col(|r| r.0.clone());
    let ps: Vec<DateTime<Utc>> = h.presence.iter().map(|r| r.1).collect();
    let pe: Vec<DateTime<Utc>> = h.presence.iter().map(|r| r.2).collect();
    let n_presence = sqlx::query(
        "INSERT INTO presence(device_id, start_ts, end_ts)
         SELECT d.id, x.s, x.e FROM UNNEST($1::text[], $2::timestamptz[], $3::timestamptz[]) AS x(k, s, e)
         JOIN devices d ON d.device_key = x.k
         WHERE NOT EXISTS (SELECT 1 FROM presence p WHERE p.device_id = d.id AND p.start_ts <= x.e AND p.end_ts >= x.s)",
    )
    .bind(&pk)
    .bind(&ps)
    .bind(&pe)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    let rk: Vec<String> = h.ping.iter().map(|r| r.0.clone()).collect();
    let rt: Vec<DateTime<Utc>> = h.ping.iter().map(|r| r.1).collect();
    let rr: Vec<Option<f64>> = h.ping.iter().map(|r| r.2).collect();
    let n_ping = sqlx::query(
        "INSERT INTO ping_results(device_id, ts, rtt_ms)
         SELECT d.id, x.t, x.r FROM UNNEST($1::text[], $2::timestamptz[], $3::float8[]) AS x(k, t, r)
         JOIN devices d ON d.device_key = x.k
         WHERE NOT EXISTS (SELECT 1 FROM ping_results p WHERE p.device_id = d.id AND p.ts = x.t)",
    )
    .bind(&rk)
    .bind(&rt)
    .bind(&rr)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    let ik: Vec<String> = h.ips.iter().map(|r| r.0.clone()).collect();
    let ii: Vec<String> = h.ips.iter().map(|r| r.1.clone()).collect();
    let it: Vec<DateTime<Utc>> = h.ips.iter().map(|r| r.2).collect();
    let n_ips = sqlx::query(
        "INSERT INTO ip_history(device_id, ip, ts)
         SELECT d.id, x.ip, x.t FROM UNNEST($1::text[], $2::text[], $3::timestamptz[]) AS x(k, ip, t)
         JOIN devices d ON d.device_key = x.k
         WHERE NOT EXISTS (SELECT 1 FROM ip_history h WHERE h.device_id = d.id AND h.ts = x.t AND h.ip = x.ip)",
    )
    .bind(&ik)
    .bind(&ii)
    .bind(&it)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    // the restored history may start before the device was "first seen" here
    sqlx::query(
        "UPDATE devices d SET first_seen = m.t FROM (SELECT device_id, min(start_ts) t FROM presence GROUP BY device_id) m
         WHERE m.device_id = d.id AND m.t < d.first_seen",
    )
    .execute(&mut *tx)
    .await?;

    let sc: Vec<String> = h.scans.iter().map(|r| r.0.clone()).collect();
    let stt: Vec<DateTime<Utc>> = h.scans.iter().map(|r| r.1).collect();
    let so: Vec<i32> = h.scans.iter().map(|r| r.2).collect();
    let sd: Vec<i32> = h.scans.iter().map(|r| r.3).collect();
    let n_scans = sqlx::query(
        "INSERT INTO scans(network_id, ts, online_count, duration_ms)
         SELECT n.id, x.t, x.o, x.d FROM UNNEST($1::text[], $2::timestamptz[], $3::int[], $4::int[]) AS x(c, t, o, d)
         JOIN networks n ON n.cidr = x.c
         WHERE NOT EXISTS (SELECT 1 FROM scans s WHERE s.network_id = n.id AND s.ts = x.t)",
    )
    .bind(&sc)
    .bind(&stt)
    .bind(&so)
    .bind(&sd)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    let mut n_users = 0;
    for (u, p) in &h.users {
        sqlx::query("INSERT INTO users(username, password_hash) VALUES($1,$2) ON CONFLICT (username) DO UPDATE SET password_hash=EXCLUDED.password_hash")
            .bind(u)
            .bind(p)
            .execute(&mut *tx)
            .await?;
        n_users += 1;
    }
    Ok(json!({"presence": n_presence, "ping_results": n_ping, "ip_history": n_ips, "scans": n_scans, "users": n_users}))
}
