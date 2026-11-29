//! Cleanup of unknown devices, bulk delete, IP history, backup / restore,
//! health check + scan watchdog and scheduled Wake-on-LAN.

use super::*;
use chrono::{Datelike, NaiveTime, TimeZone};
use std::sync::atomic::Ordering;

// ---------------- setting ranges (shared by settings API and restore) ----------------

/// Allowed values of the numeric settings.
pub(crate) fn valid_setting(key: &str, v: i64) -> bool {
    match key {
        "scan_interval" => (10..=3600).contains(&v),
        "offline_after_misses" => (1..=20).contains(&v),
        "retention_days" => (7..=3650).contains(&v),
        "ping_interval" => (5..=3600).contains(&v),
        "ping_fail_threshold" => (1..=100).contains(&v),
        "cleanup_unknown_days" => v == 0 || (1..=3650).contains(&v),
        "lldp_timeout" => v == 0 || (30..=86400).contains(&v),
        // 0 = off in 0.17 backups
        "internet_interval" => v == 0 || (10..=3600).contains(&v),
        "internet_enabled" => v == 0 || v == 1,
        "port_scan_hours" => v == 0 || (1..=720).contains(&v),
        _ => false,
    }
}

pub(crate) const SETTING_KEYS: &[&str] =
    &["scan_interval", "offline_after_misses", "retention_days", "ping_interval", "ping_fail_threshold", "cleanup_unknown_days", "lldp_timeout", "internet_interval", "internet_enabled", "port_scan_hours"];

// ---------------- cleanup of unknown devices ----------------

/// Delete unknown devices (not approved, no watch / ping, no wake schedule) not seen for `days` days.
/// `days` = 0 disables the cleanup. Returns the number of deleted devices.
pub(crate) async fn cleanup_unknown(db: &PgPool, log: &EventLog, days: i64) -> Result<u64, sqlx::Error> {
    if days <= 0 {
        return Ok(0);
    }
    let names: Vec<String> = sqlx::query_scalar(
        "DELETE FROM devices d WHERE NOT d.approved AND NOT d.watch AND NOT d.ping
           AND d.last_seen < now() - make_interval(days => $1)
           AND NOT EXISTS (SELECT 1 FROM wake_schedules w WHERE w.device_id=d.id)
         RETURNING COALESCE(d.alias, d.hostname, d.ip) || COALESCE(' / ' || d.mac, '')",
    )
    .bind(days as i32)
    .fetch_all(db)
    .await?;
    if !names.is_empty() {
        let mut list = names.iter().take(20).cloned().collect::<Vec<_>>().join(", ");
        if names.len() > 20 {
            list.push_str(&format!(" … (+{})", names.len() - 20));
        }
        log.write("SYSTEM", &format!("Cleanup: removed {} unknown device(s) not seen for {days} days: {list}", names.len()));
    }
    Ok(names.len() as u64)
}

#[derive(Deserialize)]
pub(crate) struct IdsReq {
    ids: Vec<i32>,
}

/// Delete several devices at once (e.g. duplicates caused by rotating random MACs).
pub(crate) async fn delete_devices(State(st): State<AppState>, Json(r): Json<IdsReq>) -> ApiResult {
    if r.ids.is_empty() {
        return Err(bad("No devices selected"));
    }
    if r.ids.len() > 10_000 {
        return Err(bad("Too many devices"));
    }
    let n = sqlx::query("DELETE FROM devices WHERE id = ANY($1)").bind(&r.ids).execute(&st.db).await?.rows_affected();
    if n > 0 {
        st.log.write("SYSTEM", &format!("{n} device(s) deleted"));
    }
    Ok(Json(json!({"ok": true, "deleted": n})).into_response())
}

// ---------------- IP history ----------------

async fn device_exists(db: &PgPool, id: i32) -> Result<(), AppError> {
    let e: Option<i32> = sqlx::query_scalar("SELECT id FROM devices WHERE id=$1").bind(id).fetch_optional(db).await?;
    e.map(|_| ()).ok_or_else(|| not_found("Device not found"))
}

/// IP addresses the device used (newest first), each with the other devices that used the same IP.
pub(crate) async fn device_ips(State(st): State<AppState>, Path(id): Path<i32>) -> ApiResult {
    device_exists(&st.db, id).await?;
    let rows = sqlx::query(
        "SELECT h.ip, h.ts,
                ARRAY(SELECT DISTINCT COALESCE(d.alias, d.hostname, d.ip) || COALESCE(' (' || d.mac || ')', '')
                      FROM ip_history o JOIN devices d ON d.id=o.device_id
                      WHERE o.ip=h.ip AND o.device_id<>h.device_id ORDER BY 1) AS others
         FROM ip_history h WHERE h.device_id=$1 ORDER BY h.ts DESC, h.id DESC LIMIT 200",
    )
    .bind(id)
    .fetch_all(&st.db)
    .await?;
    let v: Vec<Value> = rows
        .iter()
        .map(|r| json!({"ip": r.get::<String,_>(0), "since": r.get::<DateTime<Utc>,_>(1), "also_used_by": r.get::<Vec<String>,_>(2)}))
        .collect();
    Ok(Json(v).into_response())
}

// ---------------- backup / restore ----------------

pub(crate) const BACKUP_APP: &str = "devices-monitor";

/// Names, notes, flags, networks, settings and wake schedules as one JSON document (no history).
pub(crate) async fn backup_json(db: &PgPool) -> Result<Value, sqlx::Error> {
    let settings: Vec<(String, String)> = sqlx::query_as("SELECT key, value FROM settings ORDER BY key").fetch_all(db).await?;
    let mut set = serde_json::Map::new();
    for (k, v) in settings {
        if SETTING_KEYS.contains(&k.as_str()) {
            if let Ok(n) = v.parse::<i64>() {
                set.insert(k, json!(n));
            }
        }
    }
    let nets: Vec<Value> = sqlx::query("SELECT name, cidr, enabled FROM networks ORDER BY id")
        .fetch_all(db)
        .await?
        .iter()
        .map(|r| json!({"name": r.get::<String,_>(0), "cidr": r.get::<String,_>(1), "enabled": r.get::<bool,_>(2)}))
        .collect();
    let devs: Vec<Value> = sqlx::query(
        "SELECT d.device_key, d.mac, d.ip, d.hostname, d.vendor, d.alias, d.note, d.approved, d.watch, d.ping, n.cidr, d.first_seen, d.last_seen
         FROM devices d LEFT JOIN networks n ON n.id=d.network_id ORDER BY d.id",
    )
    .fetch_all(db)
    .await?
    .iter()
    .map(|r| {
        json!({
            "device_key": r.get::<String,_>(0), "mac": r.get::<Option<String>,_>(1), "ip": r.get::<String,_>(2),
            "hostname": r.get::<Option<String>,_>(3), "vendor": r.get::<Option<String>,_>(4),
            "alias": r.get::<Option<String>,_>(5), "note": r.get::<Option<String>,_>(6),
            "approved": r.get::<bool,_>(7), "watch": r.get::<bool,_>(8), "ping": r.get::<bool,_>(9),
            "network_cidr": r.get::<Option<String>,_>(10),
            "first_seen": r.get::<DateTime<Utc>,_>(11), "last_seen": r.get::<DateTime<Utc>,_>(12),
        })
    })
    .collect();
    let scheds: Vec<Value> = sqlx::query(
        "SELECT d.device_key, w.once_at, w.time_of_day, w.days, w.enabled, w.last_run
         FROM wake_schedules w JOIN devices d ON d.id=w.device_id ORDER BY w.id",
    )
    .fetch_all(db)
    .await?
    .iter()
    .map(|r| {
        json!({
            "device_key": r.get::<String,_>(0), "once_at": r.get::<Option<DateTime<Utc>>,_>(1),
            "time": r.get::<Option<String>,_>(2), "days": days_list(r.get::<i32,_>(3)),
            "enabled": r.get::<bool,_>(4), "last_run": r.get::<Option<DateTime<Utc>>,_>(5),
        })
    })
    .collect();
    let bcfg = load_backup_cfg(db).await;
    let icfg = netwatch::load_internet_cfg(db).await;
    Ok(json!({
        "app": BACKUP_APP,
        "format": 1,
        "version": env!("CARGO_PKG_VERSION"),
        "exported_at": Utc::now(),
        "settings": set,
        // the directory is specific to this server and is not part of the backup
        "backup": {"frequency": bcfg.frequency, "history_days": bcfg.history_days},
        "internet": {"targets": icfg.targets, "dns_name": icfg.dns_name},
        "ui": load_ui(db).await,
        "networks": nets,
        "devices": devs,
        "wake_schedules": scheds,
    }))
}

pub(crate) async fn backup(State(st): State<AppState>) -> ApiResult {
    let body = backup_json(&st.db).await?;
    let fname = format!("devices-monitor-backup-{}.json", chrono::Local::now().format("%d-%m-%Y"));
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "application/json; charset=utf-8".to_string()),
            (axum::http::header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}\"")),
        ],
        serde_json::to_string_pretty(&body).unwrap(),
    )
        .into_response())
}

#[derive(Deserialize)]
pub(crate) struct BackupNet {
    name: String,
    cidr: String,
    #[serde(default = "yes")]
    enabled: bool,
}
fn yes() -> bool {
    true
}

#[derive(Deserialize)]
pub(crate) struct BackupDev {
    device_key: String,
    mac: Option<String>,
    ip: String,
    hostname: Option<String>,
    vendor: Option<String>,
    alias: Option<String>,
    note: Option<String>,
    #[serde(default)]
    approved: bool,
    #[serde(default)]
    watch: bool,
    #[serde(default)]
    ping: bool,
    network_cidr: Option<String>,
    first_seen: Option<DateTime<Utc>>,
    last_seen: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
pub(crate) struct BackupSched {
    device_key: String,
    once_at: Option<DateTime<Utc>>,
    time: Option<String>,
    #[serde(default)]
    days: Vec<i64>,
    #[serde(default = "yes")]
    enabled: bool,
    last_run: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
pub(crate) struct BackupFile {
    app: Option<String>,
    #[serde(default)]
    settings: serde_json::Map<String, Value>,
    ui: Option<Value>,
    backup: Option<Value>,
    internet: Option<Value>,
    #[serde(default)]
    networks: Vec<BackupNet>,
    #[serde(default)]
    devices: Vec<BackupDev>,
    #[serde(default)]
    wake_schedules: Vec<BackupSched>,
}

/// Restore a backup: networks (by CIDR), devices (by MAC key – name, note and flags are
/// overwritten, history is kept), settings, UI preferences and wake schedules of the
/// restored devices (replaced). Everything in one transaction.
pub(crate) async fn restore(State(st): State<AppState>, headers: axum::http::HeaderMap, body: axum::body::Bytes) -> ApiResult {
    // a plain HTML form cannot send application/json or application/zip -> no cross-site form posts
    let ct = headers.get(axum::http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    let v = if ct.starts_with("application/json") {
        restore_data(&st, &body, None).await?
    } else if ct.starts_with("application/zip") || ct.starts_with("application/x-zip-compressed") {
        let (cfg, hist) = archive::read_archive(&body)?;
        restore_data(&st, &cfg, Some(hist)).await?
    } else {
        return Err(AppError(StatusCode::UNSUPPORTED_MEDIA_TYPE, "Content-Type must be application/json or application/zip".into()));
    };
    Ok(Json(v).into_response())
}

/// Restore a backup stored in the backup directory on the server.
pub(crate) async fn restore_stored(State(st): State<AppState>, Path(name): Path<String>) -> ApiResult {
    if !valid_backup_name(&name) {
        return Err(bad("Invalid backup name"));
    }
    let dir = load_backup_cfg(&st.db).await.dir(&st);
    let bytes = tokio::fs::read(dir.join(&name)).await.map_err(|_| not_found("Backup not found"))?;
    let v = if name.ends_with(".zip") {
        let (cfg, hist) = archive::read_archive(&bytes)?;
        restore_data(&st, &cfg, Some(hist)).await?
    } else {
        restore_data(&st, &bytes, None).await?
    };
    Ok(Json(v).into_response())
}

/// Configuration (+ history of an archive) in one transaction; the event log is merged after commit.
pub(crate) async fn restore_data(st: &AppState, config: &[u8], hist: Option<archive::History>) -> Result<Value, AppError> {
    let grace = load_settings(&st.db).await.grace();
    let b: BackupFile = serde_json::from_slice(config).map_err(|e| bad(&format!("Not a valid backup file: {e}")))?;
    if b.app.as_deref() != Some(BACKUP_APP) {
        return Err(bad("Not a Devices Monitor backup file"));
    }
    let clean = |v: Option<String>| v.map(|a| a.trim().to_string()).filter(|a| !a.is_empty());
    let mut skipped: Vec<String> = vec![];
    let mut tx = st.db.begin().await?;

    let mut n_set = 0;
    let put = |k: &'static str, v: String| (k, v);
    let mut extra: Vec<(&str, String)> = vec![];
    // automatic backup: frequency + history period (0.13 backups: "backup_keep" 0 = off)
    let freq = b.backup.as_ref().and_then(|x| x["frequency"].as_str()).map(str::to_string);
    let legacy_off = b.settings.get("backup_keep").and_then(|v| v.as_i64()) == Some(0);
    match freq {
        Some(f) if BACKUP_FREQS.contains(&f.as_str()) => extra.push(put("backup_freq", f)),
        Some(f) => skipped.push(format!("backup frequency {f}")),
        None if legacy_off => extra.push(put("backup_freq", "never".into())),
        None => {}
    }
    match b.backup.as_ref().and_then(|x| x.get("history_days")).map(|v| v.as_i64()) {
        Some(Some(d)) if valid_history_days(d) => extra.push(put("backup_history_days", d.to_string())),
        None => {}
        Some(_) => skipped.push("backup history period".into()),
    }
    // internet check: ping targets + DNS name (enabled / interval are numeric settings)
    if let Some(i) = &b.internet {
        match i.get("targets").and_then(|t| t.as_array()).map(|a| netwatch::parse_targets(&a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","))) {
            Some(Ok(t)) => extra.push(put("internet_targets", t.join(","))),
            Some(Err(_)) => skipped.push("internet ping targets".into()),
            None => {}
        }
        match i.get("dns_name").and_then(|d| d.as_str()) {
            Some(d) if netwatch::valid_dns_name(d) => extra.push(put("internet_dns", d.trim().to_string())),
            Some(_) => skipped.push("internet DNS name".into()),
            None => {}
        }
    }
    for (k, v) in extra {
        sqlx::query("INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value")
            .bind(k)
            .bind(v)
            .execute(&mut *tx)
            .await?;
        n_set += 1;
    }
    for (k, v) in b.settings.iter().filter(|(k, _)| k.as_str() != "backup_keep") {
        match v.as_i64() {
            Some(n) if valid_setting(k, n) => {
                sqlx::query("INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value")
                    .bind(k)
                    .bind(n.to_string())
                    .execute(&mut *tx)
                    .await?;
                n_set += 1;
            }
            _ => skipped.push(format!("setting {k}")),
        }
    }
    if let Some(u) = b.ui {
        match serde_json::from_value::<UiPrefs>(u) {
            Ok(u) if u.validate().is_ok() => {
                sqlx::query("INSERT INTO settings(key,value) VALUES('ui',$1) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value")
                    .bind(serde_json::to_string(&u).unwrap())
                    .execute(&mut *tx)
                    .await?;
            }
            _ => skipped.push("ui".into()),
        }
    }

    let mut n_net = 0;
    for n in &b.networks {
        let Ok(cidr) = validate_cidr(&n.cidr) else {
            skipped.push(format!("network {}", n.cidr));
            continue;
        };
        let name = Some(n.name.trim().to_string()).filter(|x| !x.is_empty()).unwrap_or_else(|| cidr.clone());
        sqlx::query("INSERT INTO networks(name,cidr,enabled) VALUES($1,$2,$3) ON CONFLICT (cidr) DO UPDATE SET name=EXCLUDED.name, enabled=EXCLUDED.enabled")
            .bind(name)
            .bind(&cidr)
            .bind(n.enabled)
            .execute(&mut *tx)
            .await?;
        n_net += 1;
    }

    let (mut n_new, mut n_upd) = (0, 0);
    let mut keys: Vec<String> = vec![];
    for d in &b.devices {
        let key = d.device_key.trim();
        let key_ok = (key.starts_with("mac:") && key.len() > 4) || (key.starts_with("ip:") && key.len() > 3);
        if !key_ok || d.ip.trim().parse::<std::net::IpAddr>().is_err() {
            skipped.push(format!("device {key}"));
            continue;
        }
        let net: Option<i32> = match d.network_cidr.as_deref().map(validate_cidr) {
            Some(Ok(c)) => sqlx::query_scalar("SELECT id FROM networks WHERE cidr=$1").bind(c).fetch_optional(&mut *tx).await?,
            _ => None,
        };
        let now = Utc::now();
        let inserted: bool = sqlx::query_scalar(
            "INSERT INTO devices(device_key, mac, ip, hostname, vendor, alias, note, approved, watch, ping, network_id, first_seen, last_seen)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
             ON CONFLICT (device_key) DO UPDATE SET alias=EXCLUDED.alias, note=EXCLUDED.note,
                approved=EXCLUDED.approved, watch=EXCLUDED.watch, ping=EXCLUDED.ping,
                first_seen=LEAST(devices.first_seen, EXCLUDED.first_seen)
             RETURNING (xmax = 0)",
        )
        .bind(key)
        .bind(clean(d.mac.clone()))
        .bind(d.ip.trim())
        .bind(clean(d.hostname.clone()))
        .bind(clean(d.vendor.clone()))
        .bind(clean(d.alias.clone()))
        .bind(clean(d.note.clone()))
        .bind(d.approved)
        .bind(d.watch)
        .bind(d.ping)
        .bind(net)
        .bind(d.first_seen.unwrap_or(now))
        .bind(d.last_seen.or(d.first_seen).unwrap_or(now))
        .fetch_one(&mut *tx)
        .await?;
        if inserted {
            n_new += 1;
        } else {
            n_upd += 1;
        }
        keys.push(key.to_string());
    }
    // like switching "watch" on in the UI: remember the current state, so only later changes are logged
    sqlx::query(
        "UPDATE devices SET state_online = CASE WHEN watch THEN last_seen > now() - make_interval(secs => $2) ELSE NULL END
         WHERE device_key = ANY($1)",
    )
    .bind(&keys)
    .bind(grace as f64)
    .execute(&mut *tx)
    .await?;

    // wake schedules of the restored devices are replaced by the ones from the backup
    sqlx::query("DELETE FROM wake_schedules w USING devices d WHERE d.id=w.device_id AND d.device_key = ANY($1)")
        .bind(&keys)
        .execute(&mut *tx)
        .await?;
    let mut n_sched = 0;
    for w in &b.wake_schedules {
        let id: Option<i32> = sqlx::query_scalar("SELECT id FROM devices WHERE device_key=$1").bind(&w.device_key).fetch_optional(&mut *tx).await?;
        let parsed = parse_schedule(w.once_at, w.time.as_deref(), &w.days, false);
        match (id, parsed) {
            (Some(id), Ok((once, time, days))) if keys.contains(&w.device_key) => {
                sqlx::query("INSERT INTO wake_schedules(device_id, once_at, time_of_day, days, enabled, last_run) VALUES($1,$2,$3,$4,$5,$6)")
                    .bind(id)
                    .bind(once)
                    .bind(time)
                    .bind(days)
                    .bind(w.enabled)
                    .bind(w.last_run)
                    .execute(&mut *tx)
                    .await?;
                n_sched += 1;
            }
            _ => skipped.push(format!("wake schedule of {}", w.device_key)),
        }
    }
    let history = match &hist {
        Some(h) => {
            if h.bad_lines > 0 {
                skipped.push(format!("{} invalid history line(s)", h.bad_lines));
            }
            Some(archive::restore_history(&mut tx, h).await?)
        }
        None => None,
    };
    tx.commit().await?;
    // merging rewrites the log file: on a blocking thread
    let events = match hist.as_ref().map(|h| h.events.clone()) {
        Some(text) => {
            let log = st.log.clone();
            Some(tokio::task::spawn_blocking(move || log.merge(&text)).await.unwrap_or(0))
        }
        None => None,
    };
    st.by_hour_cache.lock().unwrap().clear();
    st.scan_now.notify_one();
    let hist_txt = history.as_ref().map_or(String::new(), |h| {
        format!(
            "; history: {} session(s), {} ping result(s), {} IP change(s), {} scan(s), {} event(s), {} user(s)",
            h["presence"], h["ping_results"], h["ip_history"], h["scans"], events.unwrap_or(0), h["users"]
        )
    });
    st.log.write(
        "SYSTEM",
        &format!(
            "Backup restored: {n_new} new + {n_upd} updated device(s), {n_net} network(s), {n_set} setting(s), {n_sched} wake schedule(s){hist_txt}{}",
            if skipped.is_empty() { String::new() } else { format!(", {} item(s) skipped", skipped.len()) }
        ),
    );
    let mut out = json!({
        "ok": true, "devices_new": n_new, "devices_updated": n_upd, "networks": n_net,
        "settings": n_set, "wake_schedules": n_sched, "skipped": skipped,
    });
    if let Some(mut h) = history {
        h["events"] = json!(events.unwrap_or(0));
        out["history"] = h;
    }
    Ok(out)
}

// ---------------- automatic backup (daily / weekly / monthly / never) ----------------

pub(crate) const AUTO_BACKUP_PREFIX: &str = "auto-backup-";
pub(crate) const BACKUP_FREQS: &[&str] = &["daily", "weekly", "monthly", "never"];

/// History in the archive: last N days, 0 = everything.
pub(crate) fn valid_history_days(d: i64) -> bool {
    (0..=3650).contains(&d)
}

/// File name of an automatic backup archive: auto-backup-YYYY-MM-DD.zip (sorts by date).
pub(crate) fn auto_backup_name(day: chrono::NaiveDate) -> String {
    format!("{AUTO_BACKUP_PREFIX}{}.zip", day.format("%Y-%m-%d"))
}

/// Date of an automatic backup file (.zip archive, or .json of version 0.13); None for any other
/// name (also blocks path traversal).
pub(crate) fn backup_file_date(name: &str) -> Option<chrono::NaiveDate> {
    let r = name.strip_prefix(AUTO_BACKUP_PREFIX)?;
    let d = r.strip_suffix(".zip").or_else(|| r.strip_suffix(".json"))?;
    if d.len() != 10 {
        return None;
    }
    chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").ok()
}

pub(crate) fn valid_backup_name(name: &str) -> bool {
    backup_file_date(name).is_some()
}

/// Same backup period (day / ISO week / month) -> no new backup needed.
pub(crate) fn same_period(freq: &str, a: chrono::NaiveDate, b: chrono::NaiveDate) -> bool {
    match freq {
        "daily" => a == b,
        "weekly" => a.iso_week() == b.iso_week(),
        "monthly" => a.year() == b.year() && a.month() == b.month(),
        _ => true,
    }
}

fn list_backup_files(dir: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok()).filter_map(|e| e.file_name().into_string().ok()).filter(|n| valid_backup_name(n)).collect())
        .unwrap_or_default();
    // by date, archive before an old JSON of the same day
    v.sort_by_key(|n| (backup_file_date(n), n.ends_with(".json")));
    v
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct BackupCfg {
    pub frequency: String,
    /// directory chosen in the settings; None = default (next to the event log / BACKUP_DIR)
    pub custom_dir: Option<String>,
    /// history included in the archive: last N days, 0 = everything
    pub history_days: i64,
}

impl BackupCfg {
    pub(crate) fn dir(&self, st: &AppState) -> std::path::PathBuf {
        self.custom_dir.as_ref().map(std::path::PathBuf::from).unwrap_or_else(|| st.backup_dir.clone())
    }
}

pub(crate) async fn load_backup_cfg(db: &PgPool) -> BackupCfg {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT key, value FROM settings WHERE key IN ('backup_freq','backup_dir','backup_keep','backup_history_days')")
            .fetch_all(db)
            .await
            .unwrap_or_default();
    let get = |k: &str| rows.iter().find(|r| r.0 == k).map(|r| r.1.clone());
    // 0.13: "backup_keep = 0" meant off
    let legacy_off = get("backup_keep").as_deref() == Some("0");
    let frequency = get("backup_freq")
        .filter(|f| BACKUP_FREQS.contains(&f.as_str()))
        .unwrap_or_else(|| if legacy_off { "never".into() } else { "weekly".into() });
    BackupCfg {
        frequency,
        custom_dir: get("backup_dir").filter(|d| !d.trim().is_empty()),
        history_days: get("backup_history_days").and_then(|v| v.parse().ok()).filter(|d| valid_history_days(*d)).unwrap_or(0),
    }
}

/// Validate a chosen directory: absolute, no "..", creatable and writable.
pub(crate) fn check_backup_dir(dir: &str) -> Result<std::path::PathBuf, String> {
    let d = dir.trim();
    let p = std::path::Path::new(d);
    if d.is_empty() || !p.is_absolute() {
        return Err("The backup directory must be an absolute path (e.g. /data/backups)".into());
    }
    if d.len() > 512 || p.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err("Invalid backup directory".into());
    }
    std::fs::create_dir_all(p).map_err(|e| format!("Cannot create {d}: {e}"))?;
    if !p.is_dir() {
        return Err(format!("{d} is not a directory"));
    }
    let probe = p.join(format!(".write-test-{}", rand::random::<u32>()));
    std::fs::write(&probe, b"ok").map_err(|e| format!("Cannot write to {d}: {e}"))?;
    let _ = std::fs::remove_file(probe);
    Ok(p.to_path_buf())
}

fn write_backup_file(dir: &std::path::Path, name: &str, data: &[u8]) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // write to a temp file first: a crash never leaves a half-written backup
    let tmp = dir.join(format!(".{name}.tmp"));
    std::fs::write(&tmp, data).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, dir.join(name)).map_err(|e| format!("{}: {e}", dir.join(name).display()))
}

/// Write an archive when none exists for the current period (day / week / month).
/// Backups are never deleted automatically. Returns the name of the written file.
pub(crate) async fn run_auto_backup(st: &AppState, today: chrono::NaiveDate, cfg: &BackupCfg) -> Result<Option<String>, String> {
    if cfg.frequency == "never" || !BACKUP_FREQS.contains(&cfg.frequency.as_str()) {
        return Ok(None);
    }
    let dir = cfg.dir(st);
    // only archives count: an old settings-only JSON (0.13) has no history
    let done = list_backup_files(&dir)
        .iter()
        .filter(|n| n.ends_with(".zip"))
        .filter_map(|n| backup_file_date(n))
        .any(|d| same_period(&cfg.frequency, d, today));
    if done {
        return Ok(None);
    }
    let data = archive::build_archive(st, cfg.history_days).await?;
    let name = auto_backup_name(today);
    write_backup_file(&dir, &name, &data)?;
    tracing::info!("auto backup written: {} ({} bytes)", dir.join(&name).display(), data.len());
    Ok(Some(name))
}

pub(crate) async fn auto_backup_loop(st: AppState) {
    let mut failed = false;
    loop {
        let cfg = load_backup_cfg(&st.db).await;
        match run_auto_backup(&st, chrono::Local::now().date_naive(), &cfg).await {
            Ok(_) => {
                if failed {
                    st.log.write("SYSTEM", "Automatic backup works again");
                }
                failed = false;
            }
            Err(e) => {
                tracing::error!("auto backup: {e}");
                if !failed {
                    st.log.write("SYSTEM", &format!("Automatic backup failed: {e}"));
                }
                failed = true;
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(3600)) => {}
            _ = st.backup_now.notified() => {}
        }
    }
}

fn backup_cfg_json(st: &AppState, cfg: &BackupCfg) -> Value {
    json!({
        "frequency": cfg.frequency,
        "dir": cfg.dir(st).display().to_string(),
        "custom_dir": cfg.custom_dir,
        "default_dir": st.backup_dir.display().to_string(),
        "history_days": cfg.history_days,
    })
}

pub(crate) async fn get_backup_settings(State(st): State<AppState>) -> ApiResult {
    let cfg = load_backup_cfg(&st.db).await;
    Ok(Json(backup_cfg_json(&st, &cfg)).into_response())
}

#[derive(Deserialize)]
pub(crate) struct BackupSettingsReq {
    frequency: Option<String>,
    /// "" = back to the default directory
    dir: Option<String>,
    history_days: Option<i64>,
}

pub(crate) async fn put_backup_settings(State(st): State<AppState>, Json(r): Json<BackupSettingsReq>) -> ApiResult {
    let cur = load_backup_cfg(&st.db).await;
    let frequency = r.frequency.map(|f| f.trim().to_lowercase()).unwrap_or(cur.frequency.clone());
    if !BACKUP_FREQS.contains(&frequency.as_str()) {
        return Err(bad("Frequency must be daily, weekly, monthly or never"));
    }
    let history_days = r.history_days.unwrap_or(cur.history_days);
    if !valid_history_days(history_days) {
        return Err(bad("History period must be 0 (everything) – 3650 days"));
    }
    let custom_dir = match r.dir {
        None => cur.custom_dir.clone(),
        Some(d) if d.trim().is_empty() || std::path::Path::new(d.trim()) == st.backup_dir => None,
        Some(d) => Some(check_backup_dir(&d).map_err(|e| bad(&e))?.display().to_string()),
    };
    if custom_dir.is_none() && frequency != "never" {
        check_backup_dir(&st.backup_dir.display().to_string()).map_err(|e| bad(&e))?;
    }
    for (k, v) in [
        ("backup_freq", frequency.clone()),
        ("backup_dir", custom_dir.clone().unwrap_or_default()),
        ("backup_history_days", history_days.to_string()),
    ] {
        sqlx::query("INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value")
            .bind(k)
            .bind(v)
            .execute(&st.db)
            .await?;
    }
    let cfg = BackupCfg { frequency, custom_dir, history_days };
    if cfg != cur {
        let hist = if cfg.history_days == 0 { "whole history".to_string() } else { format!("history of the last {} days", cfg.history_days) };
        st.log.write("SYSTEM", &format!("Automatic backup: {}, {hist}, directory {}", cfg.frequency, cfg.dir(&st).display()));
        st.backup_now.notify_one();
    }
    Ok(Json(backup_cfg_json(&st, &cfg)).into_response())
}

/// Write an archive now into the backup directory (replaces today's file).
pub(crate) async fn backup_now(State(st): State<AppState>) -> ApiResult {
    let cfg = load_backup_cfg(&st.db).await;
    let dir = cfg.dir(&st);
    let data = archive::build_archive(&st, cfg.history_days).await.map_err(|e| bad(&format!("Backup failed: {e}")))?;
    let name = auto_backup_name(chrono::Local::now().date_naive());
    write_backup_file(&dir, &name, &data).map_err(|e| bad(&format!("Backup failed: {e}")))?;
    Ok(Json(json!({"ok": true, "name": name, "dir": dir.display().to_string(), "size": data.len()})).into_response())
}

/// Download a full archive (history period from the settings, or `?days=N`, 0 = everything).
#[derive(Deserialize)]
pub(crate) struct ArchiveQuery {
    days: Option<i64>,
}

pub(crate) async fn download_archive(State(st): State<AppState>, Query(q): Query<ArchiveQuery>) -> ApiResult {
    let days = match q.days {
        Some(d) if valid_history_days(d) => d,
        Some(_) => return Err(bad("History period must be 0 (everything) – 3650 days")),
        None => load_backup_cfg(&st.db).await.history_days,
    };
    let data = archive::build_archive(&st, days).await.map_err(|e| bad(&format!("Backup failed: {e}")))?;
    let fname = format!("devices-monitor-backup-{}.zip", chrono::Local::now().format("%d-%m-%Y"));
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "application/zip".to_string()),
            (axum::http::header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}\"")),
        ],
        data,
    )
        .into_response())
}

/// Backups in the current backup directory, newest first.
pub(crate) async fn list_backups(State(st): State<AppState>) -> ApiResult {
    let dir = load_backup_cfg(&st.db).await.dir(&st);
    let mut files = list_backup_files(&dir);
    files.reverse();
    let v: Vec<Value> = files
        .iter()
        .map(|n| {
            let size = std::fs::metadata(dir.join(n)).map(|m| m.len()).unwrap_or(0);
            json!({
                "name": n, "date": backup_file_date(n).map(|d| d.format("%Y-%m-%d").to_string()), "size": size,
                "kind": if n.ends_with(".zip") { "archive" } else { "settings only" },
            })
        })
        .collect();
    Ok(Json(json!({"dir": dir.display().to_string(), "files": v})).into_response())
}

pub(crate) async fn download_backup(State(st): State<AppState>, Path(name): Path<String>) -> ApiResult {
    if !valid_backup_name(&name) {
        return Err(bad("Invalid backup name"));
    }
    let dir = load_backup_cfg(&st.db).await.dir(&st);
    let data = tokio::fs::read(dir.join(&name)).await.map_err(|_| not_found("Backup not found"))?;
    let ct = if name.ends_with(".zip") { "application/zip" } else { "application/json; charset=utf-8" };
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, ct.to_string()),
            (axum::http::header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
        ],
        data,
    )
        .into_response())
}

#[derive(Deserialize)]
pub(crate) struct DirsQuery {
    path: Option<String>,
}

/// Directory picker on the server: sub-directories of `path` (hidden ones left out).
pub(crate) async fn list_dirs(State(st): State<AppState>, Query(q): Query<DirsQuery>) -> ApiResult {
    let start = match q.path.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) => std::path::PathBuf::from(p),
        None => load_backup_cfg(&st.db).await.dir(&st),
    };
    if !start.is_absolute() {
        return Err(bad("Path must be absolute"));
    }
    // the chosen directory may not exist yet -> show the nearest existing parent
    let mut path = start.clone();
    while !path.is_dir() {
        match path.parent() {
            Some(p) => path = p.to_path_buf(),
            None => return Err(not_found("Directory not found")),
        }
    }
    let path = path.canonicalize().map_err(|e| bad(&e.to_string()))?;
    let mut dirs: Vec<String> = std::fs::read_dir(&path)
        .map_err(|e| bad(&format!("Cannot read {}: {e}", path.display())))?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| !n.starts_with('.'))
        .collect();
    dirs.sort_by_key(|d| d.to_lowercase());
    dirs.truncate(1000);
    let writable = {
        let probe = path.join(format!(".write-test-{}", rand::random::<u32>()));
        let ok = std::fs::write(&probe, b"ok").is_ok();
        let _ = std::fs::remove_file(probe);
        ok
    };
    Ok(Json(json!({
        "path": path.display().to_string(),
        "parent": path.parent().map(|p| p.display().to_string()),
        "dirs": dirs,
        "writable": writable,
    }))
    .into_response())
}

// ---------------- health check + scan watchdog ----------------

/// Scanning is considered stalled when no scan finished for this long.
pub(crate) fn stale_after_secs(scan_interval: i64) -> i64 {
    scan_interval.max(10) * 3 + 300
}

/// Health of the app: database reachable and scans running.
/// Returns (healthy, details).
pub(crate) async fn health_status(st: &AppState, now: DateTime<Utc>) -> (bool, Value) {
    let db_ok = sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&st.db).await.is_ok();
    if !db_ok {
        return (false, json!({"status": "error", "db": false, "version": env!("CARGO_PKG_VERSION")}));
    }
    let cfg = load_settings(&st.db).await;
    let enabled: i64 = sqlx::query_scalar("SELECT count(*) FROM networks WHERE enabled").fetch_one(&st.db).await.unwrap_or(0);
    let last: Option<DateTime<Utc>> = sqlx::query_scalar("SELECT max(ts) FROM scans").fetch_one(&st.db).await.unwrap_or(None);
    let limit = stale_after_secs(cfg.scan_interval);
    // reference: the last scan, but never before the app started (it was down, not stalled)
    let since = last.map_or(st.started_at, |l| l.max(st.started_at));
    let stalled = enabled > 0 && (now - since).num_seconds() > limit;
    let ok = !stalled;
    (
        ok,
        json!({
            "status": if ok { "ok" } else { "degraded" },
            "db": true,
            "scanning": if enabled == 0 { "no enabled network" } else if stalled { "stalled" } else { "ok" },
            "last_scan": last,
            "last_scan_age_secs": last.map(|l| (now - l).num_seconds()),
            "stale_after_secs": limit,
            "version": env!("CARGO_PKG_VERSION"),
        }),
    )
}

/// Public health endpoint for monitoring tools: 200 when healthy, 503 otherwise.
pub(crate) async fn health(State(st): State<AppState>) -> Response {
    let (ok, v) = health_status(&st, Utc::now()).await;
    (if ok { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE }, Json(v)).into_response()
}

/// Log "scanning stalled" / "scanning resumed" once per transition. Returns the current health.
pub(crate) async fn check_scan_health(st: &AppState, now: DateTime<Utc>) -> bool {
    let (ok, v) = health_status(st, now).await;
    if v["db"] != json!(true) {
        return ok; // DB errors are logged by the failing queries themselves
    }
    let was_stalled = st.scan_stalled.load(Ordering::Relaxed);
    if !ok && !was_stalled {
        st.scan_stalled.store(true, Ordering::Relaxed);
        let age = v["last_scan_age_secs"].as_i64().map(|a| format!("{a} s ago")).unwrap_or_else(|| "never".into());
        st.log.write("SYSTEM", &format!("Scanning stalled: last scan {age} (limit {} s)", v["stale_after_secs"]));
    } else if ok && was_stalled {
        st.scan_stalled.store(false, Ordering::Relaxed);
        st.log.write("SYSTEM", "Scanning resumed");
    }
    ok
}

pub(crate) async fn scan_watchdog_loop(st: AppState) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        check_scan_health(&st, Utc::now()).await;
    }
}

// ---------------- scheduled Wake-on-LAN ----------------

/// A scheduled wake that is more than this late (e.g. the app was down) is skipped.
pub(crate) const WAKE_LATE_SECS: i64 = 600;

#[derive(Debug, Clone)]
pub(crate) struct WakeSched {
    pub once_at: Option<DateTime<Utc>>,
    /// "HH:MM" for weekly schedules
    pub time_of_day: Option<String>,
    /// bit mask, Monday = bit 0 … Sunday = bit 6
    pub days: i32,
    pub enabled: bool,
    pub last_run: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

pub(crate) fn days_list(mask: i32) -> Vec<i64> {
    (1..=7).filter(|d| mask & (1 << (d - 1)) != 0).collect()
}

/// Validate a schedule: exactly one of `once_at` / `time` (+ days 1 = Mon … 7 = Sun).
/// Returns (once_at, time "HH:MM", days mask).
pub(crate) fn parse_schedule(
    once_at: Option<DateTime<Utc>>,
    time: Option<&str>,
    days: &[i64],
    require_future: bool,
) -> Result<(Option<DateTime<Utc>>, Option<String>, i32), AppError> {
    match (once_at, time.map(str::trim).filter(|t| !t.is_empty())) {
        (Some(at), None) => {
            let now = Utc::now();
            if require_future && at <= now {
                return Err(bad("The wake time must be in the future"));
            }
            if at > now + chrono::Duration::days(5 * 366) {
                return Err(bad("The wake time is too far in the future"));
            }
            Ok((Some(at), None, 0))
        }
        (None, Some(t)) => {
            let tm = NaiveTime::parse_from_str(t, "%H:%M").map_err(|_| bad("Time must be HH:MM (00:00–23:59)"))?;
            if days.is_empty() {
                return Err(bad("Select at least one day of the week"));
            }
            let mut mask = 0;
            for d in days {
                if !(1..=7).contains(d) {
                    return Err(bad("Days of the week must be 1 (Mon) – 7 (Sun)"));
                }
                mask |= 1 << (d - 1);
            }
            Ok((None, Some(tm.format("%H:%M").to_string()), mask))
        }
        (Some(_), Some(_)) => Err(bad("Use either a date and time or a weekly time, not both")),
        (None, None) => Err(bad("Enter a date and time or a weekly time")),
    }
}

fn local_at<Tz: TimeZone>(tz: &Tz, date: chrono::NaiveDate, t: NaiveTime) -> Option<DateTime<Utc>> {
    // DST gap: the time does not exist that day -> one hour later
    tz.from_local_datetime(&date.and_time(t))
        .earliest()
        .or_else(|| tz.from_local_datetime(&(date.and_time(t) + chrono::Duration::hours(1))).earliest())
        .map(|d| d.with_timezone(&Utc))
}

/// Most recent planned time at or before `now` (in the time zone of `now`).
pub(crate) fn last_occurrence<Tz: TimeZone>(s: &WakeSched, now: &DateTime<Tz>) -> Option<DateTime<Utc>> {
    let now_utc = now.with_timezone(&Utc);
    if let Some(at) = s.once_at {
        return (at <= now_utc).then_some(at);
    }
    let t = NaiveTime::parse_from_str(s.time_of_day.as_deref()?, "%H:%M").ok()?;
    let tz = now.timezone();
    let today = now.date_naive();
    (0..=7).find_map(|back| {
        let date = today - chrono::Duration::days(back);
        if s.days & (1 << date.weekday().num_days_from_monday()) == 0 {
            return None;
        }
        local_at(&tz, date, t).filter(|occ| *occ <= now_utc)
    })
}

/// Next planned time after `now`, None when nothing is planned any more.
pub(crate) fn next_occurrence<Tz: TimeZone>(s: &WakeSched, now: &DateTime<Tz>) -> Option<DateTime<Utc>> {
    if !s.enabled {
        return None;
    }
    let now_utc = now.with_timezone(&Utc);
    if let Some(at) = s.once_at {
        return (at > now_utc && s.last_run.is_none()).then_some(at);
    }
    let t = NaiveTime::parse_from_str(s.time_of_day.as_deref()?, "%H:%M").ok()?;
    let tz = now.timezone();
    let today = now.date_naive();
    (0..=7).find_map(|fwd| {
        let date = today + chrono::Duration::days(fwd);
        if s.days & (1 << date.weekday().num_days_from_monday()) == 0 {
            return None;
        }
        local_at(&tz, date, t).filter(|occ| *occ > now_utc)
    })
}

/// The occurrence that should be executed now, if any.
pub(crate) fn due_occurrence<Tz: TimeZone>(s: &WakeSched, now: &DateTime<Tz>) -> Option<DateTime<Utc>> {
    if !s.enabled {
        return None;
    }
    let occ = last_occurrence(s, now)?;
    let late = (now.with_timezone(&Utc) - occ).num_seconds();
    let not_done = s.last_run.map_or(true, |l| l < occ);
    // weekly: occurrences before the schedule was created do not count
    let after_create = s.once_at.is_some() || occ >= s.created_at;
    (late <= WAKE_LATE_SECS && not_done && after_create).then_some(occ)
}

fn sched_from_row(r: &sqlx::postgres::PgRow) -> WakeSched {
    WakeSched {
        once_at: r.get("once_at"),
        time_of_day: r.get("time_of_day"),
        days: r.get("days"),
        enabled: r.get("enabled"),
        last_run: r.get("last_run"),
        created_at: r.get("created_at"),
    }
}

fn sched_json(id: i32, s: &WakeSched) -> Value {
    let now = chrono::Local::now();
    json!({
        "id": id,
        "kind": if s.once_at.is_some() { "once" } else { "weekly" },
        "once_at": s.once_at, "time": s.time_of_day, "days": days_list(s.days),
        "enabled": s.enabled, "last_run": s.last_run,
        "next_run": next_occurrence(s, &now),
    })
}

const SCHED_COLS: &str = "id, device_id, once_at, time_of_day, days, enabled, last_run, created_at";

pub(crate) async fn list_wake_schedules(State(st): State<AppState>, Path(id): Path<i32>) -> ApiResult {
    device_exists(&st.db, id).await?;
    // one-time schedules whose date has passed are not shown (the scheduler removes them)
    let rows = sqlx::query(&format!(
        "SELECT {SCHED_COLS} FROM wake_schedules WHERE device_id=$1
           AND NOT (once_at IS NOT NULL AND once_at <= now() AND (NOT enabled OR last_run IS NOT NULL OR once_at < now() - make_interval(secs => $2)))
         ORDER BY id"
    ))
    .bind(id)
    .bind(WAKE_LATE_SECS as f64)
    .fetch_all(&st.db)
    .await?;
    Ok(Json(rows.iter().map(|r| sched_json(r.get("id"), &sched_from_row(r))).collect::<Vec<_>>()).into_response())
}

#[derive(Deserialize)]
pub(crate) struct SchedReq {
    once_at: Option<DateTime<Utc>>,
    time: Option<String>,
    #[serde(default)]
    days: Vec<i64>,
}

pub(crate) async fn create_wake_schedule(State(st): State<AppState>, Path(id): Path<i32>, Json(r): Json<SchedReq>) -> ApiResult {
    let mac: Option<Option<String>> = sqlx::query_scalar("SELECT mac FROM devices WHERE id=$1").bind(id).fetch_optional(&st.db).await?;
    let mac = mac.ok_or_else(|| not_found("Device not found"))?;
    if mac.as_deref().and_then(magic_packet).is_none() {
        return Err(bad("Device has no valid MAC address – Wake-on-LAN is not possible"));
    }
    let (once, time, days) = parse_schedule(r.once_at, r.time.as_deref(), &r.days, true)?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM wake_schedules WHERE device_id=$1").bind(id).fetch_one(&st.db).await?;
    if count >= 20 {
        return Err(bad("At most 20 wake schedules per device"));
    }
    let row = sqlx::query(&format!(
        "INSERT INTO wake_schedules(device_id, once_at, time_of_day, days) VALUES($1,$2,$3,$4) RETURNING {SCHED_COLS}"
    ))
    .bind(id)
    .bind(once)
    .bind(time)
    .bind(days)
    .fetch_one(&st.db)
    .await?;
    Ok(Json(sched_json(row.get("id"), &sched_from_row(&row))).into_response())
}

#[derive(Deserialize)]
pub(crate) struct SchedUpdate {
    enabled: bool,
}

pub(crate) async fn update_wake_schedule(State(st): State<AppState>, Path(id): Path<i32>, Json(r): Json<SchedUpdate>) -> ApiResult {
    // re-enabling a one-time wake that already ran or whose time passed makes no sense
    let row = sqlx::query(&format!(
        "UPDATE wake_schedules SET enabled=$2,
            -- switching a weekly wake on again counts from now: an occurrence missed while it was off is not run
            created_at = CASE WHEN $2 AND NOT enabled AND once_at IS NULL THEN now() ELSE created_at END
         WHERE id=$1 AND (NOT $2 OR once_at IS NULL OR (once_at > now() AND last_run IS NULL))
         RETURNING {SCHED_COLS}"
    ))
    .bind(id)
    .bind(r.enabled)
    .fetch_optional(&st.db)
    .await?;
    match row {
        Some(row) => Ok(Json(sched_json(row.get("id"), &sched_from_row(&row))).into_response()),
        None => {
            let exists: Option<i32> = sqlx::query_scalar("SELECT id FROM wake_schedules WHERE id=$1").bind(id).fetch_optional(&st.db).await?;
            Err(if exists.is_some() { bad("This one-time wake is in the past – create a new one") } else { not_found("Wake schedule not found") })
        }
    }
}

pub(crate) async fn delete_wake_schedule(State(st): State<AppState>, Path(id): Path<i32>) -> ApiResult {
    if sqlx::query("DELETE FROM wake_schedules WHERE id=$1").bind(id).execute(&st.db).await?.rows_affected() == 0 {
        return Err(not_found("Wake schedule not found"));
    }
    Ok(Json(json!({"ok": true})).into_response())
}

/// Execute due wake schedules. Returns the number of wakes attempted.
/// Execute due wake schedules and remove one-time schedules whose date has passed
/// (after they ran, or when they were missed / switched off) – each removal is logged.
/// Returns the number of wakes attempted.
pub(crate) async fn run_due_wakes<Tz: TimeZone>(st: &AppState, now: &DateTime<Tz>) -> Result<usize, sqlx::Error> {
    let rows = sqlx::query(&format!(
        "SELECT {}, COALESCE(d.alias, d.hostname, d.ip) AS name FROM wake_schedules w JOIN devices d ON d.id = w.device_id ORDER BY w.id",
        SCHED_COLS.split(", ").map(|c| format!("w.{c}")).collect::<Vec<_>>().join(", ")
    ))
    .fetch_all(&st.db)
    .await?;
    let now_utc = now.with_timezone(&Utc);
    let fmt = |t: DateTime<Utc>| t.with_timezone(&chrono::Local).format("%d-%m-%Y %H:%M").to_string();
    let mut n = 0;
    for r in &rows {
        let s = sched_from_row(r);
        let (id, dev, name): (i32, i32, String) = (r.get("id"), r.get("device_id"), r.get("name"));
        if let Some(occ) = due_occurrence(&s, now) {
            // mark first: a failing send is not retried every few seconds
            sqlx::query("UPDATE wake_schedules SET last_run=$2 WHERE id=$1").bind(id).bind(now_utc).execute(&st.db).await?;
            n += 1;
            let when = fmt(occ);
            match send_wol(&st.db, dev).await {
                Ok((name, mac)) => st.log.write("WAKE", &format!("Scheduled wake ({when}): Wake-on-LAN sent to {name} (MAC {mac})")),
                Err(e) => st.log.write("WAKE", &format!("Scheduled wake ({when}) of {name} (device #{dev}) failed: {}", e.1)),
            }
            if s.once_at.is_some() {
                sqlx::query("DELETE FROM wake_schedules WHERE id=$1").bind(id).execute(&st.db).await?;
                st.log.write("WAKE", &format!("One-time wake schedule of {name} ({when}) removed – it has run"));
            }
            continue;
        }
        // one-time schedule in the past that will not run any more: switched off, already run,
        // or missed by more than the allowed delay (the app was not running)
        if let Some(at) = s.once_at {
            let late = (now_utc - at).num_seconds();
            if at <= now_utc && (!s.enabled || s.last_run.is_some() || late > WAKE_LATE_SECS) {
                sqlx::query("DELETE FROM wake_schedules WHERE id=$1").bind(id).execute(&st.db).await?;
                let why = if s.last_run.is_some() {
                    "it has run"
                } else if !s.enabled {
                    "the date has passed, it was switched off"
                } else {
                    "the date has passed without waking (the app was not running)"
                };
                st.log.write("WAKE", &format!("One-time wake schedule of {name} ({}) removed – {why}", fmt(at)));
            }
        }
    }
    Ok(n)
}

pub(crate) async fn wake_scheduler_loop(st: AppState) {
    loop {
        if let Err(e) = run_due_wakes(&st, &chrono::Local::now()).await {
            tracing::error!("wake scheduler: {e}");
        }
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}
