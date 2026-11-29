use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::{Path, Query, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use chrono::{DateTime, Utc};
use rand::{distributions::Alphanumeric, Rng};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, Executor, PgPool, Row};
use std::{sync::Arc, time::Duration};
use tokio::sync::Notify;

mod eventlog;
use eventlog::EventLog;
mod features;
use features::*;
mod archive;
mod lldp;
use lldp::*;
mod netwatch;
use netwatch::*;

#[derive(Clone)]
struct AppState {
    db: PgPool,
    scan_now: Arc<Notify>,
    log: Arc<EventLog>,
    /// short-lived cache for the expensive "activity by hour of day" aggregate, keyed by network filter
    by_hour_cache: Arc<std::sync::Mutex<std::collections::HashMap<Option<i32>, (std::time::Instant, Vec<f64>)>>>,
    /// when the app started (scan watchdog grace at startup)
    started_at: DateTime<Utc>,
    /// scan watchdog state: true while scanning is considered stalled (logged once per transition)
    scan_stalled: Arc<std::sync::atomic::AtomicBool>,
    /// directory of the automatic daily backups (next to the event log by default)
    backup_dir: std::path::PathBuf,
    /// wakes the backup loop after the backup settings changed
    backup_now: Arc<Notify>,
    /// wakes the internet check after its settings changed
    internet_now: Arc<Notify>,
    /// state of the LLDP/CDP listener ("listening", "not started", "not available: …")
    lldp_status: Arc<std::sync::Mutex<String>>,
}

impl AppState {
    fn new(db: PgPool, log: EventLog) -> Self {
        let backup_dir = std::env::var("BACKUP_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| log.path().parent().map(|p| p.join("backups")).unwrap_or_else(|| "backups".into()));
        AppState {
            db,
            scan_now: Arc::new(Notify::new()),
            log: Arc::new(log),
            by_hour_cache: Default::default(),
            started_at: Utc::now(),
            scan_stalled: Default::default(),
            backup_dir,
            backup_now: Arc::new(Notify::new()),
            internet_now: Arc::new(Notify::new()),
            lldp_status: Arc::new(std::sync::Mutex::new("not started".into())),
        }
    }
}

const BY_HOUR_TTL: Duration = Duration::from_secs(300);
const NMAP_TIMEOUT: Duration = Duration::from_secs(600);
const PING_TIMEOUT: Duration = Duration::from_secs(5);
const PING_CONCURRENCY: usize = 32;

type ApiResult = Result<Response, AppError>;

#[derive(Debug)]
struct AppError(StatusCode, String);
impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}
impl From<sqlx::Error> for AppError {
    fn from(e: sqlx::Error) -> Self {
        tracing::error!("db: {e}");
        #[cfg(test)]
        eprintln!("db error: {e}");
        AppError(StatusCode::INTERNAL_SERVER_ERROR, "Database error".into())
    }
}
fn not_found(msg: &str) -> AppError {
    AppError(StatusCode::NOT_FOUND, msg.into())
}

fn bad(msg: &str) -> AppError {
    AppError(StatusCode::BAD_REQUEST, msg.into())
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_sessions (
    token TEXT PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS networks (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    cidr TEXT NOT NULL UNIQUE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS devices (
    id SERIAL PRIMARY KEY,
    device_key TEXT UNIQUE NOT NULL,
    mac TEXT,
    ip TEXT NOT NULL,
    hostname TEXT,
    vendor TEXT,
    alias TEXT,
    network_id INT REFERENCES networks(id) ON DELETE SET NULL,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS presence (
    id BIGSERIAL PRIMARY KEY,
    device_id INT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    start_ts TIMESTAMPTZ NOT NULL,
    end_ts TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS presence_dev_idx ON presence(device_id, end_ts DESC);
CREATE INDEX IF NOT EXISTS presence_time_idx ON presence(start_ts, end_ts);
CREATE INDEX IF NOT EXISTS presence_end_idx ON presence(end_ts);
CREATE TABLE IF NOT EXISTS scans (
    id BIGSERIAL PRIMARY KEY,
    network_id INT REFERENCES networks(id) ON DELETE CASCADE,
    ts TIMESTAMPTZ NOT NULL DEFAULT now(),
    online_count INT NOT NULL,
    duration_ms INT NOT NULL
);
CREATE INDEX IF NOT EXISTS scans_ts_idx ON scans(ts);
ALTER TABLE devices ADD COLUMN IF NOT EXISTS note TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS watch BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS ping BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS state_online BOOLEAN;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS approved BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS ping_fail INT NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS ping_down BOOLEAN NOT NULL DEFAULT FALSE;
DROP TABLE IF EXISTS device_aliases;
CREATE TABLE IF NOT EXISTS ping_results (
    id BIGSERIAL PRIMARY KEY,
    device_id INT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ts TIMESTAMPTZ NOT NULL DEFAULT now(),
    rtt_ms DOUBLE PRECISION
);
CREATE INDEX IF NOT EXISTS ping_dev_ts_idx ON ping_results(device_id, ts);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- IP addresses a device used (a row per change, first one when the device appeared)
CREATE TABLE IF NOT EXISTS ip_history (
    id BIGSERIAL PRIMARY KEY,
    device_id INT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ip_history_dev_idx ON ip_history(device_id, ts DESC);
CREATE INDEX IF NOT EXISTS ip_history_ip_idx ON ip_history(ip);
-- Wake-on-LAN schedules: once (once_at) or weekly (time_of_day 'HH:MM' + days bit mask, Mon = bit 0)
CREATE TABLE IF NOT EXISTS wake_schedules (
    id SERIAL PRIMARY KEY,
    device_id INT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    once_at TIMESTAMPTZ,
    time_of_day TEXT,
    days INT NOT NULL DEFAULT 0,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_run TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS wake_schedules_dev_idx ON wake_schedules(device_id);
-- managed network devices announcing themselves via LLDP / CDP
CREATE TABLE IF NOT EXISTS lldp_neighbors (
    protocol TEXT NOT NULL,
    chassis_id TEXT NOT NULL,
    src_mac TEXT NOT NULL,
    name TEXT,
    description TEXT,
    port_id TEXT,
    port_desc TEXT,
    mgmt_ip TEXT,
    capabilities TEXT[] NOT NULL DEFAULT '{}',
    ttl INT NOT NULL DEFAULT 120,
    interface TEXT,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (protocol, chassis_id)
);
-- internet connectivity checks and outages
CREATE TABLE IF NOT EXISTS internet_checks (
    id BIGSERIAL PRIMARY KEY,
    ts TIMESTAMPTZ NOT NULL,
    gateway_ms DOUBLE PRECISION,
    cf_ms DOUBLE PRECISION,
    google_ms DOUBLE PRECISION,
    best_ms DOUBLE PRECISION,
    results JSONB,
    dns_ms DOUBLE PRECISION,
    internet_ok BOOLEAN NOT NULL,
    dns_ok BOOLEAN NOT NULL
);
CREATE INDEX IF NOT EXISTS internet_checks_ts_idx ON internet_checks(ts);
-- 0.19: indexes for lookups by IP / MAC (IP conflicts, ping targets, LLDP), per-network scans and the ping retention
CREATE INDEX IF NOT EXISTS devices_ip_idx ON devices(ip);
CREATE INDEX IF NOT EXISTS devices_mac_idx ON devices(mac);
CREATE INDEX IF NOT EXISTS scans_net_ts_idx ON scans(network_id, ts DESC);
CREATE INDEX IF NOT EXISTS ping_ts_brin ON ping_results USING brin(ts);
-- 0.17 -> 0.18: configurable targets
ALTER TABLE internet_checks ADD COLUMN IF NOT EXISTS best_ms DOUBLE PRECISION;
ALTER TABLE internet_checks ADD COLUMN IF NOT EXISTS results JSONB;
CREATE TABLE IF NOT EXISTS internet_outages (
    id BIGSERIAL PRIMARY KEY,
    kind TEXT NOT NULL,
    cause TEXT NOT NULL,
    start_ts TIMESTAMPTZ NOT NULL,
    end_ts TIMESTAMPTZ
);
-- open TCP ports found by the periodic port scan
ALTER TABLE devices ADD COLUMN IF NOT EXISTS ports_scanned_at TIMESTAMPTZ;
-- last port scan attempt (also when the device did not answer)
ALTER TABLE devices ADD COLUMN IF NOT EXISTS ports_attempted_at TIMESTAMPTZ;
UPDATE devices SET ports_attempted_at = ports_scanned_at WHERE ports_attempted_at IS NULL AND ports_scanned_at IS NOT NULL;
CREATE TABLE IF NOT EXISTS device_ports (
    device_id INT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    port INT NOT NULL,
    proto TEXT NOT NULL,
    service TEXT,
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (device_id, port, proto)
);
"#;

fn hash_password(pw: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default().hash_password(pw.as_bytes(), &salt).unwrap().to_string()
}
fn verify_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
        .unwrap_or(false)
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Settings {
    scan_interval: i64,
    offline_after_misses: i64,
    retention_days: i64,
    ping_interval: i64,
    ping_fail_threshold: i64,
    /// delete unknown (not approved, not monitored) devices not seen for this many days; 0 = off
    cleanup_unknown_days: i64,
    /// LLDP / CDP: a network device is active while it was heard within this many seconds; 0 = not listening
    lldp_timeout: i64,
    /// port scan of every online device every N hours; 0 = off
    port_scan_hours: i64,
    /// duration of the last scan round over all networks (s) – the real gap between two sightings
    /// is the pause plus this time
    round_secs: i64,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { scan_interval: 60, offline_after_misses: 3, retention_days: 365, ping_interval: 30, ping_fail_threshold: 3, cleanup_unknown_days: 0, lldp_timeout: 120, port_scan_hours: 24, round_secs: 0 }
    }
}

impl Settings {
    /// seconds after the last sighting during which a device is still considered connected
    fn grace(&self) -> i64 {
        (self.scan_interval + self.round_secs) * self.offline_after_misses + 15
    }
}

/// All settings in a single query; missing / invalid values fall back to defaults.
async fn load_settings(db: &PgPool) -> Settings {
    let mut s = Settings::default();
    // + the duration of the latest scan of every network within the last hour (still one query)
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT key, value FROM settings
         UNION ALL
         SELECT '_round_ms', COALESCE(SUM(duration_ms), 0)::text FROM (
            SELECT DISTINCT ON (network_id) duration_ms FROM scans
            WHERE ts > now() - interval '1 hour' ORDER BY network_id, ts DESC) last",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for (k, v) in rows {
        let Ok(v) = v.parse::<i64>() else { continue };
        match k.as_str() {
            "scan_interval" => s.scan_interval = v,
            "offline_after_misses" => s.offline_after_misses = v,
            "retention_days" => s.retention_days = v,
            "ping_interval" => s.ping_interval = v,
            "ping_fail_threshold" => s.ping_fail_threshold = v,
            "cleanup_unknown_days" => s.cleanup_unknown_days = v,
            "lldp_timeout" => s.lldp_timeout = v,
            "port_scan_hours" => s.port_scan_hours = v,
            "_round_ms" => s.round_secs = (v.max(0) + 999) / 1000,
            _ => {}
        }
    }
    s
}

/// seconds after the last sighting during which a device is still considered connected
async fn grace_secs(db: &PgPool) -> i64 {
    load_settings(db).await.grace()
}

fn main() {
    // TZ must be set before any thread exists (setenv is not thread-safe)
    let tz = std::env::var("APP_TZ").unwrap_or_else(|_| "Europe/Bratislava".into());
    // log file / CSV times (chrono::Local) must use the same zone as the statistics in the DB
    if std::env::var("TZ").ok().as_deref() != Some(tz.as_str()) {
        std::env::set_var("TZ", &tz);
    }
    tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime").block_on(run(tz));
}

async fn run(tz: String) {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();

    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let bind = std::env::var("BIND").unwrap_or_else(|_| "0.0.0.0:8011".into());

    // the DB container may still be starting -> retry instead of crashing
    let mut attempt = 0;
    let db = loop {
        match connect_db(&url, &tz).await {
            Ok(db) => break db,
            Err(e) if attempt < 30 => {
                attempt += 1;
                tracing::warn!("DB connect failed ({e}), retry {attempt}/30 in 2 s");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(e) => panic!("DB connect: {e}"),
        }
    };

    init_db(&db).await.expect("schema");

    let log_file = std::env::var("LOG_FILE").unwrap_or_else(|_| "/data/events.log".into());
    let state = AppState::new(db, EventLog::new(log_file));
    state.log.write("SYSTEM", "Devices Monitor started");
    tokio::spawn(scanner_loop(state.clone()));
    tokio::spawn(pinger_loop(state.clone()));
    tokio::spawn(wake_scheduler_loop(state.clone()));
    tokio::spawn(scan_watchdog_loop(state.clone()));
    tokio::spawn(auto_backup_loop(state.clone()));
    tokio::spawn(lldp_listener(state.clone()));
    tokio::spawn(internet_loop(state.clone()));
    tokio::spawn(port_scan_loop(state.clone()));
    let app = build_app(state);

    let listener = tokio::net::TcpListener::bind(&bind).await.unwrap();
    tracing::info!("listening on {bind}");
    axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()).await.unwrap();
    tracing::info!("shut down");
}

async fn shutdown_signal() {
    let ctrl_c = async { let _ = tokio::signal::ctrl_c().await; };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
}

/// Connection pool. JIT is disabled: our small analytical queries get bad row estimates
/// (generate_series) and JIT compilation then costs ~250 ms per query while execution takes ~10 ms.
async fn connect_db(url: &str, tz: &str) -> Result<PgPool, sqlx::Error> {
    let tz = tz.replace('\'', "");
    PgPoolOptions::new()
        // 8 background loops + HTTP requests
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(10))
        .after_connect(move |conn, _| {
            let tz = tz.clone();
            Box::pin(async move {
                conn.execute(format!("SET TIME ZONE '{tz}'; SET jit = off;").as_str()).await?;
                Ok(())
            })
        })
        .connect(url)
        .await
}

async fn init_db(db: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(SCHEMA).execute(db).await?;
    // devices from before 0.12 have no IP history yet -> start it with the current IP
    sqlx::query("INSERT INTO ip_history(device_id, ip, ts) SELECT d.id, d.ip, d.first_seen FROM devices d WHERE NOT EXISTS (SELECT 1 FROM ip_history h WHERE h.device_id=d.id)")
        .execute(db)
        .await?;

    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users").fetch_one(db).await?;
    if users == 0 {
        sqlx::query("INSERT INTO users(username,password_hash) VALUES('admin',$1)")
            .bind(hash_password("admin"))
            .execute(db)
            .await?;
        tracing::info!("created default user admin/admin");
    }
    let nets: i64 = sqlx::query_scalar("SELECT count(*) FROM networks").fetch_one(db).await?;
    if nets == 0 {
        sqlx::query("INSERT INTO networks(name,cidr) VALUES('Home network','192.168.1.0/24')")
            .execute(db)
            .await?;
    }
    sqlx::query("INSERT INTO settings(key,value) VALUES('scan_interval','60'),('offline_after_misses','3'),('ping_interval','30'),('ping_fail_threshold','3') ON CONFLICT DO NOTHING")
        .execute(db)
        .await?;
    Ok(())
}

fn build_app(state: AppState) -> Router {
    let protected = Router::new()
        .route("/api/me", get(me))
        .route("/api/logout", post(logout))
        .route("/api/password", post(change_password))
        .route("/api/networks", get(list_networks).post(create_network))
        .route("/api/networks/:id", put(update_network).delete(delete_network))
        .route("/api/devices", get(list_devices))
        .route("/api/devices/:id", put(update_device).delete(delete_device))
        .route("/api/devices/:id/history", get(device_history))
        .route("/api/devices/:id/sessions", get(device_sessions))
        .route("/api/devices/:id/wake", post(wake_device))
        .route("/api/devices/:id/timeline", get(device_timeline))
                .route("/api/devices/approve", post(approve_devices))
        .route("/api/devices/:id/ping", get(device_ping))
        .route("/api/devices/:id/stats", get(device_stats_api))
        .route("/api/devices/:id/export.csv", get(device_export_csv))
        .route("/api/devices/:id/ips", get(device_ips))
        .route("/api/devices/:id/wake-schedules", get(list_wake_schedules).post(create_wake_schedule))
        .route("/api/wake-schedules/:id", put(update_wake_schedule).delete(delete_wake_schedule))
        .route("/api/devices/delete", post(delete_devices))
        .route("/api/backup", get(backup))
        .route("/api/backups", get(list_backups))
        .route("/api/backups/:name", get(download_backup))
        .route("/api/backups/run", post(backup_now))
        .route("/api/backups/:name/restore", post(restore_stored))
        .route("/api/backup.zip", get(download_archive))
        .route("/api/backup-settings", get(get_backup_settings).put(put_backup_settings))
        .route("/api/fs/dirs", get(list_dirs))
        .route("/api/neighbors", get(list_neighbors))
        .route("/api/internet", get(internet_status))
        .route("/api/internet-settings", get(get_internet_settings).put(put_internet_settings))
        .route("/api/devices/:id/ports", get(device_ports))
        .route("/api/devices/:id/portscan", post(scan_device_ports))
        .route("/api/restore", post(restore).layer(axum::extract::DefaultBodyLimit::max(512 * 1024 * 1024)))
        .route("/api/export.csv", get(export_csv))
        .route("/api/log", get(read_log))
        .route("/api/log/download", get(download_log))
        .route("/api/stats", get(stats))
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/scan", post(trigger_scan))
        .route("/api/ui", put(put_ui))
        .layer(middleware::from_fn_with_state(state.clone(), require_auth));

    Router::new()
        .route("/", get(|| async { Html(include_str!("../static/index.html")) }))
        .route("/api/login", post(login))
        .route("/api/ui", get(get_ui))
        .route("/api/health", get(health))
        .merge(protected)
        .with_state(state)
}

// ---------------- auth ----------------

#[derive(Clone)]
struct CurrentUser {
    id: i32,
    username: String,
}

/// Changing requests must come from this app's own page: a browser marks cross-site requests
/// (Sec-Fetch-Site) and sends their Origin. Clients without these headers (curl, scripts) are allowed.
fn cross_site(req: &Request) -> bool {
    if matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS) {
        return false;
    }
    let h = req.headers();
    if let Some(site) = h.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        return !matches!(site, "same-origin" | "none");
    }
    match (h.get(axum::http::header::ORIGIN).and_then(|v| v.to_str().ok()), h.get(axum::http::header::HOST).and_then(|v| v.to_str().ok())) {
        (Some(origin), Some(host)) => origin.split("://").nth(1) != Some(host),
        _ => false,
    }
}

async fn require_auth(State(st): State<AppState>, jar: CookieJar, mut req: Request, next: Next) -> Response {
    if cross_site(&req) {
        return AppError(StatusCode::FORBIDDEN, "Cross-site request blocked".into()).into_response();
    }
    if let Some(c) = jar.get("sid") {
        if let Ok(Some(row)) = sqlx::query(
            "SELECT u.id, u.username FROM auth_sessions s JOIN users u ON u.id=s.user_id WHERE s.token=$1 AND s.expires_at > now()",
        )
        .bind(c.value())
        .fetch_optional(&st.db)
        .await
        {
            req.extensions_mut().insert(CurrentUser { id: row.get(0), username: row.get(1) });
            return next.run(req).await;
        }
    }
    AppError(StatusCode::UNAUTHORIZED, "Not signed in".into()).into_response()
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

async fn login(State(st): State<AppState>, jar: CookieJar, Json(r): Json<LoginReq>) -> Result<(CookieJar, Json<Value>), AppError> {
    let row = sqlx::query("SELECT id, password_hash FROM users WHERE username=$1")
        .bind(&r.username)
        .fetch_optional(&st.db)
        .await?;
    // argon2 verification is CPU heavy (~50 ms): run it off the async worker threads
    let ok = match row.as_ref() {
        Some(row) => {
            let (pw, hash): (String, String) = (r.password.clone(), row.get(1));
            tokio::task::spawn_blocking(move || verify_password(&pw, &hash)).await.unwrap_or(false)
        }
        None => false,
    };
    if !ok {
        // slow down password guessing
        tokio::time::sleep(Duration::from_millis(400)).await;
        return Err(AppError(StatusCode::UNAUTHORIZED, "Invalid username or password".into()));
    }
    let row = row.unwrap();
    let token: String = rand::thread_rng().sample_iter(&Alphanumeric).take(48).map(char::from).collect();
    sqlx::query("DELETE FROM auth_sessions WHERE expires_at < now()").execute(&st.db).await?;
    sqlx::query("INSERT INTO auth_sessions(token,user_id,expires_at) VALUES($1,$2, now() + interval '30 days')")
        .bind(&token)
        .bind(row.get::<i32, _>(0))
        .execute(&st.db)
        .await?;
    let cookie = Cookie::build(("sid", token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(time_days(30))
        .build();
    Ok((jar.add(cookie), Json(json!({"ok": true}))))
}

fn time_days(d: i64) -> time::Duration {
    time::Duration::days(d)
}

async fn logout(State(st): State<AppState>, jar: CookieJar) -> Result<(CookieJar, Json<Value>), AppError> {
    if let Some(c) = jar.get("sid") {
        sqlx::query("DELETE FROM auth_sessions WHERE token=$1").bind(c.value()).execute(&st.db).await?;
    }
    Ok((jar.remove(Cookie::build("sid").path("/")), Json(json!({"ok": true}))))
}

async fn me(axum::Extension(u): axum::Extension<CurrentUser>) -> Json<Value> {
    Json(json!({"username": u.username}))
}

#[derive(Deserialize)]
struct PwReq {
    old_password: String,
    new_password: String,
}

async fn change_password(State(st): State<AppState>, jar: CookieJar, axum::Extension(u): axum::Extension<CurrentUser>, Json(r): Json<PwReq>) -> ApiResult {
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id=$1").bind(u.id).fetch_one(&st.db).await?;
    let old = r.old_password.clone();
    if !tokio::task::spawn_blocking(move || verify_password(&old, &hash)).await.unwrap_or(false) {
        tokio::time::sleep(Duration::from_millis(400)).await;
        return Err(bad("Current password is incorrect"));
    }
    if r.new_password.chars().count() < 4 {
        return Err(bad("New password must be at least 4 characters"));
    }
    let pw = r.new_password.clone();
    let new_hash = tokio::task::spawn_blocking(move || hash_password(&pw)).await.map_err(|e| bad(&e.to_string()))?;
    sqlx::query("UPDATE users SET password_hash=$1 WHERE id=$2").bind(new_hash).bind(u.id).execute(&st.db).await?;
    // sign out all other sessions of this user (e.g. a forgotten browser elsewhere)
    let current = jar.get("sid").map(|c| c.value().to_string()).unwrap_or_default();
    sqlx::query("DELETE FROM auth_sessions WHERE user_id=$1 AND token<>$2").bind(u.id).bind(current).execute(&st.db).await?;
    Ok(Json(json!({"ok": true})).into_response())
}

// ---------------- networks ----------------

#[derive(Deserialize)]
struct NetReq {
    name: String,
    cidr: String,
    enabled: Option<bool>,
}

fn validate_cidr(c: &str) -> Result<String, AppError> {
    let net: ipnet::Ipv4Net = c.trim().parse().map_err(|_| bad("Invalid network range (e.g. 192.168.1.0/24)"))?;
    if net.prefix_len() < 16 {
        return Err(bad("Range is too large (minimum /16)"));
    }
    Ok(net.trunc().to_string())
}

async fn list_networks(State(st): State<AppState>) -> ApiResult {
    let g = grace_secs(&st.db).await;
    let rows = sqlx::query(
        "SELECT n.id, n.name, n.cidr, n.enabled,
           (SELECT count(*) FROM devices d WHERE d.network_id=n.id) AS total,
           (SELECT count(*) FROM devices d WHERE d.network_id=n.id AND d.last_seen > now() - make_interval(secs => $1)) AS online,
           (SELECT max(ts) FROM scans s WHERE s.network_id=n.id) AS last_scan
         FROM networks n ORDER BY n.id",
    )
    .bind(g as f64)
    .fetch_all(&st.db)
    .await?;
    let v: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({"id": r.get::<i32,_>(0), "name": r.get::<String,_>(1), "cidr": r.get::<String,_>(2),
                   "enabled": r.get::<bool,_>(3), "total": r.get::<i64,_>(4), "online": r.get::<i64,_>(5),
                   "last_scan": r.get::<Option<DateTime<Utc>>,_>(6)})
        })
        .collect();
    Ok(Json(v).into_response())
}

async fn create_network(State(st): State<AppState>, Json(r): Json<NetReq>) -> ApiResult {
    let cidr = validate_cidr(&r.cidr)?;
    let name = if r.name.trim().is_empty() { cidr.clone() } else { r.name.trim().to_string() };
    let res = sqlx::query("INSERT INTO networks(name,cidr,enabled) VALUES($1,$2,$3) ON CONFLICT (cidr) DO NOTHING")
        .bind(name)
        .bind(&cidr)
        .bind(r.enabled.unwrap_or(true))
        .execute(&st.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(bad("This network already exists"));
    }
    st.scan_now.notify_one();
    Ok(Json(json!({"ok": true})).into_response())
}

async fn update_network(State(st): State<AppState>, Path(id): Path<i32>, Json(r): Json<NetReq>) -> ApiResult {
    let cidr = validate_cidr(&r.cidr)?;
    let name = if r.name.trim().is_empty() { cidr.clone() } else { r.name.trim().to_string() };
    let res = sqlx::query("UPDATE networks SET name=$1, cidr=$2, enabled=$3 WHERE id=$4")
        .bind(name)
        .bind(cidr)
        .bind(r.enabled.unwrap_or(true))
        .bind(id)
        .execute(&st.db)
        .await
        .map_err(|_| bad("Could not save network (duplicate range?)"))?;
    if res.rows_affected() == 0 {
        return Err(not_found("Network not found"));
    }
    st.scan_now.notify_one();
    Ok(Json(json!({"ok": true})).into_response())
}

async fn delete_network(State(st): State<AppState>, Path(id): Path<i32>) -> ApiResult {
    if sqlx::query("DELETE FROM networks WHERE id=$1").bind(id).execute(&st.db).await?.rows_affected() == 0 {
        return Err(not_found("Network not found"));
    }
    Ok(Json(json!({"ok": true})).into_response())
}

// ---------------- devices ----------------

const PERIOD_SQL: &str = "(CASE $2::text
    WHEN 'day' THEN date_trunc('day', now())
    WHEN 'week' THEN date_trunc('week', now())
    WHEN 'month' THEN date_trunc('month', now())
    WHEN 'year' THEN date_trunc('year', now())
    WHEN '24h' THEN now() - interval '24 hours'
    WHEN '7d' THEN now() - interval '7 days'
    WHEN '30d' THEN now() - interval '30 days'
    ELSE 'epoch'::timestamptz END)";

fn norm_period(p: Option<String>) -> String {
    match p.as_deref() {
        Some(x @ ("day" | "week" | "month" | "year" | "24h" | "7d" | "30d" | "all")) => x.to_string(),
        _ => "day".into(),
    }
}

#[derive(Deserialize)]
struct DevQuery {
    period: Option<String>,
    network: Option<i32>,
}

async fn list_devices(State(st): State<AppState>, Query(q): Query<DevQuery>) -> ApiResult {
    let period = norm_period(q.period);
    let v = fetch_devices(&st.db, &period, q.network).await?;
    Ok(Json(json!({"period": period, "devices": v})).into_response())
}

async fn fetch_devices(db: &PgPool, period: &str, network: Option<i32>) -> Result<Vec<Value>, AppError> {
    fetch_devices_where(db, period, network, None).await
}

async fn fetch_devices_where(db: &PgPool, period: &str, network: Option<i32>, only: Option<i32>) -> Result<Vec<Value>, AppError> {
    let g = grace_secs(db).await;
    let sql = format!(
        "WITH ps AS (SELECT {PERIOD_SQL} AS s),
         -- connected time of all devices in one pass (instead of one sub-query per device)
         conn AS (SELECT p.device_id, SUM(EXTRACT(EPOCH FROM (LEAST(p.end_ts, now()) - GREATEST(p.start_ts, ps.s)))) AS secs
                  FROM presence p CROSS JOIN ps
                  WHERE p.end_ts > ps.s AND ($4::int IS NULL OR p.device_id=$4)
                  GROUP BY p.device_id)
         SELECT d.id, d.mac, d.ip, d.hostname, d.vendor, d.alias, d.network_id, n.name,
                d.first_seen, d.last_seen,
                d.last_seen > now() - make_interval(secs => $1) AS online,
                COALESCE(conn.secs, 0)::float8 AS secs,
                (SELECT p.start_ts FROM presence p WHERE p.device_id=d.id ORDER BY p.end_ts DESC LIMIT 1) AS cur_start,
                d.note, d.watch, d.ping, d.approved, d.ping_down,
                -- another online device answered with the same IP in the same scan
                (d.last_seen > now() - make_interval(secs => $1) AND EXISTS (
                    SELECT 1 FROM devices o WHERE o.ip=d.ip AND o.id<>d.id AND o.last_seen > now() - make_interval(secs => $1)
                      AND abs(EXTRACT(EPOCH FROM o.last_seen - d.last_seen)) < 5)) AS ip_conflict,
                EXISTS (SELECT 1 FROM wake_schedules w WHERE w.device_id=d.id AND w.enabled) AS wake_scheduled,
                -- what the device announces itself as via LLDP / CDP (switch, access point, router …)
                COALESCE((SELECT n.capabilities FROM lldp_neighbors n
                          WHERE n.src_mac = d.mac OR n.chassis_id = d.mac OR (n.mgmt_ip IS NOT NULL AND n.mgmt_ip = d.ip)
                          ORDER BY n.last_seen DESC LIMIT 1), '{{}}') AS net_caps
         FROM devices d LEFT JOIN conn ON conn.device_id=d.id LEFT JOIN networks n ON n.id=d.network_id
         WHERE ($3::int IS NULL OR d.network_id=$3) AND ($4::int IS NULL OR d.id=$4)
         ORDER BY online DESC, secs DESC, d.ip"
    );
    let rows = sqlx::query(&sql).bind(g as f64).bind(period).bind(network).bind(only).fetch_all(db).await?;
    let v: Vec<Value> = rows
        .iter()
        .map(|r| {
            let online: bool = r.get(10);
            json!({
                "id": r.get::<i32,_>(0), "mac": r.get::<Option<String>,_>(1), "ip": r.get::<String,_>(2),
                "hostname": r.get::<Option<String>,_>(3), "vendor": r.get::<Option<String>,_>(4),
                "alias": r.get::<Option<String>,_>(5), "network_id": r.get::<Option<i32>,_>(6),
                "network": r.get::<Option<String>,_>(7), "first_seen": r.get::<DateTime<Utc>,_>(8),
                "last_seen": r.get::<DateTime<Utc>,_>(9), "online": online,
                "connected_secs": r.get::<f64,_>(11),
                "note": r.get::<Option<String>,_>(13),
                "watch": r.get::<bool,_>(14), "ping": r.get::<bool,_>(15),
                "approved": r.get::<bool,_>(16), "ping_down": r.get::<bool,_>(17),
                "ip_conflict": r.get::<bool,_>(18), "wake_scheduled": r.get::<bool,_>(19),
                "net_caps": r.get::<Vec<String>,_>(20),
                "random_mac": r.get::<Option<String>,_>(1).as_deref().map(is_random_mac).unwrap_or(false),
                "online_since": if online { r.get::<Option<DateTime<Utc>>,_>(12) } else { None },
            })
        })
        .collect();
    Ok(v)
}

#[derive(Deserialize)]
struct DevUpdate {
    alias: Option<String>,
    note: Option<String>,
    watch: Option<bool>,
    ping: Option<bool>,
    approved: Option<bool>,
}

async fn update_device(State(st): State<AppState>, Path(id): Path<i32>, Json(r): Json<DevUpdate>) -> ApiResult {
    // name + note live on the device row, which is keyed by MAC address -> they follow the device across IP changes.
    // Only fields present in the request are changed; an empty string clears alias/note.
    let clean = |v: String| Some(v.trim().to_string()).filter(|a| !a.is_empty());
    if sqlx::query_scalar::<_, i32>("SELECT id FROM devices WHERE id=$1").bind(id).fetch_optional(&st.db).await?.is_none() {
        return Err(not_found("Device not found"));
    }
    if let Some(a) = r.alias {
        sqlx::query("UPDATE devices SET alias=$1 WHERE id=$2").bind(clean(a)).bind(id).execute(&st.db).await?;
    }
    if let Some(n) = r.note {
        sqlx::query("UPDATE devices SET note=$1 WHERE id=$2").bind(clean(n)).bind(id).execute(&st.db).await?;
    }
    if let Some(w) = r.watch {
        // remember the current state so that only subsequent changes are logged
        let g = grace_secs(&st.db).await;
        sqlx::query(
            "UPDATE devices SET watch=$1,
               state_online = CASE WHEN $1 THEN last_seen > now() - make_interval(secs => $2) ELSE NULL END
             WHERE id=$3 AND watch IS DISTINCT FROM $1",
        )
        .bind(w)
        .bind(g as f64)
        .bind(id)
        .execute(&st.db)
        .await?;
    }
    if let Some(p) = r.ping {
        // only a real change resets the failure counter (the UI sends all flags together)
        sqlx::query("UPDATE devices SET ping=$1, ping_fail=0, ping_down=FALSE WHERE id=$2 AND ping IS DISTINCT FROM $1").bind(p).bind(id).execute(&st.db).await?;
    }
    if let Some(a) = r.approved {
        sqlx::query("UPDATE devices SET approved=$1 WHERE id=$2").bind(a).bind(id).execute(&st.db).await?;
    }
    Ok(Json(json!({"ok": true})).into_response())
}

async fn delete_device(State(st): State<AppState>, Path(id): Path<i32>) -> ApiResult {
    if sqlx::query("DELETE FROM devices WHERE id=$1").bind(id).execute(&st.db).await?.rows_affected() == 0 {
        return Err(not_found("Device not found"));
    }
    Ok(Json(json!({"ok": true})).into_response())
}

#[derive(Deserialize)]
struct HistQuery {
    group: Option<String>,
}

async fn device_history(State(st): State<AppState>, Path(id): Path<i32>, Query(q): Query<HistQuery>) -> ApiResult {
    let (unit, span) = match q.group.as_deref() {
        Some("hour") => ("hour", "23 hours"),
        Some("week") => ("week", "11 weeks"),
        Some("month") => ("month", "11 months"),
        _ => ("day", "29 days"),
    };
    let v: Vec<Value> = overlap_buckets(&st.db, id, unit, span)
        .await?
        .iter()
        .map(|(t, secs)| json!({"t": t, "secs": secs.max(0.0)}))
        .collect();
    Ok(Json(json!({"group": unit, "buckets": v})).into_response())
}

/// Sessions of the last 24 hours (any session still running or ended within that window).
/// The full history is in the per-device CSV export.
async fn device_sessions(State(st): State<AppState>, Path(id): Path<i32>) -> ApiResult {
    let exists: Option<i32> = sqlx::query_scalar("SELECT id FROM devices WHERE id=$1").bind(id).fetch_optional(&st.db).await?;
    if exists.is_none() {
        return Err(AppError(StatusCode::NOT_FOUND, "Device not found".into()));
    }
    let rows = sqlx::query("SELECT start_ts, end_ts FROM presence WHERE device_id=$1 AND end_ts > now() - interval '24 hours' ORDER BY end_ts DESC LIMIT 1000")
        .bind(id)
        .fetch_all(&st.db)
        .await?;
    let v: Vec<Value> = rows
        .iter()
        .map(|r| json!({"start": r.get::<DateTime<Utc>,_>(0), "end": r.get::<DateTime<Utc>,_>(1)}))
        .collect();
    Ok(Json(v).into_response())
}

// ---------------- wake-on-lan ----------------

/// Wake-on-LAN magic packet: 6x 0xFF followed by the MAC repeated 16 times
fn magic_packet(mac: &str) -> Option<Vec<u8>> {
    let parts: Vec<&str> = mac.split(|c| c == ':' || c == '-').collect();
    if parts.len() != 6 {
        return None;
    }
    let bytes = parts
        .iter()
        .map(|h| if h.len() == 2 { u8::from_str_radix(h, 16).ok() } else { None })
        .collect::<Option<Vec<u8>>>()?;
    let mut pkt = vec![0xFFu8; 6];
    for _ in 0..16 {
        pkt.extend_from_slice(&bytes);
    }
    Some(pkt)
}

/// Send a Wake-on-LAN packet to a device; returns (name, MAC).
async fn send_wol(db: &PgPool, id: i32) -> Result<(String, String), AppError> {
    let row = sqlx::query("SELECT d.mac, n.cidr, COALESCE(d.alias, d.hostname, d.ip) FROM devices d LEFT JOIN networks n ON n.id=d.network_id WHERE d.id=$1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| not_found("Device not found"))?;
    let mac: Option<String> = row.get(0);
    let mac = mac.ok_or_else(|| bad("Device has no known MAC address"))?;
    let pkt = magic_packet(&mac).ok_or_else(|| bad("Invalid MAC address"))?;
    let mut targets = vec!["255.255.255.255".to_string()];
    if let Some(net) = row.get::<Option<String>, _>(1).and_then(|c| c.parse::<ipnet::Ipv4Net>().ok()) {
        targets.push(net.broadcast().to_string());
    }
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.map_err(|e| bad(&e.to_string()))?;
    sock.set_broadcast(true).map_err(|e| bad(&e.to_string()))?;
    let mut sent = 0;
    for t in &targets {
        for port in [9u16, 7] {
            if sock.send_to(&pkt, (t.as_str(), port)).await.is_ok() {
                sent += 1;
            }
        }
    }
    if sent == 0 {
        return Err(bad("Could not send Wake-on-LAN packet"));
    }
    tracing::info!("WoL sent to {mac} via {targets:?}");
    Ok((row.get(2), mac))
}

async fn wake_device(State(st): State<AppState>, Path(id): Path<i32>) -> ApiResult {
    let (name, mac) = send_wol(&st.db, id).await?;
    st.log.write("WAKE", &format!("Wake-on-LAN sent to {name} (MAC {mac}), manual"));
    Ok(Json(json!({"ok": true, "mac": mac})).into_response())
}

// ---------------- stats ----------------

#[derive(Deserialize)]
struct StatsQuery {
    period: Option<String>,
    network: Option<i32>,
}

async fn stats(State(st): State<AppState>, Query(q): Query<StatsQuery>) -> ApiResult {
    let g = grace_secs(&st.db).await;
    let period = norm_period(q.period);
    let net = q.network;

    let row = sqlx::query(
        "SELECT count(*),
                count(*) FILTER (WHERE last_seen > now() - make_interval(secs => $1)),
                count(*) FILTER (WHERE first_seen > date_trunc('day', now())),
                count(*) FILTER (WHERE first_seen > now() - interval '7 days'),
                count(*) FILTER (WHERE NOT approved)
         FROM devices WHERE ($2::int IS NULL OR network_id=$2)",
    )
    .bind(g as f64)
    .bind(net)
    .fetch_one(&st.db)
    .await?;

    let top_sql = format!(
        "WITH ps AS (SELECT {PERIOD_SQL} AS s)
         SELECT d.id, COALESCE(d.alias, d.hostname, d.ip),
                SUM(EXTRACT(EPOCH FROM (LEAST(p.end_ts, now()) - GREATEST(p.start_ts, ps.s))))::float8 AS secs
         FROM presence p JOIN devices d ON d.id=p.device_id CROSS JOIN ps
         WHERE p.end_ts > ps.s AND ($1::int IS NULL OR d.network_id=$1)
         GROUP BY d.id ORDER BY secs DESC LIMIT 15"
    );
    let top = sqlx::query(&top_sql).bind(net).bind(&period).fetch_all(&st.db).await?;
    let top: Vec<Value> = top
        .iter()
        .map(|r| json!({"id": r.get::<i32,_>(0), "name": r.get::<String,_>(1), "secs": r.get::<f64,_>(2)}))
        .collect();

    // online devices over the last 24h (avg per hour, summed across networks per scan round)
    let timeline = sqlx::query(
        "WITH h AS (SELECT generate_series(date_trunc('hour', now() - interval '23 hours'), date_trunc('hour', now()), interval '1 hour') AS s)
         SELECT h.s, COALESCE(AVG(x.c), 0)::float8, COALESCE(MAX(x.c), 0)::float8
         FROM h LEFT JOIN (
            -- one value per scan round: MAX per network & minute (a manual scan-now in the same minute
            -- must not be counted twice), then summed across networks
            SELECT m, SUM(c) AS c FROM (
                SELECT date_trunc('minute', ts) AS m, network_id, MAX(online_count) AS c FROM scans
                WHERE ts > now() - interval '25 hours' AND ($1::int IS NULL OR network_id=$1) GROUP BY 1, 2) y
            GROUP BY m
         ) x ON x.m >= h.s AND x.m < h.s + interval '1 hour'
         GROUP BY h.s ORDER BY h.s",
    )
    .bind(net)
    .fetch_all(&st.db)
    .await?;
    let timeline: Vec<Value> = timeline
        .iter()
        .map(|r| json!({"t": r.get::<DateTime<Utc>,_>(0), "avg": r.get::<f64,_>(1), "max": r.get::<f64,_>(2)}))
        .collect();

    // daily: distinct devices seen and total connected hours, last 30 days
    let daily = sqlx::query(
        // each session of the last 30 days is split into the days it touches (LATERAL), then grouped by day;
        // avoids a range join of every day against the whole presence history
        "WITH x AS (
            SELECT p.device_id, d0 AS day,
                   GREATEST(0, EXTRACT(EPOCH FROM (LEAST(p.end_ts, d0 + interval '1 day', now()) - GREATEST(p.start_ts, d0)))) AS secs
            FROM presence p JOIN devices d ON d.id=p.device_id
            CROSS JOIN LATERAL generate_series(
                date_trunc('day', GREATEST(p.start_ts, date_trunc('day', now() - interval '29 days'))),
                date_trunc('day', LEAST(p.end_ts, now())), interval '1 day') d0
            WHERE p.end_ts > date_trunc('day', now() - interval '29 days') AND ($1::int IS NULL OR d.network_id=$1))
         SELECT b.s, COUNT(DISTINCT x.device_id), COALESCE(SUM(x.secs), 0)::float8
         FROM generate_series(date_trunc('day', now() - interval '29 days'), date_trunc('day', now()), interval '1 day') b(s)
         LEFT JOIN x ON x.day = b.s
         GROUP BY b.s ORDER BY b.s",
    )
    .bind(net)
    .fetch_all(&st.db)
    .await?;
    let daily: Vec<Value> = daily
        .iter()
        .map(|r| json!({"t": r.get::<DateTime<Utc>,_>(0), "devices": r.get::<i64,_>(1), "secs": r.get::<f64,_>(2)}))
        .collect();

    // activity by hour of day (last 30 days): avg online devices
    let hours = by_hour(&st, net).await?;

    let vendors = sqlx::query(
        "SELECT COALESCE(NULLIF(vendor,''), 'Unknown'), count(*) FROM devices WHERE ($1::int IS NULL OR network_id=$1)
         GROUP BY 1 ORDER BY 2 DESC LIMIT 10",
    )
    .bind(net)
    .fetch_all(&st.db)
    .await?;
    let vendors: Vec<Value> = vendors.iter().map(|r| json!({"name": r.get::<String,_>(0), "count": r.get::<i64,_>(1)})).collect();

    let last_scan: Option<DateTime<Utc>> = sqlx::query_scalar("SELECT max(ts) FROM scans").fetch_one(&st.db).await?;

    Ok(Json(json!({
        "period": period,
        "total": row.get::<i64,_>(0), "online": row.get::<i64,_>(1),
        "new_today": row.get::<i64,_>(2), "new_week": row.get::<i64,_>(3), "unknown": row.get::<i64,_>(4),
        "top": top, "timeline": timeline, "daily": daily, "by_hour": hours, "vendors": vendors,
        "last_scan": last_scan,
    }))
    .into_response())
}

/// Average online devices per hour of day over 30 days (cached for BY_HOUR_TTL, it changes slowly).
async fn by_hour(st: &AppState, net: Option<i32>) -> Result<Vec<f64>, AppError> {
    if let Some((t, v)) = st.by_hour_cache.lock().unwrap().get(&net) {
        if t.elapsed() < BY_HOUR_TTL {
            return Ok(v.clone());
        }
    }
    let rows = sqlx::query(
        "SELECT EXTRACT(HOUR FROM m)::int, AVG(c)::float8 FROM (
            SELECT m, SUM(c) AS c FROM (
                SELECT date_trunc('minute', ts) AS m, network_id, MAX(online_count) AS c FROM scans
                WHERE ts > now() - interval '30 days' AND ($1::int IS NULL OR network_id=$1) GROUP BY 1, 2) y
            GROUP BY m) x
         GROUP BY 1 ORDER BY 1",
    )
    .bind(net)
    .fetch_all(&st.db)
    .await?;
    let mut hours = vec![0f64; 24];
    for r in &rows {
        hours[r.get::<i32, _>(0) as usize] = r.get::<f64, _>(1);
    }
    st.by_hour_cache.lock().unwrap().insert(net, (std::time::Instant::now(), hours.clone()));
    Ok(hours)
}

// ---------------- settings ----------------

async fn get_settings(State(st): State<AppState>) -> ApiResult {
    let cfg = load_settings(&st.db).await;
    Ok(Json(json!({
        "scan_interval": cfg.scan_interval,
        "offline_after_misses": cfg.offline_after_misses,
        "retention_days": cfg.retention_days,
        "ping_interval": cfg.ping_interval,
        "ping_fail_threshold": cfg.ping_fail_threshold,
        "cleanup_unknown_days": cfg.cleanup_unknown_days,
        "lldp_timeout": cfg.lldp_timeout,
        "port_scan_hours": cfg.port_scan_hours,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct SettingsReq {
    scan_interval: i64,
    offline_after_misses: i64,
    retention_days: i64,
    ping_interval: Option<i64>,
    ping_fail_threshold: Option<i64>,
    cleanup_unknown_days: Option<i64>,
    lldp_timeout: Option<i64>,
    port_scan_hours: Option<i64>,
}

async fn put_settings(State(st): State<AppState>, Json(r): Json<SettingsReq>) -> ApiResult {
    let before = load_settings(&st.db).await;
    if !(10..=3600).contains(&r.scan_interval) {
        return Err(bad("Scan interval must be 10–3600 s"));
    }
    if !(1..=20).contains(&r.offline_after_misses) {
        return Err(bad("Missed scans must be 1–20"));
    }
    if !(7..=3650).contains(&r.retention_days) {
        return Err(bad("Retention must be 7–3650 days"));
    }
    let ping_fail_threshold = r.ping_fail_threshold.unwrap_or(before.ping_fail_threshold);
    if !(1..=100).contains(&ping_fail_threshold) {
        return Err(bad("Ping failure threshold must be 1–100"));
    }
    let ping_interval = r.ping_interval.unwrap_or(before.ping_interval);
    if !(5..=3600).contains(&ping_interval) {
        return Err(bad("Ping interval must be 5–3600 s"));
    }
    let cleanup_unknown_days = r.cleanup_unknown_days.unwrap_or(before.cleanup_unknown_days);
    if !valid_setting("cleanup_unknown_days", cleanup_unknown_days) {
        return Err(bad("Cleanup of unknown devices must be 0 (off) or 1–3650 days"));
    }
    let lldp_timeout = r.lldp_timeout.unwrap_or(before.lldp_timeout);
    if !valid_setting("lldp_timeout", lldp_timeout) {
        return Err(bad("LLDP / CDP timeout must be 0 (off) or 30–86400 s"));
    }
    let port_scan_hours = r.port_scan_hours.unwrap_or(before.port_scan_hours);
    if !valid_setting("port_scan_hours", port_scan_hours) {
        return Err(bad("Port scan interval must be 0 (off) or 1–720 hours"));
    }
    for (k, v) in [
        ("port_scan_hours", port_scan_hours),
        ("lldp_timeout", lldp_timeout),
        ("cleanup_unknown_days", cleanup_unknown_days),
        ("scan_interval", r.scan_interval),
        ("offline_after_misses", r.offline_after_misses),
        ("retention_days", r.retention_days),
        ("ping_interval", ping_interval),
        ("ping_fail_threshold", ping_fail_threshold),
    ] {
        sqlx::query("INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value")
            .bind(k)
            .bind(v.to_string())
            .execute(&st.db)
            .await?;
    }
    if before.grace() != (Settings { scan_interval: r.scan_interval, offline_after_misses: r.offline_after_misses, ..before }).grace() {
        st.by_hour_cache.lock().unwrap().clear();
    }
    // settings are saved on every field change: start a new scan only when the interval changed
    if before.scan_interval != r.scan_interval {
        st.scan_now.notify_one();
    }
    Ok(Json(json!({"ok": true})).into_response())
}

// ---------------- UI preferences (theme, colours, page size) ----------------

/// Accent presets (gradient start / end), same set as the photoalbum app.
pub const ACCENTS: &[&str] = &["violet", "blue", "cyan", "teal", "green", "amber", "orange", "rose", "red", "slate"];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(from = "UiPrefsIn")]
pub struct UiPrefs {
    pub theme: String,
    pub devices_page_size: i64,
    pub log_page_size: i64,
    pub accent: String,
}

/// Input form: every field optional; `page_size` (≤ 0.9.0, one value for both lists) is still accepted.
#[derive(Deserialize, Default)]
struct UiPrefsIn {
    theme: Option<String>,
    page_size: Option<i64>,
    devices_page_size: Option<i64>,
    log_page_size: Option<i64>,
    accent: Option<String>,
}

impl From<UiPrefsIn> for UiPrefs {
    fn from(i: UiPrefsIn) -> Self {
        let d = UiPrefs::default();
        UiPrefs {
            theme: i.theme.unwrap_or(d.theme),
            devices_page_size: i.devices_page_size.or(i.page_size).unwrap_or(d.devices_page_size),
            log_page_size: i.log_page_size.or(i.page_size).unwrap_or(d.log_page_size),
            accent: i.accent.unwrap_or(d.accent),
        }
    }
}

impl Default for UiPrefs {
    fn default() -> Self {
        UiPrefs { theme: "dark".into(), devices_page_size: 50, log_page_size: 100, accent: "blue".into() }
    }
}

impl UiPrefs {
    fn validate(&self) -> Result<(), &'static str> {
        if !matches!(self.theme.as_str(), "dark" | "light") {
            return Err("Theme must be dark or light");
        }
        if !(5..=1000).contains(&self.devices_page_size) {
            return Err("Devices rows per page must be 5–1000");
        }
        if !(5..=1000).contains(&self.log_page_size) {
            return Err("Log rows per page must be 5–1000");
        }
        if !ACCENTS.contains(&self.accent.as_str()) {
            return Err("Invalid accent colour");
        }
        Ok(())
    }
}

async fn load_ui(db: &PgPool) -> UiPrefs {
    let v: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key='ui'").fetch_optional(db).await.ok().flatten();
    v.and_then(|v| serde_json::from_str::<UiPrefs>(&v).ok()).filter(|u| u.validate().is_ok()).unwrap_or_default()
}

/// Public (also needed on the login page for the theme); contains no sensitive data.
async fn get_ui(State(st): State<AppState>) -> ApiResult {
    Ok(Json(load_ui(&st.db).await).into_response())
}

async fn put_ui(State(st): State<AppState>, Json(i): Json<UiPrefsIn>) -> ApiResult {
    // only the fields sent are changed (the UI saves one setting at a time)
    let cur = load_ui(&st.db).await;
    let u = UiPrefs {
        theme: i.theme.unwrap_or(cur.theme),
        devices_page_size: i.devices_page_size.or(i.page_size).unwrap_or(cur.devices_page_size),
        log_page_size: i.log_page_size.or(i.page_size).unwrap_or(cur.log_page_size),
        accent: i.accent.unwrap_or(cur.accent),
    };
    u.validate().map_err(bad)?;
    sqlx::query("INSERT INTO settings(key,value) VALUES('ui',$1) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value")
        .bind(serde_json::to_string(&u).unwrap())
        .execute(&st.db)
        .await?;
    Ok(Json(u).into_response())
}

async fn trigger_scan(State(st): State<AppState>) -> ApiResult {
    st.scan_now.notify_one();
    Ok(Json(json!({"ok": true})).into_response())
}

// ---------------- scanner ----------------

#[derive(Debug, Clone)]
struct Host {
    ip: String,
    mac: Option<String>,
    vendor: Option<String>,
    hostname: Option<String>,
}

async fn run_nmap(cidr: &str) -> Result<Vec<Host>, String> {
    let child = tokio::process::Command::new("nmap")
        .args(["-sn", "-T3", "--max-retries", "1", "--max-rate", "50", "--max-parallelism", "16", "--host-timeout", "30s", "-oX", "-", cidr])
        .kill_on_drop(true)
        .output();
    // a hung nmap must never stop the scanner loop
    let out = tokio::time::timeout(NMAP_TIMEOUT, child)
        .await
        .map_err(|_| format!("nmap timed out after {} s", NMAP_TIMEOUT.as_secs()))?
        .map_err(|e| format!("nmap spawn: {e}"))?;
    if !out.status.success() {
        return Err(format!("nmap failed: {}", String::from_utf8_lossy(&out.stderr)));
    }
    parse_nmap_xml(&String::from_utf8_lossy(&out.stdout))
}

fn parse_nmap_xml(xml: &str) -> Result<Vec<Host>, String> {
    let opts = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(xml, opts).map_err(|e| format!("xml: {e}"))?;
    let mut hosts = vec![];
    for h in doc.descendants().filter(|n| n.has_tag_name("host")) {
        let up = h.children().any(|c| c.has_tag_name("status") && c.attribute("state") == Some("up"));
        if !up {
            continue;
        }
        let mut host = Host { ip: String::new(), mac: None, vendor: None, hostname: None };
        for a in h.children().filter(|c| c.has_tag_name("address")) {
            match a.attribute("addrtype") {
                Some("ipv4") => host.ip = a.attribute("addr").unwrap_or_default().to_string(),
                Some("mac") => {
                    host.mac = a.attribute("addr").map(|s| s.to_uppercase());
                    host.vendor = a.attribute("vendor").map(String::from);
                }
                _ => {}
            }
        }
        host.hostname = h
            .descendants()
            .find(|c| c.has_tag_name("hostname"))
            .and_then(|c| c.attribute("name"))
            .map(String::from);
        if !host.ip.is_empty() {
            hosts.push(host);
        }
    }
    Ok(hosts)
}

async fn scan_network(db: &PgPool, log: &EventLog, net_id: i32, cidr: &str, grace: i64) -> Result<usize, String> {
    let t0 = std::time::Instant::now();
    let hosts = run_nmap(cidr).await?;
    let n = record_scan(db, log, net_id, &hosts, grace, Utc::now(), t0.elapsed().as_millis() as i32).await?;
    // the router of this network: watch its MAC address
    if let Some(gw) = default_gateway() {
        let inside = cidr.parse::<ipnet::Ipv4Net>().ok().zip(gw.parse::<std::net::Ipv4Addr>().ok()).is_some_and(|(net, ip)| net.contains(&ip));
        if inside {
            if let Err(e) = check_gateway(db, log, &gw, &hosts, Utc::now()).await {
                tracing::error!("gateway check: {e}");
            }
        }
    }
    Ok(n)
}

/// Store one scan result: upsert devices (keyed by MAC, IP may change) and extend/open presence sessions.
async fn record_scan(pool: &PgPool, log: &EventLog, net_id: i32, hosts: &[Host], grace: i64, now: DateTime<Utc>, duration_ms: i32) -> Result<usize, String> {
    let e = |e: sqlx::Error| e.to_string();
    // one transaction per scan: a single commit instead of ~4 per host, and no half-written scans
    let mut tx = pool.begin().await.map_err(e)?;
    let db = &mut *tx;
    let mut events: Vec<(&str, String)> = vec![];
    // one MAC can answer on several IPs (several addresses, proxy ARP): use the first one only,
    // otherwise every scan would log IP changes back and forth
    let mut seen = std::collections::HashSet::new();
    for h in hosts {
        // the scanning host itself has no MAC in nmap output -> key by IP
        let key = match &h.mac {
            Some(m) => format!("mac:{m}"),
            None => format!("ip:{}", h.ip),
        };
        if !seen.insert(key.clone()) {
            continue;
        }
        // one round trip per host: the previous IP (snapshot before the upsert), the upsert and the
        // extension of the device's current presence session (if it is within the grace period)
        let row = sqlx::query(
            "WITH old AS (SELECT ip FROM devices WHERE device_key=$1),
             up AS (
                INSERT INTO devices(device_key, mac, ip, hostname, vendor, network_id, first_seen, last_seen)
                VALUES($1,$2,$3,$4,$5,$6,$7,$7)
                ON CONFLICT (device_key) DO UPDATE SET ip=EXCLUDED.ip,
                   hostname=COALESCE(EXCLUDED.hostname, devices.hostname),
                   vendor=COALESCE(EXCLUDED.vendor, devices.vendor),
                   network_id=EXCLUDED.network_id, last_seen=EXCLUDED.last_seen
                RETURNING id, (xmax = 0) AS inserted, watch, state_online, COALESCE(alias, hostname, ip) AS label),
             ext AS (
                UPDATE presence SET end_ts=$7 WHERE id = (
                    SELECT p.id FROM presence p, up WHERE p.device_id = up.id ORDER BY p.end_ts DESC LIMIT 1)
                AND end_ts > $7 - make_interval(secs => $8)
                RETURNING 1)
             SELECT up.id, up.inserted, up.watch, up.state_online, up.label, (SELECT ip FROM old), EXISTS (SELECT 1 FROM ext) FROM up",
        )
        .bind(&key)
        .bind(&h.mac)
        .bind(&h.ip)
        .bind(&h.hostname)
        .bind(&h.vendor)
        .bind(net_id)
        .bind(now)
        .bind(grace as f64)
        .fetch_one(&mut *db)
        .await
        .map_err(e)?;
        let old_ip: Option<String> = row.get(5);
        let extended: bool = row.get(6);
        let dev_id: i32 = row.get(0);
        let inserted: bool = row.get(1);
        let watch: bool = row.get(2);
        let state_online: Option<bool> = row.get(3);
        let label: String = row.get(4);
        let ip_changed = old_ip.as_deref().is_some_and(|o| o != h.ip);
        if inserted || ip_changed {
            sqlx::query("INSERT INTO ip_history(device_id, ip, ts) VALUES($1,$2,$3)")
                .bind(dev_id)
                .bind(&h.ip)
                .bind(now)
                .execute(&mut *db)
                .await
                .map_err(e)?;
        }
        if ip_changed {
            events.push((
                "IP_CHANGE",
                format!("{} changed IP {} → {} (MAC {})", label, old_ip.as_deref().unwrap_or(""), h.ip, h.mac.as_deref().unwrap_or("unknown")),
            ));
        }
        if inserted {
            events.push((
                "NEW",
                format!(
                    "New device appeared: {} (IP {}, MAC {}{}{}{})",
                    label,
                    h.ip,
                    h.mac.as_deref().unwrap_or("unknown"),
                    if h.mac.as_deref().map(is_random_mac).unwrap_or(false) { ", random/private MAC" } else { "" },
                    h.vendor.as_deref().map(|v| format!(", vendor {v}")).unwrap_or_default(),
                    h.hostname.as_deref().map(|v| format!(", hostname {v}")).unwrap_or_default(),
                ),
            ));
        }
        if watch && state_online != Some(true) {
            sqlx::query("UPDATE devices SET state_online=TRUE WHERE id=$1").bind(dev_id).execute(&mut *db).await.map_err(e)?;
            events.push(("ONLINE", format!("{} connected (IP {}, MAC {})", label, h.ip, h.mac.as_deref().unwrap_or("unknown"))));
        }

        if !extended {
            sqlx::query("INSERT INTO presence(device_id,start_ts,end_ts) VALUES($1,$2,$2)")
                .bind(dev_id)
                .bind(now)
                .execute(&mut *db)
                .await
                .map_err(e)?;
        }
    }
    sqlx::query("INSERT INTO scans(network_id, ts, online_count, duration_ms) VALUES($1,$2,$3,$4)")
        .bind(net_id)
        .bind(now)
        .bind(hosts.len() as i32)
        .bind(duration_ms)
        .execute(&mut *db)
        .await
        .map_err(e)?;
    tx.commit().await.map_err(e)?;
    // write events only after the data is committed
    for (k, m) in events {
        log.write(k, &m);
    }
    Ok(hosts.len())
}

/// Log watched devices that have not been seen within the grace period.
async fn check_offline(db: &PgPool, log: &EventLog, grace: i64, now: DateTime<Utc>) -> Result<usize, String> {
    let rows = sqlx::query(
        "UPDATE devices SET state_online=FALSE
         WHERE watch AND state_online IS TRUE AND last_seen < $1 - make_interval(secs => $2)
         RETURNING COALESCE(alias, hostname, ip), ip, mac, last_seen",
    )
    .bind(now)
    .bind(grace as f64)
    .fetch_all(db)
    .await
    .map_err(|e| e.to_string())?;
    for r in &rows {
        let last: DateTime<Utc> = r.get(3);
        log.write(
            "OFFLINE",
            &format!(
                "{} disconnected (IP {}, MAC {}), last seen {}",
                r.get::<String, _>(0),
                r.get::<String, _>(1),
                r.get::<Option<String>, _>(2).unwrap_or_else(|| "unknown".into()),
                last.with_timezone(&chrono::Local).format("%d-%m-%Y %H:%M:%S")
            ),
        );
    }
    Ok(rows.len())
}

/// Delete rows older than `days` in batches: short transactions and locks, also after a long
/// downtime or a lowered retention (millions of ping results). Returns the number of deleted rows.
async fn delete_older(db: &PgPool, table: &str, col: &str, days: i64) -> Result<u64, sqlx::Error> {
    // table / column names come from the code, never from a request
    let sql = format!("DELETE FROM {table} WHERE ctid = ANY(ARRAY(SELECT ctid FROM {table} WHERE {col} < now() - make_interval(days => $1) LIMIT $2))");
    let mut total = 0;
    loop {
        let n = sqlx::query(&sql).bind(days as i32).bind(RETENTION_BATCH).execute(db).await?.rows_affected();
        total += n;
        if n < RETENTION_BATCH as u64 {
            return Ok(total);
        }
        tokio::task::yield_now().await;
    }
}

const RETENTION_BATCH: i64 = 20_000;

async fn scanner_loop(st: AppState) {
    let mut last_cleanup = std::time::Instant::now() - Duration::from_secs(86400);
    loop {
        let cfg = load_settings(&st.db).await;
        let interval = cfg.scan_interval.max(10);
        let grace = cfg.grace();
        match sqlx::query("SELECT id, cidr FROM networks WHERE enabled ORDER BY id").fetch_all(&st.db).await {
            Ok(nets) => {
                for n in nets {
                    let (id, cidr): (i32, String) = (n.get(0), n.get(1));
                    match scan_network(&st.db, &st.log, id, &cidr, grace).await {
                        Ok(c) => tracing::info!("scan {cidr}: {c} hosts up"),
                        Err(e) => tracing::error!("scan {cidr}: {e}"),
                    }
                }
            }
            Err(e) => tracing::error!("load networks: {e}"),
        }
        if let Err(e) = check_offline(&st.db, &st.log, grace, Utc::now()).await {
            tracing::error!("offline check: {e}");
        }
        if last_cleanup.elapsed() > Duration::from_secs(3600) {
            last_cleanup = std::time::Instant::now();
            let days = cfg.retention_days;
            for (table, col) in [("presence", "end_ts"), ("scans", "ts"), ("ping_results", "ts"), ("internet_checks", "ts")] {
                if let Err(err) = delete_older(&st.db, table, col, days).await {
                    tracing::error!("retention {table}: {err}");
                }
            }
            if let Err(err) = sqlx::query("DELETE FROM auth_sessions WHERE expires_at < now()").execute(&st.db).await {
                tracing::error!("retention auth_sessions: {err}");
            }
            // keep the newest IP row of every device, older ones follow the retention
            let _ = sqlx::query(
                "DELETE FROM ip_history h WHERE h.ts < now() - make_interval(days => $1)
                 AND h.id <> (SELECT max(id) FROM ip_history x WHERE x.device_id=h.device_id)",
            )
            .bind(days as i32)
            .execute(&st.db)
            .await;
            let _ = sqlx::query("DELETE FROM lldp_neighbors WHERE last_seen < now() - make_interval(days => $1)").bind(days as i32).execute(&st.db).await;
            let _ = sqlx::query("DELETE FROM internet_outages WHERE end_ts < now() - make_interval(days => $1)").bind(days as i32).execute(&st.db).await;
            if let Err(e) = cleanup_unknown(&st.db, &st.log, cfg.cleanup_unknown_days).await {
                tracing::error!("cleanup unknown devices: {e}");
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(interval as u64)) => {}
            _ = st.scan_now.notified() => {}
        }
    }
}

// ---------------- ping monitoring ----------------

/// Extract round-trip time in ms from `ping -c 1` output ("... time=1.23 ms").
fn parse_ping_rtt(out: &str) -> Option<f64> {
    let i = out.find("time=")? + 5;
    let rest = &out[i..];
    let end = rest.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(rest.len());
    rest[..end].parse().ok()
}

async fn ping_once(ip: &str) -> Option<f64> {
    let child = tokio::process::Command::new("ping").args(["-c", "1", "-W", "1", "-n", ip]).kill_on_drop(true).output();
    let out = tokio::time::timeout(PING_TIMEOUT, child).await.ok()?.ok()?;
    if !out.status.success() {
        return None;
    }
    parse_ping_rtt(&String::from_utf8_lossy(&out.stdout))
}

/// Devices with ping monitoring enabled. A device whose IP has since been taken by a more recently
/// seen device is skipped, so we never measure (and alert on) the wrong host.
async fn ping_targets(db: &PgPool) -> Result<Vec<(i32, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.id, d.ip FROM devices d WHERE d.ping
           AND NOT EXISTS (SELECT 1 FROM devices o WHERE o.ip=d.ip AND o.id<>d.id AND o.last_seen > d.last_seen)
         ORDER BY d.id",
    )
    .fetch_all(db)
    .await
}

async fn pinger_loop(st: AppState) {
    loop {
        let cfg = load_settings(&st.db).await;
        let interval = cfg.ping_interval.max(5);
        match ping_targets(&st.db).await {
            Ok(devs) => {
                let sem = Arc::new(tokio::sync::Semaphore::new(PING_CONCURRENCY));
                let mut set = tokio::task::JoinSet::new();
                for (id, ip) in devs {
                    let sem = sem.clone();
                    set.spawn(async move {
                        let _permit = sem.acquire_owned().await;
                        (id, ping_once(&ip).await)
                    });
                }
                let now = Utc::now();
                let threshold = cfg.ping_fail_threshold;
                while let Some(res) = set.join_next().await {
                    let Ok((id, rtt)) = res else { continue };
                    if let Err(e) = record_ping(&st.db, &st.log, id, rtt, now, threshold).await {
                        tracing::error!("record ping: {e}");
                    }
                }
            }
            Err(e) => tracing::error!("pinger: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(interval as u64)).await;
    }
}

async fn device_ping(State(st): State<AppState>, Path(id): Path<i32>) -> ApiResult {
    // 24h series in 10-minute buckets
    let pts = sqlx::query(
        "SELECT to_timestamp(floor(EXTRACT(EPOCH FROM ts) / 600) * 600) AS b,
                AVG(rtt_ms)::float8, (100.0 * COUNT(rtt_ms) / COUNT(*))::float8
         FROM ping_results WHERE device_id=$1 AND ts > now() - interval '24 hours'
         GROUP BY b ORDER BY b",
    )
    .bind(id)
    .fetch_all(&st.db)
    .await?;
    let points: Vec<Value> = pts
        .iter()
        .map(|r| json!({"t": r.get::<DateTime<Utc>,_>(0), "rtt": r.get::<Option<f64>,_>(1), "avail": r.get::<f64,_>(2)}))
        .collect();
    let s = sqlx::query(
        "SELECT
           (100.0 * COUNT(rtt_ms) FILTER (WHERE ts > now() - interval '24 hours') / NULLIF(COUNT(*) FILTER (WHERE ts > now() - interval '24 hours'), 0))::float8,
           (100.0 * COUNT(rtt_ms) FILTER (WHERE ts > now() - interval '7 days') / NULLIF(COUNT(*) FILTER (WHERE ts > now() - interval '7 days'), 0))::float8,
           (100.0 * COUNT(rtt_ms) / NULLIF(COUNT(*), 0))::float8,
           (AVG(rtt_ms) FILTER (WHERE ts > now() - interval '24 hours'))::float8,
           (MIN(rtt_ms) FILTER (WHERE ts > now() - interval '24 hours'))::float8,
           (MAX(rtt_ms) FILTER (WHERE ts > now() - interval '24 hours'))::float8,
           COUNT(*)
         FROM ping_results WHERE device_id=$1 AND ts > now() - interval '30 days'",
    )
    .bind(id)
    .fetch_one(&st.db)
    .await?;
    let last = sqlx::query("SELECT ts, rtt_ms FROM ping_results WHERE device_id=$1 ORDER BY ts DESC LIMIT 1")
        .bind(id)
        .fetch_optional(&st.db)
        .await?;
    Ok(Json(json!({
        "points": points,
        "avail_24h": s.get::<Option<f64>,_>(0), "avail_7d": s.get::<Option<f64>,_>(1), "avail_30d": s.get::<Option<f64>,_>(2),
        "avg_24h": s.get::<Option<f64>,_>(3), "min_24h": s.get::<Option<f64>,_>(4), "max_24h": s.get::<Option<f64>,_>(5),
        "samples_30d": s.get::<i64,_>(6),
        "last_ts": last.as_ref().map(|r| r.get::<DateTime<Utc>,_>(0)),
        "last_rtt": last.as_ref().and_then(|r| r.get::<Option<f64>,_>(1)),
    }))
    .into_response())
}

// ---------------- day timeline ----------------

#[derive(Deserialize)]
struct TimelineQuery {
    date: Option<String>,
}

async fn device_timeline(State(st): State<AppState>, Path(id): Path<i32>, Query(q): Query<TimelineQuery>) -> ApiResult {
    let date = match q.date.as_deref().filter(|d| !d.is_empty()) {
        Some(d) => Some(chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").map_err(|_| bad("Invalid date (expected YYYY-MM-DD)"))?),
        None => None,
    };
    let day = sqlx::query("SELECT COALESCE($1::date, current_date)::timestamptz, (COALESCE($1::date, current_date) + 1)::timestamptz")
        .bind(date)
        .fetch_one(&st.db)
        .await?;
    let (s, e): (DateTime<Utc>, DateTime<Utc>) = (day.get(0), day.get(1));
    let rows = sqlx::query(
        "SELECT GREATEST(start_ts, $2), LEAST(end_ts, $3, now()) FROM presence
         WHERE device_id=$1 AND start_ts < $3 AND end_ts >= $2 ORDER BY start_ts",
    )
    .bind(id)
    .bind(s)
    .bind(e)
    .fetch_all(&st.db)
    .await?;
    let mut total = 0f64;
    let segs: Vec<Value> = rows
        .iter()
        .map(|r| {
            let (a, b): (DateTime<Utc>, DateTime<Utc>) = (r.get(0), r.get(1));
            total += (b - a).num_milliseconds().max(0) as f64 / 1000.0;
            json!({"start": a, "end": b})
        })
        .collect();
    Ok(Json(json!({"day_start": s, "day_end": e, "segments": segs, "total_secs": total})).into_response())
}

// ---------------- CSV export ----------------

fn csv_field(s: &str) -> String {
    // hostnames come from DNS (attacker-controllable): neutralise spreadsheet formulas (CSV injection)
    let guard = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { "'" } else { "" };
    format!("\"{guard}{}\"", s.replace('"', "\"\""))
}

fn fmt_local(v: &Value) -> String {
    v.as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&chrono::Local).format("%d-%m-%Y %H:%M:%S").to_string())
        .unwrap_or_default()
}

fn fmt_hms(secs: f64) -> String {
    let s = secs.max(0.0).round() as i64;
    format!("{}:{:02}:{:02}", s / 3600, s % 3600 / 60, s % 60)
}

fn devices_csv(devs: &[Value]) -> String {
    let mut out = String::from("\u{feff}"); // BOM so Excel detects UTF-8
    out.push_str("name,alias,hostname,ip,mac,vendor,network,note,online,first_seen,last_seen,connected_seconds,connected_hms\n");
    let s = |v: &Value| v.as_str().unwrap_or("").to_string();
    for d in devs {
        let name = [&d["alias"], &d["hostname"], &d["ip"]].iter().find_map(|v| v.as_str()).unwrap_or("").to_string();
        let secs = d["connected_secs"].as_f64().unwrap_or(0.0);
        let row = [
            name,
            s(&d["alias"]),
            s(&d["hostname"]),
            s(&d["ip"]),
            s(&d["mac"]),
            s(&d["vendor"]),
            s(&d["network"]),
            s(&d["note"]),
            if d["online"].as_bool().unwrap_or(false) { "yes".into() } else { "no".into() },
            fmt_local(&d["first_seen"]),
            fmt_local(&d["last_seen"]),
            format!("{}", secs.round() as i64),
            fmt_hms(secs),
        ];
        out.push_str(&row.iter().map(|f| csv_field(f)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out
}

async fn export_csv(State(st): State<AppState>, Query(q): Query<DevQuery>) -> ApiResult {
    let period = norm_period(q.period);
    let devs = fetch_devices(&st.db, &period, q.network).await?;
    let fname = format!("devices-{}-{}.csv", period, chrono::Local::now().format("%d-%m-%Y"));
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (axum::http::header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}\"")),
        ],
        devices_csv(&devs),
    )
        .into_response())
}

// ---------------- per-device statistics & CSV ----------------

/// Seconds connected per bucket, sessions clipped to the bucket (`unit` = hour/day/week/month).
async fn overlap_buckets(db: &PgPool, id: i32, unit: &str, span: &str) -> Result<Vec<(DateTime<Utc>, f64)>, sqlx::Error> {
    sqlx::query_as(
        "WITH b AS (SELECT s, s + ('1 ' || $2)::interval AS e
                    FROM generate_series(date_trunc($2, now() - $3::interval), date_trunc($2, now()), ('1 ' || $2)::interval) s)
         SELECT b.s, COALESCE(SUM(CASE WHEN p.id IS NULL THEN 0 ELSE GREATEST(0, EXTRACT(EPOCH FROM (LEAST(p.end_ts, b.e, now()) - GREATEST(p.start_ts, b.s)))) END), 0)::float8
         FROM b LEFT JOIN presence p ON p.device_id=$1 AND p.start_ts < b.e AND p.end_ts > b.s
         GROUP BY b.s ORDER BY b.s",
    )
    .bind(id)
    .bind(unit)
    .bind(span)
    .fetch_all(db)
    .await
}

pub const STAT_PERIODS: [&str; 8] = ["day", "week", "month", "year", "24h", "7d", "30d", "all"];

/// Everything we know about one device: connected time for every period, availability,
/// session statistics, daily / hour-of-day / weekday profiles and ping summary.
async fn device_stats(db: &PgPool, id: i32) -> Result<Value, AppError> {
    let dev = fetch_devices_where(db, "all", None, Some(id))
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| not_found("Device not found"))?;

    // connected seconds and length of each period (for availability)
    let rows = sqlx::query(
        "WITH d AS (SELECT first_seen FROM devices WHERE id=$1),
         per(k, s) AS (VALUES ('day', date_trunc('day', now())), ('week', date_trunc('week', now())),
                              ('month', date_trunc('month', now())), ('year', date_trunc('year', now())),
                              ('24h', now() - interval '24 hours'), ('7d', now() - interval '7 days'),
                              ('30d', now() - interval '30 days'), ('all', (SELECT first_seen FROM d)))
         SELECT per.k,
                COALESCE(SUM(CASE WHEN p.id IS NULL THEN 0 ELSE GREATEST(0, EXTRACT(EPOCH FROM (LEAST(p.end_ts, now()) - GREATEST(p.start_ts, per.s)))) END), 0)::float8,
                GREATEST(0, EXTRACT(EPOCH FROM (now() - GREATEST(per.s, (SELECT first_seen FROM d)))))::float8
         FROM per LEFT JOIN presence p ON p.device_id=$1 AND p.end_ts > per.s
         GROUP BY per.k, per.s",
    )
    .bind(id)
    .fetch_all(db)
    .await?;
    let mut periods = serde_json::Map::new();
    for k in STAT_PERIODS {
        let r = rows.iter().find(|r| r.get::<String, _>(0) == k);
        let (secs, elapsed) = r.map(|r| (r.get::<f64, _>(1), r.get::<f64, _>(2))).unwrap_or((0.0, 0.0));
        let pct = if elapsed > 0.0 { Some((100.0 * secs / elapsed).min(100.0)) } else { None };
        periods.insert(k.into(), json!({"secs": secs, "elapsed_secs": elapsed, "availability": pct}));
    }

    // sessions
    let s = sqlx::query(
        "SELECT count(*), COALESCE(SUM(EXTRACT(EPOCH FROM end_ts-start_ts)),0)::float8,
                COALESCE(AVG(EXTRACT(EPOCH FROM end_ts-start_ts)),0)::float8,
                COALESCE(MIN(EXTRACT(EPOCH FROM end_ts-start_ts)),0)::float8,
                count(*) FILTER (WHERE start_ts > now() - interval '30 days')
         FROM presence WHERE device_id=$1",
    )
    .bind(id)
    .fetch_one(db)
    .await?;
    let longest = sqlx::query("SELECT start_ts, end_ts FROM presence WHERE device_id=$1 ORDER BY end_ts-start_ts DESC, start_ts DESC LIMIT 1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .map(|r| {
            let (a, b): (DateTime<Utc>, DateTime<Utc>) = (r.get(0), r.get(1));
            json!({"start": a, "end": b, "secs": (b - a).num_milliseconds() as f64 / 1000.0})
        });

    // daily profile (30 days)
    let daily = overlap_buckets(db, id, "day", "29 days").await?;
    let active_days = daily.iter().filter(|(_, v)| *v > 0.0).count();
    let daily_total: f64 = daily.iter().map(|(_, v)| v).sum();
    let best_day = daily.iter().filter(|(_, v)| *v > 0.0).max_by(|a, b| a.1.total_cmp(&b.1)).map(|(t, v)| json!({"t": t, "secs": v}));

    // average seconds connected per hour of day, 30 days
    let by_hour: Vec<f64> = {
        let r: Vec<(i32, f64)> = sqlx::query_as(
            "WITH b AS (SELECT s, s + interval '1 hour' AS e FROM generate_series(date_trunc('hour', now() - interval '30 days'), date_trunc('hour', now()), interval '1 hour') s),
             x AS (SELECT b.s, COALESCE(SUM(CASE WHEN p.id IS NULL THEN 0 ELSE GREATEST(0, EXTRACT(EPOCH FROM (LEAST(p.end_ts, b.e, now()) - GREATEST(p.start_ts, b.s)))) END), 0) AS secs
                   FROM b LEFT JOIN presence p ON p.device_id=$1 AND p.start_ts < b.e AND p.end_ts > b.s GROUP BY b.s)
             SELECT EXTRACT(HOUR FROM s)::int, AVG(secs)::float8 FROM x GROUP BY 1 ORDER BY 1",
        )
        .bind(id)
        .fetch_all(db)
        .await?;
        let mut v = vec![0.0; 24];
        for (h, secs) in r {
            v[h as usize] = secs;
        }
        v
    };

    // average seconds per weekday (Mon..Sun), 12 weeks
    let by_weekday: Vec<f64> = {
        let days = overlap_buckets(db, id, "day", "83 days").await?;
        let mut sum = [0.0f64; 7];
        let mut cnt = [0u32; 7];
        let tz: Vec<(DateTime<Utc>, i32)> = sqlx::query_as("SELECT t, EXTRACT(ISODOW FROM t)::int FROM unnest($1::timestamptz[]) t")
            .bind(days.iter().map(|d| d.0).collect::<Vec<_>>())
            .fetch_all(db)
            .await?;
        for ((_, secs), (_, dow)) in days.iter().zip(tz.iter()) {
            sum[(*dow - 1) as usize] += secs;
            cnt[(*dow - 1) as usize] += 1;
        }
        (0..7).map(|i| if cnt[i] > 0 { sum[i] / cnt[i] as f64 } else { 0.0 }).collect()
    };

    let ping = sqlx::query(
        "SELECT count(*), count(rtt_ms), AVG(rtt_ms)::float8, MIN(rtt_ms)::float8, MAX(rtt_ms)::float8
         FROM ping_results WHERE device_id=$1 AND ts > now() - interval '30 days'",
    )
    .bind(id)
    .fetch_one(db)
    .await?;
    let (samples, ok): (i64, i64) = (ping.get(0), ping.get(1));

    Ok(json!({
        "device": dev,
        "periods": periods,
        "sessions": {
            "count": s.get::<i64,_>(0), "total_secs": s.get::<f64,_>(1), "avg_secs": s.get::<f64,_>(2),
            "shortest_secs": s.get::<f64,_>(3), "count_30d": s.get::<i64,_>(4), "longest": longest,
        },
        "days_30": {
            "active_days": active_days,
            "avg_per_active_day_secs": if active_days > 0 { daily_total / active_days as f64 } else { 0.0 },
            "best_day": best_day,
            "daily": daily.iter().map(|(t, v)| json!({"t": t, "secs": v})).collect::<Vec<_>>(),
        },
        "by_hour": by_hour,
        "by_weekday": by_weekday,
        "ping_30d": {
            "samples": samples,
            "availability": if samples > 0 { Some(100.0 * ok as f64 / samples as f64) } else { None },
            "avg_ms": ping.get::<Option<f64>,_>(2), "min_ms": ping.get::<Option<f64>,_>(3), "max_ms": ping.get::<Option<f64>,_>(4),
        },
    }))
}

async fn device_stats_api(State(st): State<AppState>, Path(id): Path<i32>) -> ApiResult {
    Ok(Json(device_stats(&st.db, id).await?).into_response())
}

fn csv_row(out: &mut String, fields: &[String]) {
    out.push_str(&fields.iter().map(|f| csv_field(f)).collect::<Vec<_>>().join(","));
    out.push('\n');
}

fn fmt_ts(t: &DateTime<Utc>) -> String {
    t.with_timezone(&chrono::Local).format("%d-%m-%Y %H:%M:%S").to_string()
}

/// One CSV with several sections (summary, periods, daily, hour of day, weekday, sessions).
/// Data of the device dialog that is not part of the statistics.
#[derive(Default)]
struct DeviceCsvExtra {
    ports_scanned: Option<DateTime<Utc>>,
    /// port, proto, service, open since
    ports: Vec<(i32, String, Option<String>, DateTime<Utc>)>,
    /// ip, since
    ips: Vec<(String, DateTime<Utc>)>,
    /// description, enabled, next run, last run
    wakes: Vec<(String, bool, Option<DateTime<Utc>>, Option<DateTime<Utc>>)>,
    /// protocol, name, capabilities, our port, last seen
    neighbor: Option<(String, Option<String>, Vec<String>, Option<String>, DateTime<Utc>)>,
}

async fn device_csv_extra(db: &PgPool, id: i32) -> Result<DeviceCsvExtra, sqlx::Error> {
    let ports_scanned: Option<DateTime<Utc>> = sqlx::query_scalar("SELECT ports_scanned_at FROM devices WHERE id=$1").bind(id).fetch_optional(db).await?.flatten();
    let ports = sqlx::query_as("SELECT port, proto, service, first_seen FROM device_ports WHERE device_id=$1 ORDER BY proto, port").bind(id).fetch_all(db).await?;
    let ips = sqlx::query_as("SELECT ip, ts FROM ip_history WHERE device_id=$1 ORDER BY ts DESC, id DESC").bind(id).fetch_all(db).await?;
    let now = chrono::Local::now();
    let wakes = sqlx::query("SELECT id, device_id, once_at, time_of_day, days, enabled, last_run, created_at FROM wake_schedules WHERE device_id=$1 ORDER BY id")
        .bind(id)
        .fetch_all(db)
        .await?
        .iter()
        .map(|r| {
            let w = WakeSched {
                once_at: r.get("once_at"),
                time_of_day: r.get("time_of_day"),
                days: r.get("days"),
                enabled: r.get("enabled"),
                last_run: r.get("last_run"),
                created_at: r.get("created_at"),
            };
            const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
            let desc = match (w.once_at, &w.time_of_day) {
                (Some(at), _) => format!("once {}", fmt_ts(&at).get(..16).unwrap_or("")),
                (None, t) => format!(
                    "weekly {} {}",
                    days_list(w.days).iter().map(|d| DAYS[(*d as usize).clamp(1, 7) - 1]).collect::<Vec<_>>().join(","),
                    t.as_deref().unwrap_or("")
                ),
            };
            (desc, w.enabled, next_occurrence(&w, &now), w.last_run)
        })
        .collect();
    let neighbor = sqlx::query_as(
        "SELECT n.protocol, n.name, n.capabilities, n.port_id, n.last_seen FROM lldp_neighbors n JOIN devices d ON d.id=$1
         WHERE n.src_mac = d.mac OR n.chassis_id = d.mac OR (n.mgmt_ip IS NOT NULL AND n.mgmt_ip = d.ip) ORDER BY n.last_seen DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(DeviceCsvExtra { ports_scanned, ports, ips, wakes, neighbor })
}

fn device_csv(st: &Value, sessions: &[(DateTime<Utc>, DateTime<Utc>)], x: &DeviceCsvExtra) -> String {
    let d = &st["device"];
    let s = |v: &Value| match v {
        Value::String(x) => x.clone(),
        Value::Null => String::new(),
        x => x.to_string(),
    };
    let f1 = |v: &Value| v.as_f64().map(|x| format!("{x:.1}")).unwrap_or_default();
    let name = [&d["alias"], &d["hostname"], &d["ip"]].iter().find_map(|v| v.as_str()).unwrap_or("").to_string();
    let mut out = String::from("\u{feff}");
    let row = |out: &mut String, f: &[&str]| csv_row(out, &f.iter().map(|x| x.to_string()).collect::<Vec<_>>());
    row(&mut out, &["section", "key", "value", "extra"]);
    for (k, v) in [
        ("name", name),
        ("alias", s(&d["alias"])),
        ("hostname", s(&d["hostname"])),
        ("ip", s(&d["ip"])),
        ("mac", s(&d["mac"])),
        ("vendor", s(&d["vendor"])),
        ("network", s(&d["network"])),
        ("note", s(&d["note"])),
        ("online", if d["online"].as_bool().unwrap_or(false) { "yes".into() } else { "no".into() }),
        ("approved", if d["approved"].as_bool().unwrap_or(false) { "yes".into() } else { "no".into() }),
        ("random_mac", if d["random_mac"].as_bool().unwrap_or(false) { "yes".into() } else { "no".into() }),
        ("watch_online_offline", if d["watch"].as_bool().unwrap_or(false) { "yes".into() } else { "no".into() }),
        ("ping_monitoring", if d["ping"].as_bool().unwrap_or(false) { "yes".into() } else { "no".into() }),
        ("ping_down", if d["ping_down"].as_bool().unwrap_or(false) { "yes".into() } else { "no".into() }),
        ("ip_conflict", if d["ip_conflict"].as_bool().unwrap_or(false) { "yes".into() } else { "no".into() }),
        ("first_seen", fmt_local(&d["first_seen"])),
        ("last_seen", fmt_local(&d["last_seen"])),
        ("ports_scanned", x.ports_scanned.as_ref().map(fmt_ts).unwrap_or_default()),
    ] {
        row(&mut out, &["device", k, &v, ""]);
    }
    for (port, proto, service, since) in &x.ports {
        let flag = if risky_port(*port) { "insecure" } else { "" };
        row(&mut out, &["open_port", &format!("{port}/{proto}"), service.as_deref().unwrap_or(""), &format!("since {}{}", fmt_ts(since), if flag.is_empty() { String::new() } else { format!(" – {flag}") })]);
    }
    for (ip, since) in &x.ips {
        row(&mut out, &["ip_history", ip, &fmt_ts(since), ""]);
    }
    for (desc, enabled, next, last) in &x.wakes {
        let extra = format!(
            "next {} · last {}",
            next.as_ref().map(fmt_ts).unwrap_or_else(|| "–".into()),
            last.as_ref().map(fmt_ts).unwrap_or_else(|| "–".into())
        );
        row(&mut out, &["wake_schedule", desc, if *enabled { "active" } else { "off" }, &extra]);
    }
    if let Some((proto, nname, caps, port, seen)) = &x.neighbor {
        row(&mut out, &["network_device", "protocol", proto, ""]);
        row(&mut out, &["network_device", "name", nname.as_deref().unwrap_or(""), ""]);
        row(&mut out, &["network_device", "type", &caps.join(", "), ""]);
        row(&mut out, &["network_device", "server_connected_to_port", port.as_deref().unwrap_or(""), ""]);
        row(&mut out, &["network_device", "last_announcement", &fmt_ts(seen), ""]);
    }
    for k in STAT_PERIODS {
        let p = &st["periods"][k];
        let secs = p["secs"].as_f64().unwrap_or(0.0);
        let avail = p["availability"].as_f64().map(|a| format!("{a:.1} %")).unwrap_or_default();
        row(&mut out, &["connected", k, &fmt_hms(secs), &avail]);
    }
    let ss = &st["sessions"];
    for (k, v) in [
        ("count", s(&ss["count"])),
        ("count_30d", s(&ss["count_30d"])),
        ("total", fmt_hms(ss["total_secs"].as_f64().unwrap_or(0.0))),
        ("average", fmt_hms(ss["avg_secs"].as_f64().unwrap_or(0.0))),
        ("shortest", fmt_hms(ss["shortest_secs"].as_f64().unwrap_or(0.0))),
        ("longest", fmt_hms(ss["longest"]["secs"].as_f64().unwrap_or(0.0))),
    ] {
        row(&mut out, &["sessions", k, &v, ""]);
    }
    let dd = &st["days_30"];
    row(&mut out, &["days_30", "active_days", &s(&dd["active_days"]), ""]);
    row(&mut out, &["days_30", "avg_per_active_day", &fmt_hms(dd["avg_per_active_day_secs"].as_f64().unwrap_or(0.0)), ""]);
    let p = &st["ping_30d"];
    for (k, v) in [("samples", s(&p["samples"])), ("availability_pct", f1(&p["availability"])), ("avg_ms", f1(&p["avg_ms"])), ("min_ms", f1(&p["min_ms"])), ("max_ms", f1(&p["max_ms"]))] {
        row(&mut out, &["ping_30d", k, &v, ""]);
    }
    for b in dd["daily"].as_array().into_iter().flatten() {
        let t = fmt_local(&b["t"]);
        row(&mut out, &["daily", t.get(..10).unwrap_or(""), &fmt_hms(b["secs"].as_f64().unwrap_or(0.0)), ""]);
    }
    for (h, v) in st["by_hour"].as_array().into_iter().flatten().enumerate() {
        row(&mut out, &["hour_of_day_avg", &format!("{h:02}"), &fmt_hms(v.as_f64().unwrap_or(0.0)), ""]);
    }
    for (i, v) in st["by_weekday"].as_array().into_iter().flatten().enumerate() {
        let day = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"][i.min(6)];
        row(&mut out, &["weekday_avg", day, &fmt_hms(v.as_f64().unwrap_or(0.0)), ""]);
    }
    for (a, b) in sessions {
        row(&mut out, &["session", &fmt_ts(a), &fmt_ts(b), &fmt_hms((*b - *a).num_milliseconds() as f64 / 1000.0)]);
    }
    out
}

async fn device_export_csv(State(st): State<AppState>, Path(id): Path<i32>) -> ApiResult {
    let stats = device_stats(&st.db, id).await?;
    let sessions: Vec<(DateTime<Utc>, DateTime<Utc>)> = sqlx::query_as("SELECT start_ts, end_ts FROM presence WHERE device_id=$1 ORDER BY start_ts DESC")
        .bind(id)
        .fetch_all(&st.db)
        .await?;
    // file name from the MAC (safe characters only)
    let tag: String = stats["device"]["mac"].as_str().or(stats["device"]["ip"].as_str()).unwrap_or("device").chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    let fname = format!("device-{}-{}.csv", tag.to_lowercase(), chrono::Local::now().format("%d-%m-%Y"));
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (axum::http::header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}\"")),
        ],
        device_csv(&stats, &sessions, &device_csv_extra(&st.db, id).await?),
    )
        .into_response())
}

// ---------------- event log ----------------

#[derive(Deserialize)]
struct LogQuery {
    kind: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
}

async fn read_log(State(st): State<AppState>, Query(q): Query<LogQuery>) -> ApiResult {
    let limit = q.limit.unwrap_or(500).clamp(1, 5000);
    let entries = st.log.read(limit, q.kind.as_deref(), q.q.as_deref());
    Ok(Json(json!({"entries": entries, "file": st.log.path().display().to_string()})).into_response())
}

async fn download_log(State(st): State<AppState>) -> ApiResult {
    // up to 10 MB: read on a blocking thread, not on an async worker
    let path = st.log.path().to_path_buf();
    let text = tokio::task::spawn_blocking(move || std::fs::read_to_string(path).unwrap_or_default()).await.unwrap_or_default();
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (axum::http::header::CONTENT_DISPOSITION, "attachment; filename=\"events.log\""),
        ],
        text,
    )
        .into_response())
}

/// Store a ping result and log PING_DOWN after `threshold` consecutive failures / PING_UP on recovery.
async fn record_ping(db: &PgPool, log: &EventLog, id: i32, rtt: Option<f64>, now: DateTime<Utc>, threshold: i64) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO ping_results(device_id, ts, rtt_ms) VALUES($1,$2,$3)")
        .bind(id)
        .bind(now)
        .bind(rtt)
        .execute(db)
        .await?;
    let row = sqlx::query(
        "UPDATE devices d SET
            ping_fail = CASE WHEN $2 THEN 0 ELSE d.ping_fail + 1 END,
            ping_down = CASE WHEN $2 THEN FALSE WHEN d.ping_fail + 1 >= $3 THEN TRUE ELSE d.ping_down END
         FROM devices old WHERE d.id=$1 AND old.id=d.id
         RETURNING old.ping_down, d.ping_down, d.ping_fail, COALESCE(d.alias, d.hostname, d.ip), d.ip",
    )
    .bind(id)
    .bind(rtt.is_some())
    .bind(threshold as i32)
    .fetch_optional(db)
    .await?;
    if let Some(r) = row {
        let (was, is): (bool, bool) = (r.get(0), r.get(1));
        let (name, ip): (String, String) = (r.get(3), r.get(4));
        if !was && is {
            log.write("PING_DOWN", &format!("{name} ({ip}) stopped responding to ping ({} failed attempts)", r.get::<i32, _>(2)));
        } else if was && !is {
            log.write("PING_UP", &format!("{name} ({ip}) responds to ping again ({:.2} ms)", rtt.unwrap_or(0.0)));
        }
    }
    Ok(())
}

// ---------------- known / unknown, random MAC ----------------

/// Locally administered ("random"/private) MAC: bit 1 of the first octet is set -> 2nd hex digit is 2, 6, A or E.
fn is_random_mac(mac: &str) -> bool {
    matches!(mac.chars().nth(1).map(|c| c.to_ascii_uppercase()), Some('2' | '6' | 'A' | 'E'))
}

#[derive(Deserialize)]
struct ApproveReq {
    ids: Vec<i32>,
    approved: Option<bool>,
}

async fn approve_devices(State(st): State<AppState>, Json(r): Json<ApproveReq>) -> ApiResult {
    let res = sqlx::query("UPDATE devices SET approved=$1 WHERE id = ANY($2)")
        .bind(r.approved.unwrap_or(true))
        .bind(&r.ids)
        .execute(&st.db)
        .await?;
    Ok(Json(json!({"ok": true, "updated": res.rows_affected()})).into_response())
}


#[cfg(test)]
mod tests;
