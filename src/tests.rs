use super::*;
use axum::body::Body;
use axum::http::{header, Request as HttpRequest};
use chrono::Duration as ChDuration;
use http_body_util::BodyExt;
use tower::ServiceExt;

// ======================= unit tests =======================

#[test]
fn cidr_is_validated_and_normalized() {
    assert_eq!(validate_cidr("192.168.1.0/24").unwrap(), "192.168.1.0/24");
    assert_eq!(validate_cidr(" 192.168.1.77/24 ").unwrap(), "192.168.1.0/24");
    assert_eq!(validate_cidr("10.0.0.0/16").unwrap(), "10.0.0.0/16");
    assert!(validate_cidr("10.0.0.0/8").is_err(), "too large range must be rejected");
    assert!(validate_cidr("192.168.1.0").is_err());
    assert!(validate_cidr("hello").is_err());
    assert!(validate_cidr("300.1.1.0/24").is_err());
}

#[test]
fn period_is_normalized() {
    for p in ["day", "week", "month", "year", "24h", "7d", "30d", "all"] {
        assert_eq!(norm_period(Some(p.into())), p);
    }
    assert_eq!(norm_period(None), "day");
    assert_eq!(norm_period(Some("'; DROP TABLE x".into())), "day");
}

#[test]
fn password_hash_roundtrip() {
    let h = hash_password("secret");
    assert_ne!(h, "secret");
    assert!(verify_password("secret", &h));
    assert!(!verify_password("Secret", &h));
    assert!(!verify_password("secret", "not-a-hash"));
    assert_ne!(hash_password("secret"), h, "salt must differ");
}

#[test]
fn magic_packet_format() {
    let p = magic_packet("AA:BB:CC:DD:EE:01").unwrap();
    assert_eq!(p.len(), 102);
    assert!(p[..6].iter().all(|b| *b == 0xFF));
    for i in 0..16 {
        assert_eq!(&p[6 + i * 6..12 + i * 6], &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01]);
    }
    assert_eq!(magic_packet("aa-bb-cc-dd-ee-01").unwrap(), p);
    assert!(magic_packet("AA:BB:CC:DD:EE").is_none());
    assert!(magic_packet("AA:BB:CC:DD:EE:GG").is_none());
    assert!(magic_packet("AAA:BB:CC:DD:EE:01").is_none());
    assert!(magic_packet("").is_none());
}

const NMAP_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sn -oX - 192.168.1.0/24">
<host><status state="up" reason="arp-response"/>
<address addr="192.168.1.1" addrtype="ipv4"/>
<address addr="e8:48:b8:c8:19:6a" addrtype="mac" vendor="TP-Link Limited"/>
<hostnames><hostname name="_gateway" type="PTR"/></hostnames></host>
<host><status state="up" reason="localhost-response"/>
<address addr="192.168.1.189" addrtype="ipv4"/><hostnames/></host>
<host><status state="down" reason="no-response"/>
<address addr="192.168.1.50" addrtype="ipv4"/></host>
<host><status state="up" reason="arp-response"/>
<address addr="192.168.1.60" addrtype="ipv4"/>
<address addr="00:11:22:33:44:55" addrtype="mac"/></host>
<runstats><hosts up="3" down="1" total="4"/></runstats>
</nmaprun>"#;

#[test]
fn nmap_xml_is_parsed() {
    let hosts = parse_nmap_xml(NMAP_XML).unwrap();
    assert_eq!(hosts.len(), 3, "down hosts must be skipped");
    assert_eq!(hosts[0].ip, "192.168.1.1");
    assert_eq!(hosts[0].mac.as_deref(), Some("E8:48:B8:C8:19:6A"), "MAC is upper-cased");
    assert_eq!(hosts[0].vendor.as_deref(), Some("TP-Link Limited"));
    assert_eq!(hosts[0].hostname.as_deref(), Some("_gateway"));
    assert_eq!(hosts[1].ip, "192.168.1.189");
    assert!(hosts[1].mac.is_none());
    assert!(hosts[1].hostname.is_none());
    assert_eq!(hosts[2].mac.as_deref(), Some("00:11:22:33:44:55"));
    assert!(hosts[2].vendor.is_none());
}

#[test]
fn nmap_garbage_is_error() {
    assert!(parse_nmap_xml("not xml").is_err());
    assert!(parse_nmap_xml("<nmaprun></nmaprun>").unwrap().is_empty());
}

// ======================= integration tests (need PostgreSQL) =======================
// Set TEST_DATABASE_URL (a dedicated, disposable database!). Its public schema is wiped.

fn temp_log() -> std::path::PathBuf {
    let n: u64 = rand::random();
    std::env::temp_dir().join(format!("devices-monitor-test-{n}.log"))
}

fn kinds(log: &EventLog) -> Vec<String> {
    let mut v: Vec<String> = log.read(1000, None, None).iter().map(|e| e["kind"].as_str().unwrap().to_string()).collect();
    v.reverse(); // chronological
    v
}

static DB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn test_state() -> Option<AppState> {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set – skipping DB test");
        return None;
    };
    let db = connect_db(&url, "UTC").await.expect("connect test db");
    sqlx::raw_sql("DROP SCHEMA public CASCADE; CREATE SCHEMA public;").execute(&db).await.unwrap();
    init_db(&db).await.unwrap();
    Some(AppState::new(db, EventLog::new(temp_log())))
}

macro_rules! setup {
    ($guard:ident, $st:ident) => {
        let $guard = DB_LOCK.lock().await;
        let Some($st) = test_state().await else { return };
    };
}

async fn call(app: &Router, method: &str, uri: &str, cookie: Option<&str>, body: Option<Value>) -> (StatusCode, Value, Option<String>) {
    let mut b = HttpRequest::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    let req = match body {
        Some(v) => b.header(header::CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let set_cookie = res
        .headers()
        .get(header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string());
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json, set_cookie)
}

async fn login(app: &Router, user: &str, pw: &str) -> Option<String> {
    let (s, _, c) = call(app, "POST", "/api/login", None, Some(json!({"username": user, "password": pw}))).await;
    if s == StatusCode::OK { c } else { None }
}

fn host(ip: &str, mac: Option<&str>) -> Host {
    Host { ip: ip.into(), mac: mac.map(String::from), vendor: Some("ACME".into()), hostname: None }
}

async fn net_id(st: &AppState) -> i32 {
    sqlx::query_scalar("SELECT id FROM networks ORDER BY id LIMIT 1").fetch_one(&st.db).await.unwrap()
}

#[tokio::test]
async fn default_user_and_network_are_seeded() {
    setup!(_g, st);
    let users: Vec<String> = sqlx::query_scalar("SELECT username FROM users").fetch_all(&st.db).await.unwrap();
    assert_eq!(users, vec!["admin"]);
    let cidr: String = sqlx::query_scalar("SELECT cidr FROM networks").fetch_one(&st.db).await.unwrap();
    assert_eq!(cidr, "192.168.1.0/24");
    // init is idempotent
    init_db(&st.db).await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM networks").fetch_one(&st.db).await.unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn auth_flow() {
    setup!(_g, st);
    let app = build_app(st);
    assert!(login(&app, "admin", "wrong").await.is_none());
    assert!(login(&app, "nobody", "admin").await.is_none());

    let (s, _, _) = call(&app, "GET", "/api/devices", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = call(&app, "GET", "/api/me", Some("sid=forged"), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let c = login(&app, "admin", "admin").await.expect("login");
    let (s, me, _) = call(&app, "GET", "/api/me", Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["username"], "admin");

    let (s, _, _) = call(&app, "POST", "/api/logout", Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = call(&app, "GET", "/api/me", Some(&c), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "session must be invalid after logout");

    // index page is public
    let (s, _, _) = call(&app, "GET", "/", None, None).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn change_password() {
    setup!(_g, st);
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();

    let (s, j, _) = call(&app, "POST", "/api/password", Some(&c), Some(json!({"old_password": "bad", "new_password": "newpass"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(j["error"], "Current password is incorrect");

    let (s, _, _) = call(&app, "POST", "/api/password", Some(&c), Some(json!({"old_password": "admin", "new_password": "ab"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "too short");

    let (s, _, _) = call(&app, "POST", "/api/password", Some(&c), Some(json!({"old_password": "admin", "new_password": "newpass"}))).await;
    assert_eq!(s, StatusCode::OK);
    assert!(login(&app, "admin", "admin").await.is_none());
    assert!(login(&app, "admin", "newpass").await.is_some());
}

#[tokio::test]
async fn network_crud() {
    setup!(_g, st);
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();

    let (s, _, _) = call(&app, "POST", "/api/networks", Some(&c), Some(json!({"name": "IoT", "cidr": "192.168.2.5/24"}))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, nets, _) = call(&app, "GET", "/api/networks", Some(&c), None).await;
    let nets = nets.as_array().unwrap();
    assert_eq!(nets.len(), 2);
    assert_eq!(nets[1]["cidr"], "192.168.2.0/24");
    assert_eq!(nets[1]["name"], "IoT");

    let (s, _, _) = call(&app, "POST", "/api/networks", Some(&c), Some(json!({"name": "dup", "cidr": "192.168.2.0/24"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "duplicate");
    let (s, _, _) = call(&app, "POST", "/api/networks", Some(&c), Some(json!({"name": "x", "cidr": "nope"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "invalid");

    let id = nets[1]["id"].as_i64().unwrap();
    let (s, _, _) = call(&app, "PUT", &format!("/api/networks/{id}"), Some(&c), Some(json!({"name": "IoT2", "cidr": "192.168.3.0/24", "enabled": false}))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, nets, _) = call(&app, "GET", "/api/networks", Some(&c), None).await;
    assert_eq!(nets[1]["name"], "IoT2");
    assert_eq!(nets[1]["enabled"], false);

    let (s, _, _) = call(&app, "DELETE", &format!("/api/networks/{id}"), Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    let (_, nets, _) = call(&app, "GET", "/api/networks", Some(&c), None).await;
    assert_eq!(nets.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn device_is_identified_by_mac_when_ip_changes() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let t0 = Utc::now() - ChDuration::minutes(10);
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.10", Some("AA:BB:CC:00:00:01"))], 195, t0, 5).await.unwrap();

    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (_, r, _) = call(&app, "GET", "/api/devices?period=all", Some(&c), None).await;
    let id = r["devices"][0]["id"].as_i64().unwrap();
    let (s, _, _) = call(&app, "PUT", &format!("/api/devices/{id}"), Some(&c), Some(json!({"alias": " Laptop ", "note": "Office desk"}))).await;
    assert_eq!(s, StatusCode::OK);

    // same MAC, new IP (DHCP lease changed)
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.77", Some("AA:BB:CC:00:00:01"))], 195, t0 + ChDuration::minutes(1), 5).await.unwrap();

    let (_, r, _) = call(&app, "GET", "/api/devices?period=all", Some(&c), None).await;
    let devs = r["devices"].as_array().unwrap();
    assert_eq!(devs.len(), 1, "must still be one device");
    assert_eq!(devs[0]["ip"], "192.168.1.77");
    assert_eq!(devs[0]["alias"], "Laptop", "alias trimmed and kept across IP change");
    assert_eq!(devs[0]["note"], "Office desk");

    // another device takes the old IP -> new separate device, no name inherited
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.10", Some("AA:BB:CC:00:00:02"))], 195, t0 + ChDuration::minutes(2), 5).await.unwrap();
    let (_, r, _) = call(&app, "GET", "/api/devices?period=all", Some(&c), None).await;
    let devs = r["devices"].as_array().unwrap();
    assert_eq!(devs.len(), 2);
    let other = devs.iter().find(|d| d["mac"] == "AA:BB:CC:00:00:02").unwrap();
    assert!(other["alias"].is_null());

    // empty values clear alias and note
    call(&app, "PUT", &format!("/api/devices/{id}"), Some(&c), Some(json!({"alias": "", "note": "  "}))).await;
    let (_, r, _) = call(&app, "GET", "/api/devices?period=all", Some(&c), None).await;
    let d = r["devices"].as_array().unwrap().iter().find(|d| d["id"] == id).unwrap().clone();
    assert!(d["alias"].is_null() && d["note"].is_null());
}

#[tokio::test]
async fn presence_sessions_and_connected_time() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let mac = Some("AA:BB:CC:00:00:10");
    let grace = 195; // 60s interval * 3 misses + 15
    let base = Utc::now() - ChDuration::hours(3);
    // session 1: seen every minute for 10 minutes
    for m in 0..=10 {
        record_scan(&st.db, &st.log, nid, &[host("192.168.1.20", mac)], grace, base + ChDuration::minutes(m), 5).await.unwrap();
    }
    // gap of 1 hour (> grace) -> session 2 lasting 5 minutes
    for m in 70..=75 {
        record_scan(&st.db, &st.log, nid, &[host("192.168.1.20", mac)], grace, base + ChDuration::minutes(m), 5).await.unwrap();
    }
    let sess: Vec<(DateTime<Utc>, DateTime<Utc>)> = sqlx::query_as("SELECT start_ts, end_ts FROM presence ORDER BY start_ts")
        .fetch_all(&st.db)
        .await
        .unwrap();
    assert_eq!(sess.len(), 2);
    assert_eq!((sess[0].1 - sess[0].0).num_minutes(), 10);
    assert_eq!((sess[1].1 - sess[1].0).num_minutes(), 5);

    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (_, r, _) = call(&app, "GET", "/api/devices?period=all", Some(&c), None).await;
    let d = &r["devices"][0];
    assert!((d["connected_secs"].as_f64().unwrap() - 900.0).abs() < 1.0, "10 + 5 minutes");
    assert_eq!(d["online"], false, "last seen 1h45m ago");
    let id = d["id"].as_i64().unwrap();

    let (s, ss, _) = call(&app, "GET", &format!("/api/devices/{id}/sessions"), Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(ss.as_array().unwrap().len(), 2);

    for (g, n) in [("hour", 24), ("day", 30), ("week", 12), ("month", 12)] {
        let (s, h, _) = call(&app, "GET", &format!("/api/devices/{id}/history?group={g}"), Some(&c), None).await;
        assert_eq!(s, StatusCode::OK);
        let b = h["buckets"].as_array().unwrap();
        assert_eq!(b.len(), n, "bucket count for {g}");
        let total: f64 = b.iter().map(|x| x["secs"].as_f64().unwrap()).sum();
        assert!((total - 900.0).abs() < 1.0, "history total for {g} = {total}");
    }

    // a fresh sighting now makes it online with online_since = now
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.20", mac)], grace, Utc::now(), 5).await.unwrap();
    let (_, r, _) = call(&app, "GET", "/api/devices?period=24h", Some(&c), None).await;
    assert_eq!(r["devices"][0]["online"], true);
    assert!(r["devices"][0]["online_since"].is_string());
}

#[tokio::test]
async fn host_without_mac_is_keyed_by_ip() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let now = Utc::now();
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.189", None)], 195, now, 5).await.unwrap();
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.189", None)], 195, now + ChDuration::seconds(60), 5).await.unwrap();
    let keys: Vec<String> = sqlx::query_scalar("SELECT device_key FROM devices").fetch_all(&st.db).await.unwrap();
    assert_eq!(keys, vec!["ip:192.168.1.189"]);
}

#[tokio::test]
async fn stats_endpoint() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let now = Utc::now();
    let hosts = [host("192.168.1.2", Some("AA:00:00:00:00:01")), host("192.168.1.3", Some("AA:00:00:00:00:02"))];
    for m in [2, 1, 0] {
        record_scan(&st.db, &st.log, nid, &hosts, 195, now - ChDuration::minutes(m), 5).await.unwrap();
    }

    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, j, _) = call(&app, "GET", "/api/stats?period=all", Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j["total"], 2);
    assert_eq!(j["online"], 2);
    assert_eq!(j["new_week"], 2);
    assert_eq!(j["top"].as_array().unwrap().len(), 2);
    assert_eq!(j["timeline"].as_array().unwrap().len(), 24);
    assert_eq!(j["daily"].as_array().unwrap().len(), 30);
    let daily_secs: f64 = j["daily"].as_array().unwrap().iter().map(|x| x["secs"].as_f64().unwrap()).sum();
    assert!((daily_secs - 240.0).abs() < 1.0, "2 devices x 2 min, empty days must be 0 (got {daily_secs})");
    assert_eq!(j["by_hour"].as_array().unwrap().len(), 24);
    assert_eq!(j["vendors"][0]["name"], "ACME");
    assert_eq!(j["vendors"][0]["count"], 2);

    let (_, j, _) = call(&app, "GET", &format!("/api/stats?network={}", nid + 999), Some(&c), None).await;
    assert_eq!(j["total"], 0, "network filter");
}

#[tokio::test]
async fn settings_validation() {
    setup!(_g, st);
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (_, j, _) = call(&app, "GET", "/api/settings", Some(&c), None).await;
    assert_eq!(j["scan_interval"], 60);

    let (s, _, _) = call(&app, "PUT", "/api/settings", Some(&c), Some(json!({"scan_interval": 5, "offline_after_misses": 3, "retention_days": 30}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = call(&app, "PUT", "/api/settings", Some(&c), Some(json!({"scan_interval": 120, "offline_after_misses": 0, "retention_days": 30}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = call(&app, "PUT", "/api/settings", Some(&c), Some(json!({"scan_interval": 120, "offline_after_misses": 2, "retention_days": 30}))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, j, _) = call(&app, "GET", "/api/settings", Some(&c), None).await;
    assert_eq!(j["scan_interval"], 120);
    assert_eq!(j["offline_after_misses"], 2);
    assert_eq!(j["retention_days"], 30);
}

#[tokio::test]
async fn wake_on_lan_endpoint() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.5", Some("AA:BB:CC:DD:EE:FF")), host("192.168.1.6", None)], 195, Utc::now(), 5)
        .await
        .unwrap();
    let ids: Vec<(i32, Option<String>)> = sqlx::query_as("SELECT id, mac FROM devices").fetch_all(&st.db).await.unwrap();
    let with_mac = ids.iter().find(|x| x.1.is_some()).unwrap().0;
    let without = ids.iter().find(|x| x.1.is_none()).unwrap().0;

    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, j, _) = call(&app, "POST", &format!("/api/devices/{with_mac}/wake"), Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j["mac"], "AA:BB:CC:DD:EE:FF");
    let (s, _, _) = call(&app, "POST", &format!("/api/devices/{without}/wake"), Some(&c), None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = call(&app, "POST", "/api/devices/999999/wake", Some(&c), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call(&app, "POST", &format!("/api/devices/{with_mac}/wake"), None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn delete_device_removes_history() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.9", Some("AA:BB:CC:DD:EE:09"))], 195, Utc::now(), 5).await.unwrap();
    let id: i32 = sqlx::query_scalar("SELECT id FROM devices").fetch_one(&st.db).await.unwrap();
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, _, _) = call(&app, "DELETE", &format!("/api/devices/{id}"), Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM presence").fetch_one(&st.db).await.unwrap();
    assert_eq!(n, 0);
}

// ======================= v3: log, watch, ping, timeline, CSV =======================

#[test]
fn log_line_parsing() {
    let (ts, k, m) = eventlog::parse_line("28-11-2026 14:05:01 [NEW] New device appeared: x [y]").unwrap();
    assert_eq!(ts, "28-11-2026 14:05:01");
    assert_eq!(k, "NEW");
    assert_eq!(m, "New device appeared: x [y]");
    assert!(eventlog::parse_line("garbage").is_none());
    assert!(eventlog::parse_line("28-11-2026 14:05:01 no kind here").is_none());
    assert!(eventlog::parse_line("").is_none());
}

#[test]
fn event_log_write_read_filter() {
    let path = temp_log();
    let log = EventLog::new(&path);
    log.write("NEW", "first device");
    log.write("ONLINE", "laptop connected\nwith newline");
    log.write("OFFLINE", "laptop disconnected");
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(text.lines().count(), 3, "newlines in messages must not break lines");
    let first = text.lines().next().unwrap();
    // dd-mm-yyyy HH:MM:SS
    let b = first.as_bytes();
    assert!(b[2] == b'-' && b[5] == b'-' && b[10] == b' ' && b[13] == b':', "timestamp format: {first}");

    let all = log.read(10, None, None);
    assert_eq!(all.len(), 3);
    assert_eq!(all[0]["kind"], "OFFLINE", "newest first");
    assert_eq!(log.read(10, Some("NEW"), None).len(), 1);
    assert_eq!(log.read(10, Some(""), None).len(), 3);
    assert_eq!(log.read(10, None, Some("LAPTOP")).len(), 2, "case-insensitive search");
    assert_eq!(log.read(1, None, None).len(), 1);
    let _ = std::fs::remove_file(path);
}

#[test]
fn ping_output_parsing() {
    let ok = "PING 192.168.1.1 (192.168.1.1) 56(84) bytes of data.\n64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=0.412 ms\n";
    assert_eq!(parse_ping_rtt(ok), Some(0.412));
    assert_eq!(parse_ping_rtt("64 bytes from x: icmp_seq=1 ttl=64 time=12 ms"), Some(12.0));
    assert_eq!(parse_ping_rtt("1 packets transmitted, 0 received, 100% packet loss"), None);
    assert_eq!(parse_ping_rtt(""), None);
}

#[test]
fn csv_formatting() {
    assert_eq!(csv_field(r#"say "hi", ok"#), r#""say ""hi"", ok""#);
    assert_eq!(fmt_hms(3725.4), "1:02:05");
    assert_eq!(fmt_hms(-5.0), "0:00:00");
    let devs = vec![json!({"alias": "TV, living room", "hostname": null, "ip": "192.168.1.5", "mac": "AA:BB:CC:DD:EE:FF",
        "vendor": null, "network": "Home", "note": "has \"quotes\"", "online": true,
        "first_seen": "2026-11-28T10:00:00Z", "last_seen": "2026-11-28T11:00:00Z", "connected_secs": 3600.0})];
    let csv = devices_csv(&devs);
    let lines: Vec<&str> = csv.trim_start_matches('\u{feff}').lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("name,alias,hostname,ip,mac"));
    assert!(lines[1].starts_with(r#""TV, living room","TV, living room","","192.168.1.5","AA:BB:CC:DD:EE:FF""#), "{}", lines[1]);
    assert!(lines[1].contains(r#""has ""quotes""""#));
    assert!(lines[1].ends_with(r#""3600","1:00:00""#));
    // dd-mm-yyyy dates
    let first_seen = lines[1].split("\",\"").nth(9).unwrap();
    assert!(first_seen.len() == 19 && &first_seen[2..3] == "-" && &first_seen[5..6] == "-", "{first_seen}");
}

#[tokio::test]
async fn new_device_is_logged_once() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let now = Utc::now();
    let h = [host("192.168.1.30", Some("AA:BB:CC:00:00:30"))];
    record_scan(&st.db, &st.log, nid, &h, 195, now, 5).await.unwrap();
    record_scan(&st.db, &st.log, nid, &h, 195, now + ChDuration::seconds(60), 5).await.unwrap();
    // IP change is not a new device
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.31", Some("AA:BB:CC:00:00:30"))], 195, now + ChDuration::seconds(120), 5).await.unwrap();
    assert_eq!(kinds(&st.log), vec!["NEW"]);
    let e = &st.log.read(10, None, None)[0];
    let msg = e["msg"].as_str().unwrap();
    assert!(msg.contains("AA:BB:CC:00:00:30") && msg.contains("192.168.1.30") && msg.contains("ACME"), "{msg}");
}

#[tokio::test]
async fn watched_device_online_offline_events() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let grace = 195;
    let t = Utc::now() - ChDuration::hours(2);
    let watched = host("192.168.1.40", Some("AA:BB:CC:00:00:40"));
    let other = host("192.168.1.41", Some("AA:BB:CC:00:00:41"));
    record_scan(&st.db, &st.log, nid, &[watched.clone(), other.clone()], grace, t, 5).await.unwrap();

    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (_, r, _) = call(&app, "GET", "/api/devices?period=all", Some(&c), None).await;
    let id = r["devices"].as_array().unwrap().iter().find(|d| d["mac"] == "AA:BB:CC:00:00:40").unwrap()["id"].as_i64().unwrap();
    call(&app, "PUT", &format!("/api/devices/{id}"), Some(&c), Some(json!({"alias": "Phone"}))).await;
    // enabling watch only changes the flag; alias must be kept (partial update)
    let (s, _, _) = call(&app, "PUT", &format!("/api/devices/{id}"), Some(&c), Some(json!({"watch": true}))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, r, _) = call(&app, "GET", "/api/devices?period=all", Some(&c), None).await;
    let d = r["devices"].as_array().unwrap().iter().find(|d| d["id"] == id).unwrap().clone();
    assert_eq!(d["watch"], true);
    assert_eq!(d["alias"], "Phone");
    assert_eq!(kinds(&st.log), vec!["NEW", "NEW"], "enabling watch does not log by itself");

    // device was last seen 2h ago -> state recorded as offline; it comes back now
    let now = Utc::now();
    record_scan(&st.db, &st.log, nid, &[watched.clone(), other.clone()], grace, now, 5).await.unwrap();
    assert_eq!(kinds(&st.log), vec!["NEW", "NEW", "ONLINE"]);
    assert!(st.log.read(1, None, None)[0]["msg"].as_str().unwrap().starts_with("Phone connected"));
    // still online -> nothing new
    record_scan(&st.db, &st.log, nid, &[watched.clone(), other.clone()], grace, now + ChDuration::seconds(60), 5).await.unwrap();
    assert_eq!(check_offline(&st.db, &st.log, grace, now + ChDuration::seconds(120)).await.unwrap(), 0);
    assert_eq!(kinds(&st.log).len(), 3);

    // missing for longer than grace -> OFFLINE exactly once; unwatched device never logged
    assert_eq!(check_offline(&st.db, &st.log, grace, now + ChDuration::seconds(60 + grace + 1)).await.unwrap(), 1);
    assert_eq!(check_offline(&st.db, &st.log, grace, now + ChDuration::seconds(60 + grace + 100)).await.unwrap(), 0);
    assert_eq!(kinds(&st.log), vec!["NEW", "NEW", "ONLINE", "OFFLINE"]);
    assert!(st.log.read(1, None, None)[0]["msg"].as_str().unwrap().contains("Phone disconnected"));

    // log API
    let (s, j, _) = call(&app, "GET", "/api/log?kind=ONLINE", Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j["entries"].as_array().unwrap().len(), 1);
    let (_, j, _) = call(&app, "GET", "/api/log?q=phone", Some(&c), None).await;
    assert_eq!(j["entries"].as_array().unwrap().len(), 2);
    let (s, _, _) = call(&app, "GET", "/api/log", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = call(&app, "GET", "/api/log/download", Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);

    // disabling watch stops events
    call(&app, "PUT", &format!("/api/devices/{id}"), Some(&c), Some(json!({"watch": false}))).await;
    record_scan(&st.db, &st.log, nid, &[watched], grace, now + ChDuration::seconds(600), 5).await.unwrap();
    assert_eq!(kinds(&st.log).len(), 4);
}

#[tokio::test]
async fn day_timeline_endpoint() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let mac = Some("AA:BB:CC:00:00:50");
    // a session that started yesterday 23:50 and ended today 00:10 (UTC session TZ in tests)
    let today: DateTime<Utc> = sqlx::query_scalar("SELECT current_date::timestamptz").fetch_one(&st.db).await.unwrap();
    let start = today - ChDuration::minutes(10);
    for m in 0..=20 {
        record_scan(&st.db, &st.log, nid, &[host("192.168.1.50", mac)], 195, start + ChDuration::minutes(m), 5).await.unwrap();
    }
    let id: i32 = sqlx::query_scalar("SELECT id FROM devices").fetch_one(&st.db).await.unwrap();
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();

    let (s, t, _) = call(&app, "GET", &format!("/api/devices/{id}/timeline"), Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    let segs = t["segments"].as_array().unwrap();
    assert_eq!(segs.len(), 1);
    assert!((t["total_secs"].as_f64().unwrap() - 600.0).abs() < 1.0, "clipped to today: {}", t["total_secs"]);

    let y = (today - ChDuration::days(1)).format("%Y-%m-%d").to_string();
    let (_, t, _) = call(&app, "GET", &format!("/api/devices/{id}/timeline?date={y}"), Some(&c), None).await;
    assert!((t["total_secs"].as_f64().unwrap() - 600.0).abs() < 1.0, "clipped to yesterday");

    let (_, t, _) = call(&app, "GET", &format!("/api/devices/{id}/timeline?date=2020-01-01"), Some(&c), None).await;
    assert_eq!(t["segments"].as_array().unwrap().len(), 0);
    assert_eq!(t["total_secs"], 0.0);

    let (s, _, _) = call(&app, "GET", &format!("/api/devices/{id}/timeline?date=31-12-2026"), Some(&c), None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn ping_stats_endpoint() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.60", Some("AA:BB:CC:00:00:60"))], 195, Utc::now(), 5).await.unwrap();
    let id: i32 = sqlx::query_scalar("SELECT id FROM devices").fetch_one(&st.db).await.unwrap();
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();

    let (_, p, _) = call(&app, "GET", &format!("/api/devices/{id}/ping"), Some(&c), None).await;
    assert!(p["avail_24h"].is_null() && p["last_ts"].is_null(), "no samples yet");

    call(&app, "PUT", &format!("/api/devices/{id}"), Some(&c), Some(json!({"ping": true}))).await;
    let ping_on: bool = sqlx::query_scalar("SELECT ping FROM devices WHERE id=$1").bind(id).fetch_one(&st.db).await.unwrap();
    assert!(ping_on);

    // 3 replies + 1 timeout in the last hour, 1 timeout 3 days ago
    for (mins, rtt) in [(40, Some(1.0)), (30, Some(2.0)), (20, Some(3.0)), (10, None)] {
        sqlx::query("INSERT INTO ping_results(device_id, ts, rtt_ms) VALUES($1, now() - make_interval(mins => $2), $3)")
            .bind(id).bind(mins).bind(rtt).execute(&st.db).await.unwrap();
    }
    sqlx::query("INSERT INTO ping_results(device_id, ts, rtt_ms) VALUES($1, now() - interval '3 days', NULL)")
        .bind(id).execute(&st.db).await.unwrap();

    let (s, p, _) = call(&app, "GET", &format!("/api/devices/{id}/ping"), Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    assert!((p["avail_24h"].as_f64().unwrap() - 75.0).abs() < 0.01);
    assert!((p["avail_7d"].as_f64().unwrap() - 60.0).abs() < 0.01);
    assert!((p["avg_24h"].as_f64().unwrap() - 2.0).abs() < 0.01);
    assert_eq!(p["min_24h"], 1.0);
    assert_eq!(p["max_24h"], 3.0);
    assert_eq!(p["samples_30d"], 5);
    assert!(p["last_rtt"].is_null(), "last sample was a timeout");
    assert!(!p["points"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn csv_export_endpoint() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let now = Utc::now();
    let h = [host("192.168.1.70", Some("AA:BB:CC:00:00:70")), host("192.168.1.71", Some("AA:BB:CC:00:00:71"))];
    record_scan(&st.db, &st.log, nid, &h, 195, now - ChDuration::seconds(90), 5).await.unwrap();
    record_scan(&st.db, &st.log, nid, &h, 195, now, 5).await.unwrap();
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();

    let req = HttpRequest::builder().uri("/api/export.csv?period=day").header(header::COOKIE, &c).body(Body::empty()).unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers()[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/csv"));
    let cd = res.headers()[header::CONTENT_DISPOSITION].to_str().unwrap().to_string();
    assert!(cd.contains("attachment") && cd.contains("devices-day-"), "{cd}");
    let body = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    let lines: Vec<&str> = body.lines().collect();
    assert_eq!(lines.len(), 3, "header + 2 devices");
    assert!(body.contains("AA:BB:CC:00:00:71"));
    assert!(body.contains(r#""90","0:01:30""#), "{body}");

    let (s, _, _) = call(&app, "GET", "/api/export.csv", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn ping_interval_setting() {
    setup!(_g, st);
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (_, j, _) = call(&app, "GET", "/api/settings", Some(&c), None).await;
    assert_eq!(j["ping_interval"], 30);
    let base = json!({"scan_interval": 60, "offline_after_misses": 3, "retention_days": 365, "ping_interval": 2});
    let (s, _, _) = call(&app, "PUT", "/api/settings", Some(&c), Some(base)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let ok = json!({"scan_interval": 60, "offline_after_misses": 3, "retention_days": 365, "ping_interval": 10});
    let (s, _, _) = call(&app, "PUT", "/api/settings", Some(&c), Some(ok)).await;
    assert_eq!(s, StatusCode::OK);
    let (_, j, _) = call(&app, "GET", "/api/settings", Some(&c), None).await;
    assert_eq!(j["ping_interval"], 10);
}

#[tokio::test]
async fn ping_once_localhost() {
    // real ICMP – skipped silently when ping is not available / not permitted
    if std::process::Command::new("ping").arg("-V").output().is_err() {
        eprintln!("ping not installed – skipping");
        return;
    }
    if let Some(rtt) = ping_once("127.0.0.1").await {
        assert!(rtt >= 0.0 && rtt < 1000.0);
    }
    assert_eq!(ping_once("192.0.2.1").await, None, "TEST-NET-1 must not answer");
}

// ======================= v4: approval, random MAC + merge, ping down/up =======================

#[test]
fn random_mac_detection() {
    for m in ["02:00:00:00:00:01", "A6:11:22:33:44:55", "fe:11:22:33:44:55", "DA:A1:19:00:00:00", "3A:00:00:00:00:00"] {
        assert!(is_random_mac(m), "{m} is locally administered");
    }
    for m in ["00:11:22:33:44:55", "E8:48:B8:C8:19:6A", "FC:4D:D4:38:05:2A", "01:00:5E:00:00:01", ""] {
        assert!(!is_random_mac(m), "{m} is not random");
    }
}

async fn dev_id_by_mac(st: &AppState, mac: &str) -> i32 {
    sqlx::query_scalar("SELECT id FROM devices WHERE mac=$1").bind(mac).fetch_one(&st.db).await.unwrap()
}

#[tokio::test]
async fn approval_of_devices() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let hs = [host("192.168.1.80", Some("00:00:00:00:00:80")), host("192.168.1.81", Some("00:00:00:00:00:81")), host("192.168.1.82", Some("00:00:00:00:00:82"))];
    record_scan(&st.db, &st.log, nid, &hs, 195, Utc::now(), 5).await.unwrap();
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();

    let (_, j, _) = call(&app, "GET", "/api/stats", Some(&c), None).await;
    assert_eq!(j["unknown"], 3, "new devices are unknown by default");
    let (_, r, _) = call(&app, "GET", "/api/devices", Some(&c), None).await;
    assert!(r["devices"].as_array().unwrap().iter().all(|d| d["approved"] == false));

    let a = dev_id_by_mac(&st, "00:00:00:00:00:80").await;
    let b = dev_id_by_mac(&st, "00:00:00:00:00:81").await;
    let (s, _, _) = call(&app, "PUT", &format!("/api/devices/{a}"), Some(&c), Some(json!({"approved": true}))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, j, _) = call(&app, "GET", "/api/stats", Some(&c), None).await;
    assert_eq!(j["unknown"], 2);

    let (s, j, _) = call(&app, "POST", "/api/devices/approve", Some(&c), Some(json!({"ids": [a, b]}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j["updated"], 2);
    let (_, j, _) = call(&app, "GET", "/api/stats", Some(&c), None).await;
    assert_eq!(j["unknown"], 1);

    // approval survives IP change and is not reset by later scans
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.99", Some("00:00:00:00:00:80"))], 195, Utc::now(), 5).await.unwrap();
    let ok: bool = sqlx::query_scalar("SELECT approved FROM devices WHERE id=$1").bind(a).fetch_one(&st.db).await.unwrap();
    assert!(ok);

    // un-approve
    call(&app, "POST", "/api/devices/approve", Some(&c), Some(json!({"ids": [a], "approved": false}))).await;
    let (_, j, _) = call(&app, "GET", "/api/stats", Some(&c), None).await;
    assert_eq!(j["unknown"], 2);
    let (s, _, _) = call(&app, "POST", "/api/devices/approve", None, Some(json!({"ids": [a]}))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn merge_random_mac_duplicate() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let grace = 195;
    let t = Utc::now() - ChDuration::hours(5);
    let phone_old = "DA:00:00:00:00:01"; // random MAC, first period
    let phone_new = "6E:00:00:00:00:02"; // phone rotated its MAC
    // old MAC online 10 min, new MAC online 10 min overlapping by 5 min, then 10 min more
    for m in 0..=10 {
        record_scan(&st.db, &st.log, nid, &[host("192.168.1.90", Some(phone_old))], grace, t + ChDuration::minutes(m), 5).await.unwrap();
    }
    for m in 5..=20 {
        record_scan(&st.db, &st.log, nid, &[host("192.168.1.91", Some(phone_new))], grace, t + ChDuration::minutes(m), 5).await.unwrap();
    }
    let old_id = dev_id_by_mac(&st, phone_old).await;
    let new_id = dev_id_by_mac(&st, phone_new).await;
    sqlx::query("INSERT INTO ping_results(device_id, ts, rtt_ms) VALUES($1, now(), 1.5)").bind(old_id).execute(&st.db).await.unwrap();

    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    call(&app, "PUT", &format!("/api/devices/{old_id}"), Some(&c), Some(json!({"alias": "Anna's phone", "note": "iPhone", "approved": true, "watch": true}))).await;

    let (_, r, _) = call(&app, "GET", "/api/devices?period=all", Some(&c), None).await;
    let d = r["devices"].as_array().unwrap().iter().find(|d| d["id"] == old_id).unwrap().clone();
    assert_eq!(d["random_mac"], true);

    // invalid merges
    let (s, _, _) = call(&app, "POST", &format!("/api/devices/{old_id}/merge"), Some(&c), Some(json!({"into": old_id}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = call(&app, "POST", &format!("/api/devices/{old_id}/merge"), Some(&c), Some(json!({"into": 999999}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call(&app, "POST", "/api/devices/999999/merge", Some(&c), Some(json!({"into": new_id}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // merge old into new
    let (s, j, _) = call(&app, "POST", &format!("/api/devices/{old_id}/merge"), Some(&c), Some(json!({"into": new_id}))).await;
    assert_eq!(s, StatusCode::OK, "{j}");
    assert_eq!(j["sessions"], 1, "overlapping sessions coalesced into one");

    let (_, r, _) = call(&app, "GET", "/api/devices?period=all", Some(&c), None).await;
    let devs = r["devices"].as_array().unwrap();
    assert_eq!(devs.len(), 1);
    let d = &devs[0];
    assert_eq!(d["id"], new_id);
    assert_eq!(d["alias"], "Anna's phone", "alias copied from merged device");
    assert_eq!(d["note"], "iPhone");
    assert_eq!(d["approved"], true);
    assert_eq!(d["watch"], true);
    assert_eq!(d["extra_macs"], json!([phone_old]));
    assert!((d["connected_secs"].as_f64().unwrap() - 1200.0).abs() < 1.0, "0..20 min without double counting: {}", d["connected_secs"]);
    let pings: i64 = sqlx::query_scalar("SELECT count(*) FROM ping_results WHERE device_id=$1").bind(new_id).fetch_one(&st.db).await.unwrap();
    assert_eq!(pings, 1, "ping data moved");
    assert_eq!(st.log.read(1, None, None)[0]["kind"], "MERGE");

    // the old MAC shows up again -> counted for the merged device, no NEW event, no new device
    let news_before = st.log.read(100, Some("NEW"), None).len();
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.95", Some(phone_old))], grace, Utc::now(), 5).await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM devices").fetch_one(&st.db).await.unwrap();
    assert_eq!(n, 1);
    assert_eq!(st.log.read(100, Some("NEW"), None).len(), news_before);
    let (ip, mac): (String, String) = sqlx::query_as("SELECT ip, mac FROM devices WHERE id=$1").bind(new_id).fetch_one(&st.db).await.unwrap();
    assert_eq!(ip, "192.168.1.95");
    assert_eq!(mac, phone_new, "primary MAC unchanged");

    // deleting the device removes its aliases too
    call(&app, "DELETE", &format!("/api/devices/{new_id}"), Some(&c), None).await;
    let a: i64 = sqlx::query_scalar("SELECT count(*) FROM device_aliases").fetch_one(&st.db).await.unwrap();
    assert_eq!(a, 0);
}

#[tokio::test]
async fn merge_chain_moves_aliases() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let now = Utc::now();
    for (i, mac) in ["12:00:00:00:00:01", "12:00:00:00:00:02", "12:00:00:00:00:03"].iter().enumerate() {
        record_scan(&st.db, &st.log, nid, &[host(&format!("192.168.1.{}", 100 + i), Some(mac))], 195, now - ChDuration::minutes(30 - i as i64 * 10), 5).await.unwrap();
    }
    let (a, b, c3) = (dev_id_by_mac(&st, "12:00:00:00:00:01").await, dev_id_by_mac(&st, "12:00:00:00:00:02").await, dev_id_by_mac(&st, "12:00:00:00:00:03").await);
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    call(&app, "POST", &format!("/api/devices/{a}/merge"), Some(&c), Some(json!({"into": b}))).await;
    call(&app, "POST", &format!("/api/devices/{b}/merge"), Some(&c), Some(json!({"into": c3}))).await;
    let aliases: Vec<(String, i32)> = sqlx::query_as("SELECT device_key, device_id FROM device_aliases ORDER BY 1").fetch_all(&st.db).await.unwrap();
    assert_eq!(aliases, vec![("mac:12:00:00:00:00:01".into(), c3), ("mac:12:00:00:00:00:02".into(), c3)]);
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM presence WHERE device_id=$1").bind(c3).fetch_one(&st.db).await.unwrap();
    assert_eq!(sessions, 3, "non-overlapping sessions stay separate");
}

#[tokio::test]
async fn ping_down_and_up_events() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.110", Some("00:00:00:00:01:10"))], 195, Utc::now(), 5).await.unwrap();
    let id = dev_id_by_mac(&st, "00:00:00:00:01:10").await;
    sqlx::query("UPDATE devices SET alias='NAS', ping=TRUE WHERE id=$1").bind(id).execute(&st.db).await.unwrap();
    let t = Utc::now();
    let ping_kinds = |st: &AppState| -> Vec<String> { kinds(&st.log).into_iter().filter(|k| k.starts_with("PING")).collect() };

    record_ping(&st.db, &st.log, id, Some(1.0), t, 3).await.unwrap();
    record_ping(&st.db, &st.log, id, None, t, 3).await.unwrap();
    record_ping(&st.db, &st.log, id, None, t, 3).await.unwrap();
    assert!(ping_kinds(&st).is_empty(), "2 failures < threshold 3");
    record_ping(&st.db, &st.log, id, Some(2.0), t, 3).await.unwrap(); // resets counter
    for _ in 0..2 {
        record_ping(&st.db, &st.log, id, None, t, 3).await.unwrap();
    }
    assert!(ping_kinds(&st).is_empty(), "counter was reset by a reply");
    record_ping(&st.db, &st.log, id, None, t, 3).await.unwrap();
    assert_eq!(ping_kinds(&st), vec!["PING_DOWN"]);
    let msg = st.log.read(1, None, None)[0]["msg"].as_str().unwrap().to_string();
    assert!(msg.contains("NAS") && msg.contains("3 failed"), "{msg}");

    // further failures don't repeat the event
    for _ in 0..5 {
        record_ping(&st.db, &st.log, id, None, t, 3).await.unwrap();
    }
    assert_eq!(ping_kinds(&st), vec!["PING_DOWN"]);
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (_, r, _) = call(&app, "GET", "/api/devices", Some(&c), None).await;
    assert_eq!(r["devices"][0]["ping_down"], true);

    record_ping(&st.db, &st.log, id, Some(4.25), t, 3).await.unwrap();
    assert_eq!(ping_kinds(&st), vec!["PING_DOWN", "PING_UP"]);
    assert!(st.log.read(1, None, None)[0]["msg"].as_str().unwrap().contains("4.25 ms"));
    record_ping(&st.db, &st.log, id, Some(1.0), t, 3).await.unwrap();
    assert_eq!(ping_kinds(&st).len(), 2);

    // threshold 1 -> first failure is reported
    record_ping(&st.db, &st.log, id, None, t, 1).await.unwrap();
    assert_eq!(ping_kinds(&st), vec!["PING_DOWN", "PING_UP", "PING_DOWN"]);

    // turning ping monitoring off resets the state
    call(&app, "PUT", &format!("/api/devices/{id}"), Some(&c), Some(json!({"ping": false}))).await;
    let (fail, down): (i32, bool) = sqlx::query_as("SELECT ping_fail, ping_down FROM devices WHERE id=$1").bind(id).fetch_one(&st.db).await.unwrap();
    assert_eq!((fail, down), (0, false));
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM ping_results WHERE device_id=$1").bind(id).fetch_one(&st.db).await.unwrap();
    assert_eq!(n, 15, "every result is stored");
}

#[tokio::test]
async fn ping_threshold_setting() {
    setup!(_g, st);
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (_, j, _) = call(&app, "GET", "/api/settings", Some(&c), None).await;
    assert_eq!(j["ping_fail_threshold"], 3);
    let mk = |t: i64| json!({"scan_interval": 60, "offline_after_misses": 3, "retention_days": 365, "ping_interval": 30, "ping_fail_threshold": t});
    let (s, _, _) = call(&app, "PUT", "/api/settings", Some(&c), Some(mk(0))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = call(&app, "PUT", "/api/settings", Some(&c), Some(mk(5))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, j, _) = call(&app, "GET", "/api/settings", Some(&c), None).await;
    assert_eq!(j["ping_fail_threshold"], 5);
}

#[tokio::test]
async fn new_random_mac_device_is_flagged_in_log() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.120", Some("5A:00:00:00:00:01")), host("192.168.1.121", Some("00:00:00:00:00:01"))], 195, Utc::now(), 5)
        .await
        .unwrap();
    let news = st.log.read(10, Some("NEW"), None);
    assert_eq!(news.len(), 2);
    let random = news.iter().filter(|e| e["msg"].as_str().unwrap().contains("random/private MAC")).count();
    assert_eq!(random, 1);
}

// ======================= v5: performance & stability fixes =======================

#[test]
fn csv_formula_injection_is_neutralised() {
    for evil in ["=HYPERLINK(\"http://x\")", "+1+1", "-2", "@SUM(A1)", "\tx"] {
        let f = csv_field(evil);
        assert!(f.starts_with("\"'"), "{evil:?} -> {f}");
    }
    assert_eq!(csv_field("normal-host"), "\"normal-host\"", "dash inside is fine");
    assert_eq!(csv_field("192.168.1.1"), "\"192.168.1.1\"");
}

#[test]
fn settings_grace() {
    let s = Settings::default();
    assert_eq!(s.grace(), 60 * 3 + 15);
    let s = Settings { scan_interval: 30, offline_after_misses: 2, ..Settings::default() };
    assert_eq!(s.grace(), 75);
}

#[test]
fn log_tail_reads_only_end_of_large_file() {
    let path = temp_log();
    {
        let mut f = std::fs::File::create(&path).unwrap();
        use std::io::Write;
        // ~3 MB of old entries, then a recent one
        for i in 0..40_000 {
            writeln!(f, "01-01-2026 00:00:00 [SYSTEM] old entry number {i:06} padding padding padding").unwrap();
        }
        writeln!(f, "28-11-2026 12:00:00 [NEW] the newest entry").unwrap();
    }
    let size = std::fs::metadata(&path).unwrap().len();
    assert!(size > eventlog::TAIL_BYTES, "test file must exceed the tail size");
    let tail = eventlog::read_tail(&path, eventlog::TAIL_BYTES);
    assert!(tail.len() as u64 <= eventlog::TAIL_BYTES);
    assert!(tail.lines().all(|l| eventlog::parse_line(l).is_some()), "no partial first line");
    let log = EventLog::new(&path);
    let e = log.read(5, None, None);
    assert_eq!(e[0]["msg"], "the newest entry");
    assert_eq!(e.len(), 5);
    assert!(eventlog::read_tail(std::path::Path::new("/nonexistent/x.log"), 100).is_empty());
    // small file is read completely
    let small = temp_log();
    std::fs::write(&small, "28-11-2026 12:00:00 [NEW] a\n").unwrap();
    assert_eq!(eventlog::read_tail(&small, 1024), "28-11-2026 12:00:00 [NEW] a\n");
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(small);
}

#[tokio::test]
async fn db_connections_have_jit_off_and_timezone() {
    setup!(_g, st);
    let jit: String = sqlx::query_scalar("SHOW jit").fetch_one(&st.db).await.unwrap();
    assert_eq!(jit, "off");
    let tz: String = sqlx::query_scalar("SHOW timezone").fetch_one(&st.db).await.unwrap();
    assert_eq!(tz, "UTC");
}

#[tokio::test]
async fn settings_loaded_in_one_query_with_fallbacks() {
    setup!(_g, st);
    assert_eq!(load_settings(&st.db).await, Settings::default());
    sqlx::query("UPDATE settings SET value='45' WHERE key='scan_interval'").execute(&st.db).await.unwrap();
    sqlx::query("INSERT INTO settings(key,value) VALUES('retention_days','garbage') ON CONFLICT (key) DO UPDATE SET value='garbage'")
        .execute(&st.db).await.unwrap();
    sqlx::query("INSERT INTO settings(key,value) VALUES('unrelated','1')").execute(&st.db).await.unwrap();
    let s = load_settings(&st.db).await;
    assert_eq!(s.scan_interval, 45);
    assert_eq!(s.retention_days, 365, "invalid value falls back to default");
    assert_eq!(grace_secs(&st.db).await, 45 * 3 + 15);
}

#[tokio::test]
async fn failed_login_is_slowed_down() {
    setup!(_g, st);
    let app = build_app(st);
    let t = std::time::Instant::now();
    assert!(login(&app, "admin", "wrong").await.is_none());
    assert!(t.elapsed() >= Duration::from_millis(400), "{:?}", t.elapsed());
    let t = std::time::Instant::now();
    assert!(login(&app, "nobody", "x").await.is_none());
    assert!(t.elapsed() >= Duration::from_millis(400), "unknown user is delayed too");
}

#[tokio::test]
async fn daily_stats_split_sessions_across_midnight() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let today: DateTime<Utc> = sqlx::query_scalar("SELECT date_trunc('day', now())").fetch_one(&st.db).await.unwrap();
    // device A: 23:00 yesterday -> 01:00 today (only if that is not in the future)
    let a_end = std::cmp::min(today + ChDuration::hours(1), Utc::now());
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.2", Some("AA:00:00:00:00:0A"))], 195, Utc::now(), 5).await.unwrap();
    let a: i32 = sqlx::query_scalar("SELECT id FROM devices").fetch_one(&st.db).await.unwrap();
    sqlx::query("DELETE FROM presence").execute(&st.db).await.unwrap();
    sqlx::query("INSERT INTO presence(device_id,start_ts,end_ts) VALUES($1,$2,$3)")
        .bind(a).bind(today - ChDuration::hours(1)).bind(a_end).execute(&st.db).await.unwrap();
    // old session 40 days ago must be ignored
    sqlx::query("INSERT INTO presence(device_id,start_ts,end_ts) VALUES($1, now() - interval '40 days', now() - interval '40 days' + interval '2 hours')")
        .bind(a).execute(&st.db).await.unwrap();

    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (_, j, _) = call(&app, "GET", "/api/stats", Some(&c), None).await;
    let daily = j["daily"].as_array().unwrap();
    assert_eq!(daily.len(), 30);
    let (y, t) = (&daily[28], &daily[29]);
    assert!((y["secs"].as_f64().unwrap() - 3600.0).abs() < 1.0, "yesterday part: {}", y["secs"]);
    let expect_today = (a_end - today).num_milliseconds() as f64 / 1000.0;
    assert!((t["secs"].as_f64().unwrap() - expect_today).abs() < 1.0, "today part: {} vs {expect_today}", t["secs"]);
    assert_eq!(y["devices"], 1);
    assert_eq!(t["devices"], if expect_today > 0.0 { 1 } else { 0 });
    let total: f64 = daily.iter().map(|d| d["secs"].as_f64().unwrap()).sum();
    assert!((total - 3600.0 - expect_today).abs() < 1.0, "40-day-old session excluded");
    assert_eq!(daily[..28].iter().map(|d| d["devices"].as_i64().unwrap()).sum::<i64>(), 0);
}

#[tokio::test]
async fn timeline_does_not_double_count_scans_in_same_minute() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let n2: i32 = sqlx::query_scalar("INSERT INTO networks(name,cidr,enabled) VALUES('B','10.0.0.0/24',false) RETURNING id").fetch_one(&st.db).await.unwrap();
    let m: DateTime<Utc> = sqlx::query_scalar("SELECT date_trunc('minute', now()) - interval '1 minute'").fetch_one(&st.db).await.unwrap();
    for (net, secs, count) in [(nid, 5, 10), (nid, 40, 10), (n2, 10, 4)] {
        sqlx::query("INSERT INTO scans(network_id, ts, online_count, duration_ms) VALUES($1,$2,$3,1)")
            .bind(net).bind(m + ChDuration::seconds(secs)).bind(count).execute(&st.db).await.unwrap();
    }
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (_, j, _) = call(&app, "GET", "/api/stats", Some(&c), None).await;
    let tl = j["timeline"].as_array().unwrap();
    let max = tl.iter().map(|x| x["max"].as_f64().unwrap()).fold(0.0, f64::max);
    assert_eq!(max, 14.0, "10 (network A, scanned twice in one minute) + 4 (network B)");
    let hour = m.format("%H").to_string().parse::<usize>().unwrap();
    assert_eq!(j["by_hour"][hour], 14.0);
    let (_, j, _) = call(&app, "GET", &format!("/api/stats?network={nid}"), Some(&c), None).await;
    let max = j["timeline"].as_array().unwrap().iter().map(|x| x["max"].as_f64().unwrap()).fold(0.0, f64::max);
    assert_eq!(max, 10.0);
}

#[tokio::test]
async fn by_hour_is_cached_and_cache_cleared_by_settings() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let v1 = by_hour(&st, None).await.unwrap();
    assert!(v1.iter().all(|v| *v == 0.0));
    sqlx::query("INSERT INTO scans(network_id, ts, online_count, duration_ms) VALUES($1, now(), 7, 1)").bind(nid).execute(&st.db).await.unwrap();
    assert_eq!(by_hour(&st, None).await.unwrap(), v1, "served from cache");
    assert!(by_hour(&st, Some(nid)).await.unwrap().iter().any(|v| *v == 7.0), "separate cache key per network");
    st.by_hour_cache.lock().unwrap().clear();
    assert!(by_hour(&st, None).await.unwrap().iter().any(|v| *v == 7.0));
}

#[tokio::test]
async fn record_scan_large_network_is_fast_and_logs_after_commit() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let hosts: Vec<Host> = (0..250).map(|i| host(&format!("10.0.{}.{}", i / 250, i % 250), Some(&format!("00:00:00:00:{:02X}:{:02X}", i / 256, i % 256)))).collect();
    let t = std::time::Instant::now();
    record_scan(&st.db, &st.log, nid, &hosts, 195, Utc::now(), 5).await.unwrap();
    let first = t.elapsed();
    let t = std::time::Instant::now();
    record_scan(&st.db, &st.log, nid, &hosts, 195, Utc::now(), 5).await.unwrap();
    let second = t.elapsed();
    assert!(first < Duration::from_secs(5) && second < Duration::from_secs(5), "{first:?} {second:?}");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM devices").fetch_one(&st.db).await.unwrap();
    assert_eq!(n, 250);
    let s: i64 = sqlx::query_scalar("SELECT count(*) FROM presence").fetch_one(&st.db).await.unwrap();
    assert_eq!(s, 250, "second scan extends sessions");
    assert_eq!(st.log.read(1000, Some("NEW"), None).len(), 250);
}

#[tokio::test]
async fn record_scan_failure_rolls_back() {
    setup!(_g, st);
    // network id that does not exist -> FK violation on devices.network_id: nothing may be stored or logged
    let r = record_scan(&st.db, &st.log, 999_999, &[host("192.168.1.2", Some("AA:00:00:00:00:01"))], 195, Utc::now(), 5).await;
    assert!(r.is_err());
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM devices").fetch_one(&st.db).await.unwrap();
    assert_eq!(n, 0);
    assert!(st.log.read(10, None, None).is_empty(), "no events for a rolled back scan");
}

/// Regression guard for query performance with ~1 year of history.
#[tokio::test]
async fn endpoints_stay_fast_with_a_year_of_history() {
    setup!(_g, st);
    sqlx::raw_sql(
        "INSERT INTO devices(device_key, mac, ip, network_id, first_seen, last_seen, ping)
           SELECT 'mac:'||i, '00:00:00:00:00:'||lpad(to_hex(i),2,'0'), '192.168.1.'||i, 1, now()-interval '365 days', now(), i=1
           FROM generate_series(1,30) i;
         INSERT INTO presence(device_id, start_ts, end_ts)
           SELECT d.id, day + (k*8||' hours')::interval, day + (k*8||' hours')::interval + interval '90 minutes'
           FROM devices d, generate_series(now()-interval '365 days', now()-interval '1 day', interval '1 day') day, generate_series(0,2) k;
         INSERT INTO scans(network_id, ts, online_count, duration_ms)
           SELECT 1, t, 12, 1 FROM generate_series(now()-interval '365 days', now(), interval '1 minute') t;
         INSERT INTO ping_results(device_id, ts, rtt_ms)
           SELECT (SELECT id FROM devices WHERE ping), t, 1.0 FROM generate_series(now()-interval '60 days', now(), interval '30 seconds') t;
         ANALYZE;",
    )
    .execute(&st.db)
    .await
    .unwrap();
    let id: i32 = sqlx::query_scalar("SELECT id FROM devices WHERE ping").fetch_one(&st.db).await.unwrap();
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    for uri in [
        "/api/stats?period=day".to_string(),
        "/api/stats?period=all".into(),
        "/api/devices?period=all".into(),
        "/api/export.csv?period=year".into(),
        format!("/api/devices/{id}/history?group=month"),
        format!("/api/devices/{id}/ping"),
        format!("/api/devices/{id}/timeline"),
        format!("/api/devices/{id}/stats"),
        format!("/api/devices/{id}/export.csv"),
    ] {
        call(&app, "GET", &uri, Some(&c), None).await; // warm-up
        let t = std::time::Instant::now();
        let (s, _, _) = call(&app, "GET", &uri, Some(&c), None).await;
        let el = t.elapsed();
        assert_eq!(s, StatusCode::OK, "{uri}");
        assert!(el < Duration::from_millis(400), "{uri} took {el:?}");
        eprintln!("{uri}: {el:?}");
    }
}

#[tokio::test]
async fn ui_prefs() {
    setup!(_g, st);
    let app = build_app(st);
    // public read with defaults
    let (s, j, _) = call(&app, "GET", "/api/ui", None, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j, json!({"theme":"dark","devices_page_size":50,"log_page_size":100,"accent":"blue"}));
    // write requires login
    let good = json!({"theme":"light","devices_page_size":25,"log_page_size":200,"accent":"rose"});
    let (s, _, _) = call(&app, "PUT", "/api/ui", None, Some(good.clone())).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let c = login(&app, "admin", "admin").await.unwrap();
    for bad in [
        json!({"theme":"blue"}),
        json!({"devices_page_size":4}),
        json!({"devices_page_size":1001}),
        json!({"log_page_size":0}),
        json!({"log_page_size":5000}),
        json!({"accent":"pink"}),
        json!({"accent":"#ff0000"}),
        json!({"devices_page_size":"ten"}),
    ] {
        let (s, _, _) = call(&app, "PUT", "/api/ui", Some(&c), Some(bad.clone())).await;
        assert!(s.is_client_error(), "{bad} -> {s}");
    }
    let (_, j, _) = call(&app, "GET", "/api/ui", None, None).await;
    assert_eq!(j["theme"], "dark", "rejected values are not stored");
    let (s, j, _) = call(&app, "PUT", "/api/ui", Some(&c), Some(good.clone())).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j, good, "PUT returns the stored value");
    let (_, j, _) = call(&app, "GET", "/api/ui", None, None).await;
    assert_eq!(j, good);
    for a in ACCENTS {
        let (s, _, _) = call(&app, "PUT", "/api/ui", Some(&c), Some(json!({"accent": a}))).await;
        assert_eq!(s, StatusCode::OK, "{a}");
    }
}

#[tokio::test]
async fn ui_prefs_partial_update_keeps_other_values() {
    setup!(_g, st);
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    call(&app, "PUT", "/api/ui", Some(&c), Some(json!({"theme":"light","devices_page_size":20,"log_page_size":300,"accent":"teal"}))).await;
    // the UI saves one field at a time
    let (_, j, _) = call(&app, "PUT", "/api/ui", Some(&c), Some(json!({"log_page_size":40}))).await;
    assert_eq!(j, json!({"theme":"light","devices_page_size":20,"log_page_size":40,"accent":"teal"}));
    let (_, j, _) = call(&app, "PUT", "/api/ui", Some(&c), Some(json!({"devices_page_size":75}))).await;
    assert_eq!(j["devices_page_size"], 75);
    assert_eq!(j["log_page_size"], 40, "devices and log page sizes are independent");
    // a rejected field leaves everything unchanged
    let (s, _, _) = call(&app, "PUT", "/api/ui", Some(&c), Some(json!({"theme":"dark","log_page_size":1}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, j, _) = call(&app, "GET", "/api/ui", None, None).await;
    assert_eq!(j, json!({"theme":"light","devices_page_size":75,"log_page_size":40,"accent":"teal"}));
}

#[tokio::test]
async fn ui_prefs_legacy_page_size() {
    setup!(_g, st);
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    // old clients send one page_size for both lists
    let (_, j, _) = call(&app, "PUT", "/api/ui", Some(&c), Some(json!({"page_size":30}))).await;
    assert_eq!(j["devices_page_size"], 30);
    assert_eq!(j["log_page_size"], 30);
    // the new fields win over the legacy one
    let (_, j, _) = call(&app, "PUT", "/api/ui", Some(&c), Some(json!({"page_size":30,"log_page_size":90}))).await;
    assert_eq!(j["log_page_size"], 90);
    let (s, _, _) = call(&app, "PUT", "/api/ui", Some(&c), Some(json!({"page_size":2}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn ui_prefs_old_format_is_upgraded() {
    setup!(_g, st);
    // value stored by 0.8.x (one page size, explicit button colours) -> unknown fields ignored
    sqlx::query("INSERT INTO settings(key,value) VALUES('ui',$1)")
        .bind(r##"{"theme":"light","page_size":20,"color_primary":"#112233","color_secondary":"#aabbcc","color_danger":"#ff0000"}"##)
        .execute(&st.db).await.unwrap();
    let app = build_app(st);
    let (_, j, _) = call(&app, "GET", "/api/ui", None, None).await;
    assert_eq!(j, json!({"theme":"light","devices_page_size":20,"log_page_size":20,"accent":"blue"}));
}

#[tokio::test]
async fn ui_prefs_corrupt_value_falls_back() {
    setup!(_g, st);
    for bad in ["not json", r#"{"theme":"purple"}"#, r#"{"devices_page_size":-1}"#] {
        sqlx::query("INSERT INTO settings(key,value) VALUES('ui',$1) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value").bind(bad).execute(&st.db).await.unwrap();
        let (_, j, _) = call(&build_app(st.clone()), "GET", "/api/ui", None, None).await;
        assert_eq!(j, json!({"theme":"dark","devices_page_size":50,"log_page_size":100,"accent":"blue"}), "{bad}");
    }
}

#[tokio::test]
async fn saving_settings_rescans_only_when_interval_changes() {
    setup!(_g, st);
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let base = json!({"scan_interval": 60, "offline_after_misses": 3, "retention_days": 365, "ping_interval": 30, "ping_fail_threshold": 3});
    let notified = || async { tokio::time::timeout(Duration::from_millis(150), st.scan_now.notified()).await.is_ok() };

    // a field other than the interval (auto-save on every change) -> no extra scan
    let mut b = base.clone();
    b["retention_days"] = json!(90);
    assert_eq!(call(&app, "PUT", "/api/settings", Some(&c), Some(b.clone())).await.0, StatusCode::OK);
    assert!(!notified().await, "no scan when only retention changed");

    b["scan_interval"] = json!(120);
    call(&app, "PUT", "/api/settings", Some(&c), Some(b.clone())).await;
    assert!(notified().await, "scan when the interval changed");
}

#[tokio::test]
async fn by_hour_cache_kept_unless_grace_changes() {
    setup!(_g, st);
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    st.by_hour_cache.lock().unwrap().insert(None, (std::time::Instant::now(), vec![1.0; 24]));
    let mut b = json!({"scan_interval": 60, "offline_after_misses": 3, "retention_days": 100, "ping_interval": 45, "ping_fail_threshold": 3});
    call(&app, "PUT", "/api/settings", Some(&c), Some(b.clone())).await;
    assert!(!st.by_hour_cache.lock().unwrap().is_empty(), "retention / ping change keeps the cache");
    b["offline_after_misses"] = json!(4);
    call(&app, "PUT", "/api/settings", Some(&c), Some(b)).await;
    assert!(st.by_hour_cache.lock().unwrap().is_empty(), "grace change clears the cache");
}

#[tokio::test]
async fn password_change_signs_out_other_sessions() {
    setup!(_g, st);
    let app = build_app(st);
    let me = login(&app, "admin", "admin").await.unwrap();
    let other = login(&app, "admin", "admin").await.unwrap();
    let (s, _, _) = call(&app, "GET", "/api/me", Some(&other), None).await;
    assert_eq!(s, StatusCode::OK);

    let (s, _, _) = call(&app, "POST", "/api/password", Some(&me), Some(json!({"old_password": "admin", "new_password": "newpass"}))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = call(&app, "GET", "/api/me", Some(&me), None).await;
    assert_eq!(s, StatusCode::OK, "current session stays signed in");
    let (s, _, _) = call(&app, "GET", "/api/me", Some(&other), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "other sessions are signed out");
}

#[tokio::test]
async fn wrong_current_password_is_slowed_down() {
    setup!(_g, st);
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let t = std::time::Instant::now();
    let (s, _, _) = call(&app, "POST", "/api/password", Some(&c), Some(json!({"old_password": "nope", "new_password": "newpass"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(t.elapsed() >= Duration::from_millis(400));
}

#[tokio::test]
async fn missing_device_and_network_return_404() {
    setup!(_g, st);
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, _, _) = call(&app, "PUT", "/api/devices/999999", Some(&c), Some(json!({"alias": "x"}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call(&app, "DELETE", "/api/devices/999999", Some(&c), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call(&app, "PUT", "/api/networks/999999", Some(&c), Some(json!({"name": "x", "cidr": "10.9.0.0/24"}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call(&app, "DELETE", "/api/networks/999999", Some(&c), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call(&app, "POST", "/api/devices/999999/wake", Some(&c), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call(&app, "POST", "/api/devices/999999/merge", Some(&c), Some(json!({"into": 999998}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn network_update_with_empty_name_uses_cidr_and_triggers_scan() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, _, _) = call(&app, "PUT", &format!("/api/networks/{nid}"), Some(&c), Some(json!({"name": "  ", "cidr": "10.20.30.7/24"}))).await;
    assert_eq!(s, StatusCode::OK);
    let name: String = sqlx::query_scalar("SELECT name FROM networks WHERE id=$1").bind(nid).fetch_one(&st.db).await.unwrap();
    assert_eq!(name, "10.20.30.0/24");
    // a scan was requested: the stored permit completes immediately
    tokio::time::timeout(Duration::from_millis(200), st.scan_now.notified()).await.expect("scan requested");
}

#[tokio::test]
async fn ping_skips_device_whose_ip_was_taken_by_another() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let t0 = Utc::now() - ChDuration::hours(2);
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.60", Some("AA:BB:CC:00:00:60"))], 195, t0, 5).await.unwrap();
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.61", Some("AA:BB:CC:00:00:61"))], 195, t0, 5).await.unwrap();
    let old = dev_id_by_mac(&st, "AA:BB:CC:00:00:60").await;
    let keep = dev_id_by_mac(&st, "AA:BB:CC:00:00:61").await;
    sqlx::query("UPDATE devices SET ping=TRUE").execute(&st.db).await.unwrap();
    assert_eq!(ping_targets(&st.db).await.unwrap().len(), 2);

    // another device now uses the old device's IP
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.60", Some("AA:BB:CC:00:00:62"))], 195, Utc::now(), 5).await.unwrap();
    let t = ping_targets(&st.db).await.unwrap();
    assert!(t.iter().all(|(id, _)| *id != old), "stale IP must not be pinged: {t:?}");
    assert!(t.iter().any(|(id, _)| *id == keep));
    // when the old device shows up again (new IP) it is pinged again
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.63", Some("AA:BB:CC:00:00:60"))], 195, Utc::now(), 5).await.unwrap();
    assert!(ping_targets(&st.db).await.unwrap().iter().any(|(id, ip)| *id == old && ip == "192.168.1.63"));
}

#[test]
fn event_log_rotates_and_view_includes_previous_file() {
    let path = temp_log();
    let log = EventLog::new(&path);
    log.write("SYSTEM", "old event");
    // inflate the file above the rotation limit
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        let filler = "01-01-2026 00:00:00 [SYSTEM] filler\n".repeat(11 * 1024 * 1024 / 36 + 1);
        std::io::Write::write_all(&mut f, filler.as_bytes()).unwrap();
    }
    log.write("NEW", "after rotation");
    let mut old = path.clone().into_os_string();
    old.push(".1");
    assert!(std::path::Path::new(&old).exists(), "rotated file exists");
    assert!(std::fs::metadata(&path).unwrap().len() < 1024, "new file is small");
    let e = log.read(5, None, None);
    assert_eq!(e[0]["msg"], "after rotation");
    assert_eq!(e[1]["msg"], "filler", "end of the rotated file is still visible");
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&old);
}

#[test]
fn event_log_message_is_single_line() {
    let path = temp_log();
    let log = EventLog::new(&path);
    log.write("NEW", "line1\nline2\r\n[FAKE] x");
    let e = log.read(10, None, None);
    assert_eq!(e.len(), 1);
    assert_eq!(e[0]["kind"], "NEW");
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn log_endpoint_limit_is_clamped() {
    setup!(_g, st);
    for i in 0..30 {
        st.log.write("SYSTEM", &format!("e{i}"));
    }
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (_, j, _) = call(&app, "GET", "/api/log?limit=10", Some(&c), None).await;
    assert_eq!(j["entries"].as_array().unwrap().len(), 10);
    assert_eq!(j["entries"][0]["msg"], "e29", "newest first");
    let (_, j, _) = call(&app, "GET", "/api/log?limit=0", Some(&c), None).await;
    assert_eq!(j["entries"].as_array().unwrap().len(), 1);
    let (_, j, _) = call(&app, "GET", "/api/log?limit=999999", Some(&c), None).await;
    assert_eq!(j["entries"].as_array().unwrap().len(), 30);
}

#[tokio::test]
async fn devices_list_can_be_filtered_by_network() {
    setup!(_g, st);
    let a = net_id(&st).await;
    let b: i32 = sqlx::query_scalar("INSERT INTO networks(name,cidr) VALUES('IoT','192.168.9.0/24') RETURNING id").fetch_one(&st.db).await.unwrap();
    record_scan(&st.db, &st.log, a, &[host("192.168.1.70", Some("AA:BB:CC:00:00:70"))], 195, Utc::now(), 5).await.unwrap();
    record_scan(&st.db, &st.log, b, &[host("192.168.9.71", Some("AA:BB:CC:00:00:71"))], 195, Utc::now(), 5).await.unwrap();
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (_, j, _) = call(&app, "GET", "/api/devices?period=all", Some(&c), None).await;
    assert_eq!(j["devices"].as_array().unwrap().len(), 2);
    let (_, j, _) = call(&app, "GET", &format!("/api/devices?period=all&network={b}"), Some(&c), None).await;
    let d = j["devices"].as_array().unwrap();
    assert_eq!(d.len(), 1);
    assert_eq!(d[0]["ip"], "192.168.9.71");
    assert_eq!(d[0]["network"], "IoT");
    // unknown period falls back to "day"
    let (_, j, _) = call(&app, "GET", "/api/devices?period=bogus", Some(&c), None).await;
    assert_eq!(j["period"], "day");
}

#[tokio::test]
async fn ui_prefs_are_used_by_index_page() {
    setup!(_g, st);
    let app = build_app(st);
    let req = HttpRequest::builder().uri("/").body(Body::empty()).unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let html = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    for needle in ["id=\"devPager\"", "id=\"logPager\"", "id=\"uiForm\"", "data-theme=light", "id=\"mDateTxt\"", "fetch(\"/api/ui\")"] {
        assert!(html.contains(needle), "index.html is missing {needle}");
    }
}

/// device with hand-made sessions: 3 sessions in the last days, one ping series
async fn device_with_history(st: &AppState) -> i32 {
    let nid = net_id(st).await;
    let now = Utc::now();
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.80", Some("AA:BB:CC:00:00:80"))], 195, now - ChDuration::days(10), 5).await.unwrap();
    let id = dev_id_by_mac(st, "AA:BB:CC:00:00:80").await;
    sqlx::query("DELETE FROM presence WHERE device_id=$1").bind(id).execute(&st.db).await.unwrap();
    for (ago_h, len_min) in [(240i64, 60i64), (50, 30), (5, 120)] {
        let a = now - ChDuration::hours(ago_h);
        sqlx::query("INSERT INTO presence(device_id,start_ts,end_ts) VALUES($1,$2,$3)")
            .bind(id).bind(a).bind(a + ChDuration::minutes(len_min)).execute(&st.db).await.unwrap();
    }
    sqlx::query("UPDATE devices SET last_seen=$2 WHERE id=$1").bind(id).bind(now - ChDuration::hours(3)).execute(&st.db).await.unwrap();
    for (i, rtt) in [Some(1.0), Some(3.0), None, Some(2.0)].into_iter().enumerate() {
        sqlx::query("INSERT INTO ping_results(device_id, ts, rtt_ms) VALUES($1,$2,$3)")
            .bind(id).bind(now - ChDuration::minutes(i as i64)).bind(rtt).execute(&st.db).await.unwrap();
    }
    id
}

fn approx(v: &Value, want: f64) -> bool {
    (v.as_f64().unwrap_or(f64::NAN) - want).abs() < 2.0
}

#[tokio::test]
async fn device_stats_endpoint() {
    setup!(_g, st);
    let id = device_with_history(&st).await;
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, j, _) = call(&app, "GET", &format!("/api/devices/{id}/stats"), Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j["device"]["mac"], "AA:BB:CC:00:00:80");

    // connected time per period
    for k in STAT_PERIODS {
        assert!(j["periods"][k]["secs"].is_number(), "{k}");
    }
    assert!(approx(&j["periods"]["all"]["secs"], 210.0 * 60.0), "{}", j["periods"]["all"]);
    assert!(approx(&j["periods"]["30d"]["secs"], 210.0 * 60.0));
    assert!(approx(&j["periods"]["7d"]["secs"], 150.0 * 60.0));
    assert!(approx(&j["periods"]["24h"]["secs"], 120.0 * 60.0));
    // availability relative to the time since first seen, never above 100 %
    let a24 = j["periods"]["24h"]["availability"].as_f64().unwrap();
    assert!((a24 - 100.0 * 120.0 / (24.0 * 60.0)).abs() < 0.5, "{a24}");
    for k in STAT_PERIODS {
        if let Some(a) = j["periods"][k]["availability"].as_f64() {
            assert!((0.0..=100.0).contains(&a), "{k}: {a}");
        }
    }

    // sessions
    let ss = &j["sessions"];
    assert_eq!(ss["count"], 3);
    assert_eq!(ss["count_30d"], 3);
    assert!(approx(&ss["total_secs"], 210.0 * 60.0));
    assert!(approx(&ss["avg_secs"], 70.0 * 60.0));
    assert!(approx(&ss["shortest_secs"], 30.0 * 60.0));
    assert!(approx(&ss["longest"]["secs"], 120.0 * 60.0));

    // profiles
    let dd = &j["days_30"];
    assert_eq!(dd["daily"].as_array().unwrap().len(), 30);
    let active = dd["active_days"].as_i64().unwrap();
    assert!((3..=5).contains(&active), "sessions may cross midnight: {active}");
    assert!(approx(&dd["best_day"]["secs"], 120.0 * 60.0) || dd["best_day"]["secs"].as_f64().unwrap() >= 60.0 * 60.0);
    let by_hour = j["by_hour"].as_array().unwrap();
    assert_eq!(by_hour.len(), 24);
    // average over ~30 days per hour of day: sum = total / days
    let sum: f64 = by_hour.iter().map(|v| v.as_f64().unwrap()).sum();
    assert!((sum - 210.0 * 60.0 / 30.0).abs() < 60.0, "{sum}");
    let by_dow = j["by_weekday"].as_array().unwrap();
    assert_eq!(by_dow.len(), 7);
    let dsum: f64 = by_dow.iter().map(|v| v.as_f64().unwrap()).sum();
    assert!(dsum > 0.0);

    // ping
    let p = &j["ping_30d"];
    assert_eq!(p["samples"], 4);
    assert!(approx(&p["availability"], 75.0));
    assert!(approx(&p["avg_ms"], 2.0));
    assert_eq!(p["min_ms"], 1.0);
    assert_eq!(p["max_ms"], 3.0);
}

#[tokio::test]
async fn device_stats_for_new_device_and_errors() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.81", Some("AA:BB:CC:00:00:81"))], 195, Utc::now(), 5).await.unwrap();
    let id = dev_id_by_mac(&st, "AA:BB:CC:00:00:81").await;
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, j, _) = call(&app, "GET", &format!("/api/devices/{id}/stats"), Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j["sessions"]["count"], 1);
    assert_eq!(j["ping_30d"]["samples"], 0);
    assert!(j["ping_30d"]["availability"].is_null());
    assert_eq!(j["days_30"]["active_days"], 0, "zero-length session");
    assert!(j["days_30"]["best_day"].is_null());

    let (s, _, _) = call(&app, "GET", "/api/devices/999999/stats", Some(&c), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call(&app, "GET", &format!("/api/devices/{id}/stats"), None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

async fn get_raw(app: &Router, uri: &str, cookie: Option<&str>) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut b = HttpRequest::builder().uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    let res = app.clone().oneshot(b.body(Body::empty()).unwrap()).await.unwrap();
    let (st, h) = (res.status(), res.headers().clone());
    (st, h, String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap())
}

#[tokio::test]
async fn device_csv_export_endpoint() {
    setup!(_g, st);
    let id = device_with_history(&st).await;
    sqlx::query("UPDATE devices SET hostname='=HYPERLINK(\"x\")', note='desk, \"left\"' WHERE id=$1").bind(id).execute(&st.db).await.unwrap();
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, h, body) = get_raw(&app, &format!("/api/devices/{id}/export.csv"), Some(&c)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/csv"));
    let cd = h[header::CONTENT_DISPOSITION].to_str().unwrap();
    assert!(cd.contains("attachment") && cd.contains("device-aabbcc000080-"), "{cd}");
    assert!(body.starts_with('\u{feff}'), "BOM for Excel");
    let lines: Vec<&str> = body.trim_start_matches('\u{feff}').lines().collect();
    assert_eq!(lines[0], r#""section","key","value","extra""#);
    for sec in ["device", "connected", "sessions", "days_30", "ping_30d", "daily", "hour_of_day_avg", "weekday_avg", "session"] {
        assert!(lines.iter().any(|l| l.starts_with(&format!("\"{sec}\","))), "missing section {sec}");
    }
    let count = |sec: &str| lines.iter().filter(|l| l.starts_with(&format!("\"{sec}\","))).count();
    assert_eq!(count("session"), 3);
    assert_eq!(count("connected"), 8);
    assert_eq!(count("daily"), 30);
    assert_eq!(count("hour_of_day_avg"), 24);
    assert_eq!(count("weekday_avg"), 7);
    assert!(body.contains(r#""device","mac","AA:BB:CC:00:00:80""#));
    assert!(body.contains(r#""connected","all","3:30:00""#), "{body}");
    assert!(body.contains(r#""sessions","longest","2:00:00""#));
    assert!(body.contains(r#""'=HYPERLINK(""x"")""#), "formula neutralised, quotes escaped");
    assert!(body.contains(r#""desk, ""left""""#));
    // dates in dd-mm-yyyy
    let daily = lines.iter().find(|l| l.starts_with("\"daily\",")).unwrap();
    let date = daily.split(',').nth(1).unwrap().trim_matches('"');
    assert!(chrono::NaiveDate::parse_from_str(date, "%d-%m-%Y").is_ok(), "{date}");

    let (s, _, _) = get_raw(&app, "/api/devices/999999/export.csv", Some(&c)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = get_raw(&app, &format!("/api/devices/{id}/export.csv"), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn merged_device_stats_include_both_histories() {
    setup!(_g, st);
    let a = device_with_history(&st).await;
    let nid = net_id(&st).await;
    let t = Utc::now() - ChDuration::hours(30);
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.82", Some("AA:BB:CC:00:00:82"))], 195, t, 5).await.unwrap();
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.82", Some("AA:BB:CC:00:00:82"))], 195, t + ChDuration::minutes(2), 5).await.unwrap();
    let b = dev_id_by_mac(&st, "AA:BB:CC:00:00:82").await;
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, _, _) = call(&app, "POST", &format!("/api/devices/{b}/merge"), Some(&c), Some(json!({"into": a}))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, j, _) = call(&app, "GET", &format!("/api/devices/{a}/stats"), Some(&c), None).await;
    assert_eq!(j["sessions"]["count"], 4);
    assert!(approx(&j["periods"]["all"]["secs"], 212.0 * 60.0), "{}", j["periods"]["all"]);
    assert_eq!(j["device"]["extra_macs"], json!(["AA:BB:CC:00:00:82"]));
}

#[test]
fn device_csv_handles_missing_values() {
    let st = json!({"device": {"ip": "10.0.0.1"}, "periods": {}, "sessions": {}, "days_30": {}, "by_hour": [], "by_weekday": [], "ping_30d": {}});
    let csv = device_csv(&st, &[]);
    assert!(csv.contains(r#""device","name","10.0.0.1""#));
    assert!(csv.contains(r#""connected","day","0:00:00""#));
    assert!(!csv.contains("null"));
}

#[tokio::test]
async fn scan_interval_minimum_is_10_seconds() {
    setup!(_g, st);
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let body = |i: i64| json!({"scan_interval": i, "offline_after_misses": 3, "retention_days": 365, "ping_interval": 30, "ping_fail_threshold": 3});
    assert_eq!(call(&app, "PUT", "/api/settings", Some(&c), Some(body(9))).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call(&app, "PUT", "/api/settings", Some(&c), Some(body(10))).await.0, StatusCode::OK);
    let (_, j, _) = call(&app, "GET", "/api/settings", Some(&c), None).await;
    assert_eq!(j["scan_interval"], 10);
}
