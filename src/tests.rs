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
    assert_eq!(kinds(&st.log), vec!["NEW", "IP_CHANGE"], "IP change is logged as IP_CHANGE, not NEW");
    let e = &st.log.read(10, Some("NEW"), None)[0];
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

// ======================= v4: approval, random MAC, ping down/up =======================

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

#[test]
fn device_csv_handles_missing_values() {
    let st = json!({"device": {"ip": "10.0.0.1"}, "periods": {}, "sessions": {}, "days_30": {}, "by_hour": [], "by_weekday": [], "ping_30d": {}});
    let csv = device_csv(&st, &[], &DeviceCsvExtra::default());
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

// ======================= v0.11: recent sessions limited to 24 h, merge removed =======================

#[tokio::test]
async fn recent_sessions_only_last_24h_but_csv_has_all() {
    setup!(_g, st);
    let id = device_with_history(&st).await; // sessions 240 h, 50 h and 5 h ago
    let now = Utc::now();
    // a session that started 30 h ago and ended 23 h ago overlaps the window -> shown
    sqlx::query("INSERT INTO presence(device_id,start_ts,end_ts) VALUES($1,$2,$3)")
        .bind(id).bind(now - ChDuration::hours(30)).bind(now - ChDuration::hours(23)).execute(&st.db).await.unwrap();
    // ended 25 h ago -> not shown
    sqlx::query("INSERT INTO presence(device_id,start_ts,end_ts) VALUES($1,$2,$3)")
        .bind(id).bind(now - ChDuration::hours(26)).bind(now - ChDuration::hours(25)).execute(&st.db).await.unwrap();
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();

    let (s, ss, _) = call(&app, "GET", &format!("/api/devices/{id}/sessions"), Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    let ss = ss.as_array().unwrap();
    assert_eq!(ss.len(), 2, "only sessions ending within 24 h: {ss:?}");
    let ends: Vec<DateTime<Utc>> = ss.iter().map(|x| serde_json::from_value(x["end"].clone()).unwrap()).collect();
    assert!(ends.iter().all(|e| *e > now - ChDuration::hours(24)));
    assert!(ends[0] >= ends[1], "newest first");

    let (_, _, body) = get_raw(&app, &format!("/api/devices/{id}/export.csv"), Some(&c)).await;
    let n = body.lines().filter(|l| l.starts_with("\"session\",")).count();
    assert_eq!(n, 5, "CSV contains the full session history");
}

#[tokio::test]
async fn recent_sessions_empty_and_unknown_device() {
    setup!(_g, st);
    let id = device_with_history(&st).await;
    sqlx::query("DELETE FROM presence WHERE device_id=$1 AND end_ts > now() - interval '24 hours'").bind(id).execute(&st.db).await.unwrap();
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, ss, _) = call(&app, "GET", &format!("/api/devices/{id}/sessions"), Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(ss, json!([]));
    let (s, _, _) = call(&app, "GET", "/api/devices/999999/sessions", Some(&c), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call(&app, "GET", &format!("/api/devices/{id}/sessions"), None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn merge_is_gone_and_each_mac_is_its_own_device() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let now = Utc::now();
    record_scan(&st.db, &st.log, nid, &[host("192.168.1.90", Some("AA:BB:CC:00:00:90")), host("192.168.1.91", Some("AA:BB:CC:00:00:91"))], 195, now, 5).await.unwrap();
    let a = dev_id_by_mac(&st, "AA:BB:CC:00:00:90").await;
    let b = dev_id_by_mac(&st, "AA:BB:CC:00:00:91").await;
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, _, _) = call(&app, "POST", &format!("/api/devices/{a}/merge"), Some(&c), Some(json!({"into": b}))).await;
    assert!(s == StatusCode::NOT_FOUND || s == StatusCode::METHOD_NOT_ALLOWED, "merge endpoint removed, got {s}");
    let t: Option<String> = sqlx::query_scalar("SELECT to_regclass('device_aliases')::text").fetch_one(&st.db).await.unwrap();
    assert!(t.is_none(), "device_aliases table dropped");
    let (_, r, _) = call(&app, "GET", "/api/devices?period=all", Some(&c), None).await;
    let devs = r["devices"].as_array().unwrap();
    assert_eq!(devs.len(), 2);
    assert!(devs.iter().all(|d| d.get("extra_macs").is_none()));
}

// ======================= v0.12: cleanup, IP history, backup, health, scheduled wake =======================

async fn scan_at(st: &AppState, hosts: &[Host], t: DateTime<Utc>) {
    let nid = net_id(st).await;
    record_scan(&st.db, &st.log, nid, hosts, 195, t, 5).await.unwrap();
}

#[tokio::test]
async fn cleanup_removes_only_old_unknown_devices() {
    setup!(_g, st);
    let now = Utc::now();
    let old = now - ChDuration::days(40);
    let macs = ["AA:00:00:00:00:01", "AA:00:00:00:00:02", "AA:00:00:00:00:03", "AA:00:00:00:00:04", "AA:00:00:00:00:05", "AA:00:00:00:00:06"];
    for (i, m) in macs.iter().enumerate() {
        scan_at(&st, &[host(&format!("192.168.1.{}", 100 + i), Some(m))], old).await;
    }
    let id = |i: usize| dev_id_by_mac(&st, macs[i]);
    sqlx::query("UPDATE devices SET approved=TRUE WHERE id=$1").bind(id(1).await).execute(&st.db).await.unwrap();
    sqlx::query("UPDATE devices SET watch=TRUE WHERE id=$1").bind(id(2).await).execute(&st.db).await.unwrap();
    sqlx::query("UPDATE devices SET ping=TRUE WHERE id=$1").bind(id(3).await).execute(&st.db).await.unwrap();
    sqlx::query("INSERT INTO wake_schedules(device_id, time_of_day, days) VALUES($1,'07:00',1)").bind(id(4).await).execute(&st.db).await.unwrap();
    sqlx::query("UPDATE devices SET last_seen=$2 WHERE id=$1").bind(id(5).await).bind(now - ChDuration::days(5)).execute(&st.db).await.unwrap();

    assert_eq!(cleanup_unknown(&st.db, &st.log, 0).await.unwrap(), 0, "0 = off");
    assert_eq!(cleanup_unknown(&st.db, &st.log, 30).await.unwrap(), 1);
    let left: Vec<String> = sqlx::query_scalar("SELECT mac FROM devices ORDER BY mac").fetch_all(&st.db).await.unwrap();
    assert_eq!(left, macs[1..].to_vec(), "only the old unknown device without flags is removed");
    let e = &st.log.read(1, Some("SYSTEM"), None)[0];
    assert!(e["msg"].as_str().unwrap().contains("removed 1 unknown device") && e["msg"].as_str().unwrap().contains(macs[0]), "{e}");
    assert_eq!(cleanup_unknown(&st.db, &st.log, 30).await.unwrap(), 0, "nothing left to remove");
}

#[tokio::test]
async fn cleanup_setting_is_validated() {
    setup!(_g, st);
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let base = json!({"scan_interval": 60, "offline_after_misses": 3, "retention_days": 365});
    let (_, s0, _) = call(&app, "GET", "/api/settings", Some(&c), None).await;
    assert_eq!(s0["cleanup_unknown_days"], 0, "off by default");
    for (v, ok) in [(-1, false), (0, true), (1, true), (3650, true), (3651, false)] {
        let mut b = base.clone();
        b["cleanup_unknown_days"] = json!(v);
        let (s, _, _) = call(&app, "PUT", "/api/settings", Some(&c), Some(b)).await;
        assert_eq!(s == StatusCode::OK, ok, "value {v}");
    }
    let mut b = base.clone();
    b["cleanup_unknown_days"] = json!(30);
    call(&app, "PUT", "/api/settings", Some(&c), Some(b)).await;
    // older clients without the field keep the stored value
    call(&app, "PUT", "/api/settings", Some(&c), Some(base)).await;
    let (_, s1, _) = call(&app, "GET", "/api/settings", Some(&c), None).await;
    assert_eq!(s1["cleanup_unknown_days"], 30);
}

#[tokio::test]
async fn bulk_delete_devices() {
    setup!(_g, st);
    scan_at(&st, &[host("192.168.1.10", Some("AA:00:00:00:00:10")), host("192.168.1.11", Some("AA:00:00:00:00:11")), host("192.168.1.12", Some("AA:00:00:00:00:12"))], Utc::now()).await;
    let a = dev_id_by_mac(&st, "AA:00:00:00:00:10").await;
    let b = dev_id_by_mac(&st, "AA:00:00:00:00:11").await;
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, j, _) = call(&app, "POST", "/api/devices/delete", Some(&c), Some(json!({"ids": [a, b, 999999]}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j["deleted"], 2);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM devices").fetch_one(&st.db).await.unwrap();
    assert_eq!(n, 1);
    let p: i64 = sqlx::query_scalar("SELECT count(*) FROM presence WHERE device_id = ANY($1)").bind(vec![a, b]).fetch_one(&st.db).await.unwrap();
    assert_eq!(p, 0, "history deleted too");
    let (s, _, _) = call(&app, "POST", "/api/devices/delete", Some(&c), Some(json!({"ids": []}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = call(&app, "POST", "/api/devices/delete", None, Some(json!({"ids": [1]}))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn ip_history_and_change_event() {
    setup!(_g, st);
    let t0 = Utc::now() - ChDuration::hours(2);
    let m1 = "AA:00:00:00:00:21";
    let m2 = "AA:00:00:00:00:22";
    scan_at(&st, &[host("192.168.1.50", Some(m1))], t0).await;
    scan_at(&st, &[host("192.168.1.50", Some(m1))], t0 + ChDuration::minutes(1)).await;
    assert!(!kinds(&st.log).contains(&"IP_CHANGE".to_string()), "same IP -> no event");
    scan_at(&st, &[host("192.168.1.51", Some(m1))], t0 + ChDuration::minutes(2)).await;
    // another device later gets the old address
    scan_at(&st, &[host("192.168.1.50", Some(m2))], t0 + ChDuration::minutes(3)).await;
    let ev = st.log.read(10, Some("IP_CHANGE"), None);
    assert_eq!(ev.len(), 1);
    assert!(ev[0]["msg"].as_str().unwrap().contains("192.168.1.50 → 192.168.1.51"), "{}", ev[0]);

    let a = dev_id_by_mac(&st, m1).await;
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, ips, _) = call(&app, "GET", &format!("/api/devices/{a}/ips"), Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    let ips = ips.as_array().unwrap();
    assert_eq!(ips.len(), 2);
    assert_eq!(ips[0]["ip"], "192.168.1.51", "newest first");
    assert_eq!(ips[1]["ip"], "192.168.1.50");
    assert_eq!(ips[0]["also_used_by"], json!([]));
    assert!(ips[1]["also_used_by"][0].as_str().unwrap().contains(m2), "{}", ips[1]);
    let (s, _, _) = call(&app, "GET", "/api/devices/999999/ips", Some(&c), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn ip_conflict_flag() {
    setup!(_g, st);
    let now = Utc::now();
    // two MACs with the same IP in one scan (e.g. spoofing or a misconfigured static IP)
    scan_at(&st, &[host("192.168.1.60", Some("AA:00:00:00:00:31")), host("192.168.1.60", Some("AA:00:00:00:00:32")), host("192.168.1.61", Some("AA:00:00:00:00:33"))], now).await;
    // IP handed over between scans (normal DHCP) is not a conflict
    scan_at(&st, &[host("192.168.1.70", Some("AA:00:00:00:00:34"))], now - ChDuration::seconds(60)).await;
    scan_at(&st, &[host("192.168.1.70", Some("AA:00:00:00:00:35"))], now).await;
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (_, r, _) = call(&app, "GET", "/api/devices?period=all", Some(&c), None).await;
    let flag = |mac: &str| r["devices"].as_array().unwrap().iter().find(|d| d["mac"] == mac).unwrap()["ip_conflict"].as_bool().unwrap();
    assert!(flag("AA:00:00:00:00:31") && flag("AA:00:00:00:00:32"));
    assert!(!flag("AA:00:00:00:00:33"));
    assert!(!flag("AA:00:00:00:00:34") && !flag("AA:00:00:00:00:35"));
}

#[tokio::test]
async fn backup_and_restore_roundtrip() {
    setup!(_g, st);
    let now = Utc::now();
    scan_at(&st, &[host("192.168.1.80", Some("AA:00:00:00:00:41")), host("192.168.1.81", Some("AA:00:00:00:00:42"))], now).await;
    let a = dev_id_by_mac(&st, "AA:00:00:00:00:41").await;
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    call(&app, "PUT", &format!("/api/devices/{a}"), Some(&c), Some(json!({"alias": "NAS", "note": "rack", "approved": true, "watch": true}))).await;
    call(&app, "POST", "/api/networks", Some(&c), Some(json!({"name": "IoT", "cidr": "10.9.0.0/24"}))).await;
    call(&app, "PUT", "/api/settings", Some(&c), Some(json!({"scan_interval": 120, "offline_after_misses": 3, "retention_days": 365, "cleanup_unknown_days": 14}))).await;
    let (s, _, _) = call(&app, "POST", &format!("/api/devices/{a}/wake-schedules"), Some(&c), Some(json!({"time": "07:30", "days": [1, 2, 3, 4, 5]}))).await;
    assert_eq!(s, StatusCode::OK);

    let (s, h, body) = get_raw(&app, "/api/backup", Some(&c)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h[header::CONTENT_DISPOSITION].to_str().unwrap().contains("devices-monitor-backup-"));
    let bk: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(bk["app"], "devices-monitor");
    assert_eq!(bk["devices"].as_array().unwrap().len(), 2);
    assert_eq!(bk["settings"]["scan_interval"], 120);
    assert_eq!(bk["wake_schedules"][0]["days"], json!([1, 2, 3, 4, 5]));
    assert!(!body.contains("password"), "no credentials in the backup");
    let (s, _, _) = get_raw(&app, "/api/backup", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // lose everything: names, schedules, the IoT network, one device, settings
    sqlx::query("UPDATE devices SET alias=NULL, note=NULL, approved=FALSE, watch=FALSE").execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM devices WHERE mac='AA:00:00:00:00:42'").execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM networks WHERE cidr='10.9.0.0/24'").execute(&st.db).await.unwrap();
    sqlx::query("UPDATE settings SET value='60' WHERE key='scan_interval'").execute(&st.db).await.unwrap();
    let hist_before: i64 = sqlx::query_scalar("SELECT count(*) FROM presence WHERE device_id=$1").bind(a).fetch_one(&st.db).await.unwrap();

    let mut bk2 = bk.clone();
    bk2["settings"]["retention_days"] = json!(1); // invalid -> skipped
    let (s, r, _) = call(&app, "POST", "/api/restore", Some(&c), Some(bk2.clone())).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["devices_new"], 1);
    assert_eq!(r["devices_updated"], 1);
    assert_eq!(r["wake_schedules"], 1);
    assert_eq!(r["skipped"], json!(["setting retention_days"]));
    let (_, d, _) = call(&app, "GET", "/api/devices?period=all", Some(&c), None).await;
    let nas = d["devices"].as_array().unwrap().iter().find(|x| x["id"] == a).unwrap().clone();
    assert_eq!((nas["alias"].as_str(), nas["note"].as_str(), nas["approved"].as_bool(), nas["watch"].as_bool()), (Some("NAS"), Some("rack"), Some(true), Some(true)));
    assert_eq!(nas["wake_scheduled"], true);
    assert_eq!(d["devices"].as_array().unwrap().len(), 2, "deleted device re-created");
    let hist_after: i64 = sqlx::query_scalar("SELECT count(*) FROM presence WHERE device_id=$1").bind(a).fetch_one(&st.db).await.unwrap();
    assert_eq!(hist_before, hist_after, "history is kept");
    let (_, set, _) = call(&app, "GET", "/api/settings", Some(&c), None).await;
    assert_eq!((set["scan_interval"].as_i64(), set["cleanup_unknown_days"].as_i64(), set["retention_days"].as_i64()), (Some(120), Some(14), Some(365)));
    let nets: i64 = sqlx::query_scalar("SELECT count(*) FROM networks WHERE cidr='10.9.0.0/24' AND name='IoT'").fetch_one(&st.db).await.unwrap();
    assert_eq!(nets, 1);

    // restoring twice does not duplicate the wake schedules
    call(&app, "POST", "/api/restore", Some(&c), Some(bk2)).await;
    let ws: i64 = sqlx::query_scalar("SELECT count(*) FROM wake_schedules").fetch_one(&st.db).await.unwrap();
    assert_eq!(ws, 1);
    assert!(st.log.read(1, Some("SYSTEM"), None)[0]["msg"].as_str().unwrap().starts_with("Backup restored"));

    // invalid files
    for bad_body in [json!({"devices": []}), json!({"app": "other"}), json!([1, 2])] {
        let (s, _, _) = call(&app, "POST", "/api/restore", Some(&c), Some(bad_body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
    let (s, _, _) = call(&app, "POST", "/api/restore", None, Some(bk)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn health_endpoint_and_scan_watchdog() {
    setup!(_g, st);
    let app = build_app(st.clone());
    // public, no login needed
    let (s, h, _) = call(&app, "GET", "/api/health", None, None).await;
    assert_eq!(s, StatusCode::OK, "{h}");
    assert_eq!(h["status"], "ok");
    assert_eq!(h["db"], true);
    assert_eq!(h["version"], env!("CARGO_PKG_VERSION"));

    let now = Utc::now();
    let limit = stale_after_secs(60);
    assert_eq!(limit, 480);
    // right after start without any scan: not stalled yet
    assert!(health_status(&st, now).await.0);
    // nothing scanned long after the start -> stalled
    let later = now + ChDuration::seconds(limit + 10);
    let (ok, v) = health_status(&st, later).await;
    assert!(!ok);
    assert_eq!(v["scanning"], "stalled");
    assert!(!check_scan_health(&st, later).await);
    assert!(!check_scan_health(&st, later).await);
    let stalled: Vec<_> = st.log.read(50, Some("SYSTEM"), Some("stalled"));
    assert_eq!(stalled.len(), 1, "logged once");
    // a fresh scan -> resumed
    scan_at(&st, &[host("192.168.1.90", Some("AA:00:00:00:00:51"))], later).await;
    assert!(check_scan_health(&st, later).await);
    assert_eq!(st.log.read(50, Some("SYSTEM"), Some("Scanning resumed")).len(), 1);
    // no enabled network -> nothing to scan, not a problem
    sqlx::query("UPDATE networks SET enabled=FALSE").execute(&st.db).await.unwrap();
    let (ok, v) = health_status(&st, later + ChDuration::days(1)).await;
    assert!(ok, "{v}");
    assert_eq!(v["scanning"], "no enabled network");
}

fn sched(once: Option<DateTime<Utc>>, time: Option<&str>, days: i32, created: DateTime<Utc>) -> WakeSched {
    WakeSched { once_at: once, time_of_day: time.map(String::from), days, enabled: true, last_run: None, created_at: created }
}

#[test]
fn wake_schedule_parsing() {
    let fut = Utc::now() + ChDuration::hours(1);
    assert_eq!(parse_schedule(Some(fut), None, &[], true).unwrap(), (Some(fut), None, 0));
    assert!(parse_schedule(Some(Utc::now() - ChDuration::minutes(1)), None, &[], true).is_err(), "past");
    assert!(parse_schedule(Some(Utc::now() - ChDuration::minutes(1)), None, &[], false).is_ok(), "past allowed for restore");
    assert!(parse_schedule(Some(Utc::now() + ChDuration::days(2000)), None, &[], true).is_err(), "too far");
    assert_eq!(parse_schedule(None, Some("7:05"), &[1, 7], true).unwrap(), (None, Some("07:05".into()), 0b1000001));
    assert_eq!(parse_schedule(None, Some(" 23:59 "), &[1, 2, 3, 4, 5, 6, 7], true).unwrap().2, 127);
    for t in ["24:00", "12:60", "ab", "12"] {
        assert!(parse_schedule(None, Some(t), &[1], true).is_err(), "{t}");
    }
    assert!(parse_schedule(None, Some("07:00"), &[], true).is_err(), "no days");
    assert!(parse_schedule(None, Some("07:00"), &[0], true).is_err());
    assert!(parse_schedule(None, Some("07:00"), &[8], true).is_err());
    assert!(parse_schedule(Some(fut), Some("07:00"), &[1], true).is_err(), "both");
    assert!(parse_schedule(None, None, &[], true).is_err(), "none");
    assert!(parse_schedule(None, Some("  "), &[1], true).is_err(), "blank time");
    assert_eq!(days_list(0b1000001), vec![1, 7]);
}

#[test]
fn wake_schedule_occurrences() {
    use chrono::{FixedOffset, TimeZone};
    let tz = FixedOffset::east_opt(3600).unwrap(); // CET
    // Wednesday 2026-12-02 07:35 local
    let now = tz.with_ymd_and_hms(2026, 12, 2, 7, 35, 0).unwrap();
    let created = tz.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap().with_timezone(&Utc);
    let at = |d, h, m| tz.with_ymd_and_hms(2026, 12, d, h, m, 0).unwrap().with_timezone(&Utc);

    // weekdays at 07:30 -> today's occurrence is due (5 min late), next is tomorrow
    let s = sched(None, Some("07:30"), 0b0011111, created);
    assert_eq!(last_occurrence(&s, &now), Some(at(2, 7, 30)));
    assert_eq!(due_occurrence(&s, &now), Some(at(2, 7, 30)));
    assert_eq!(next_occurrence(&s, &now), Some(at(3, 7, 30)));
    // already executed -> not due again
    let done = WakeSched { last_run: Some(at(2, 7, 30) + ChDuration::seconds(5)), ..s.clone() };
    assert_eq!(due_occurrence(&done, &now), None);
    // more than 10 minutes late (app was down) -> skipped
    let late = tz.with_ymd_and_hms(2026, 12, 2, 7, 41, 0).unwrap();
    assert_eq!(due_occurrence(&s, &late), None);
    // created after today's time -> first run is the next one
    let fresh = sched(None, Some("07:30"), 0b0011111, at(2, 7, 32));
    assert_eq!(due_occurrence(&fresh, &now), None);
    // weekend only: last was Sunday, next Saturday
    let we = sched(None, Some("09:00"), 0b1100000, created);
    assert_eq!(last_occurrence(&we, &now), Some(tz.with_ymd_and_hms(2026, 11, 29, 9, 0, 0).unwrap().with_timezone(&Utc)));
    assert_eq!(next_occurrence(&we, &now), Some(at(5, 9, 0)));
    assert_eq!(due_occurrence(&we, &now), None);
    // later today
    let eve = sched(None, Some("20:00"), 0b0000100, created);
    assert_eq!(next_occurrence(&eve, &now), Some(at(2, 20, 0)));
    // the same weekday next week when today's time passed
    let wed = sched(None, Some("07:00"), 0b0000100, created);
    assert_eq!(next_occurrence(&wed, &now), Some(at(9, 7, 0)));
    // disabled -> nothing
    assert_eq!(next_occurrence(&WakeSched { enabled: false, ..s.clone() }, &now), None);
    assert_eq!(due_occurrence(&WakeSched { enabled: false, ..s }, &now), None);

    // once
    let o = sched(Some(at(2, 7, 34)), None, 0, created);
    assert_eq!(due_occurrence(&o, &now), Some(at(2, 7, 34)));
    assert_eq!(next_occurrence(&o, &now), None);
    let o2 = sched(Some(at(2, 8, 0)), None, 0, created);
    assert_eq!(due_occurrence(&o2, &now), None);
    assert_eq!(next_occurrence(&o2, &now), Some(at(2, 8, 0)));
    let ran = WakeSched { last_run: Some(at(2, 7, 34)), ..o };
    assert_eq!(due_occurrence(&ran, &now), None);
}

#[tokio::test]
async fn wake_schedule_api() {
    setup!(_g, st);
    scan_at(&st, &[host("192.168.1.95", Some("AA:BB:CC:DD:EE:01")), host("192.168.1.96", None)], Utc::now()).await;
    let a = dev_id_by_mac(&st, "AA:BB:CC:DD:EE:01").await;
    let nomac: i32 = sqlx::query_scalar("SELECT id FROM devices WHERE mac IS NULL").fetch_one(&st.db).await.unwrap();
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let url = format!("/api/devices/{a}/wake-schedules");

    let at = Utc::now() + ChDuration::hours(3);
    let (s, w1, _) = call(&app, "POST", &url, Some(&c), Some(json!({"once_at": at}))).await;
    assert_eq!(s, StatusCode::OK, "{w1}");
    assert_eq!(w1["kind"], "once");
    assert_eq!(w1["enabled"], true);
    let next: DateTime<Utc> = serde_json::from_value(w1["next_run"].clone()).unwrap();
    assert!((next - at).num_milliseconds().abs() < 1000);
    let (s, w2, _) = call(&app, "POST", &url, Some(&c), Some(json!({"time": "06:45", "days": [6, 7]}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!((w2["kind"].as_str(), w2["time"].as_str(), w2["days"].clone()), (Some("weekly"), Some("06:45"), json!([6, 7])));
    assert!(w2["next_run"].is_string());

    for body in [json!({"once_at": Utc::now() - ChDuration::minutes(5)}), json!({"time": "25:00", "days": [1]}), json!({"time": "07:00", "days": []}), json!({}), json!({"once_at": at, "time": "07:00", "days": [1]})] {
        let (s, _, _) = call(&app, "POST", &url, Some(&c), Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    }
    let (s, _, _) = call(&app, "POST", &format!("/api/devices/{nomac}/wake-schedules"), Some(&c), Some(json!({"time": "07:00", "days": [1]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "no MAC -> no WoL");
    let (s, _, _) = call(&app, "POST", "/api/devices/999999/wake-schedules", Some(&c), Some(json!({"time": "07:00", "days": [1]}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call(&app, "GET", "/api/devices/999999/wake-schedules", Some(&c), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call(&app, "GET", &url, None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (_, list, _) = call(&app, "GET", &url, Some(&c), None).await;
    assert_eq!(list.as_array().unwrap().len(), 2);
    let (_, devs, _) = call(&app, "GET", "/api/devices?period=all", Some(&c), None).await;
    let flag = |id: i32| devs["devices"].as_array().unwrap().iter().find(|d| d["id"] == id).unwrap()["wake_scheduled"].as_bool().unwrap();
    assert!(flag(a) && !flag(nomac));

    // toggle
    let id2 = w2["id"].as_i64().unwrap();
    let (s, w, _) = call(&app, "PUT", &format!("/api/wake-schedules/{id2}"), Some(&c), Some(json!({"enabled": false}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(w["enabled"], false);
    assert!(w["next_run"].is_null());
    let (s, _, _) = call(&app, "PUT", &format!("/api/wake-schedules/{id2}"), Some(&c), Some(json!({"enabled": true}))).await;
    assert_eq!(s, StatusCode::OK);
    // a one-time wake in the past cannot be re-enabled
    let id1 = w1["id"].as_i64().unwrap();
    sqlx::query("UPDATE wake_schedules SET once_at=now() - interval '1 hour', enabled=FALSE WHERE id=$1").bind(id1 as i32).execute(&st.db).await.unwrap();
    let (s, _, _) = call(&app, "PUT", &format!("/api/wake-schedules/{id1}"), Some(&c), Some(json!({"enabled": true}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = call(&app, "PUT", "/api/wake-schedules/999999", Some(&c), Some(json!({"enabled": true}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // delete
    let (s, _, _) = call(&app, "DELETE", &format!("/api/wake-schedules/{id1}"), Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = call(&app, "DELETE", &format!("/api/wake-schedules/{id1}"), Some(&c), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // limit of 20 per device
    for i in 0..19 {
        let (s, _, _) = call(&app, "POST", &url, Some(&c), Some(json!({"time": format!("05:{i:02}"), "days": [1]}))).await;
        assert_eq!(s, StatusCode::OK, "#{i}");
    }
    let (s, _, _) = call(&app, "POST", &url, Some(&c), Some(json!({"time": "06:00", "days": [1]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "21st schedule");

    // deleting the device removes its schedules
    call(&app, "DELETE", &format!("/api/devices/{a}"), Some(&c), None).await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM wake_schedules").fetch_one(&st.db).await.unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn scheduler_runs_due_wakes_once() {
    setup!(_g, st);
    scan_at(&st, &[host("192.168.1.97", Some("AA:BB:CC:DD:EE:02"))], Utc::now()).await;
    let a = dev_id_by_mac(&st, "AA:BB:CC:DD:EE:02").await;
    sqlx::query("UPDATE devices SET alias='Desktop' WHERE id=$1").bind(a).execute(&st.db).await.unwrap();
    // the DB stores microseconds
    let now = chrono::SubsecRound::trunc_subsecs(Utc::now(), 6);
    let ins = |once: Option<DateTime<Utc>>, time: Option<String>, days: i32| {
        let db = st.db.clone();
        async move {
            sqlx::query_scalar::<_, i32>("INSERT INTO wake_schedules(device_id, once_at, time_of_day, days, created_at) VALUES($1,$2,$3,$4,$5) RETURNING id")
                .bind(a).bind(once).bind(time).bind(days).bind(now - ChDuration::days(30))
                .fetch_one(&db).await.unwrap()
        }
    };
    let due_once = ins(Some(now - ChDuration::minutes(1)), None, 0).await;
    let missed_once = ins(Some(now - ChDuration::hours(2)), None, 0).await;
    let future_once = ins(Some(now + ChDuration::hours(2)), None, 0).await;
    // weekly every day, 2 minutes ago (UTC = Local in the test container)
    let t = (now - ChDuration::minutes(2)).with_timezone(&chrono::Local).format("%H:%M").to_string();
    let weekly = ins(None, Some(t), 127).await;

    let n = run_due_wakes(&st, &now.with_timezone(&chrono::Local)).await.unwrap();
    assert_eq!(n, 2, "the due one-time wake and the weekly one");
    let row = |id: i32| {
        let db = st.db.clone();
        async move { sqlx::query_as::<_, (bool, Option<DateTime<Utc>>)>("SELECT enabled, last_run FROM wake_schedules WHERE id=$1").bind(id).fetch_optional(&db).await.unwrap() }
    };
    assert_eq!(row(due_once).await, None, "one-time wake removed after it ran");
    assert_eq!(row(missed_once).await, None, "missed one-time wake removed without sending");
    assert_eq!(row(future_once).await, Some((true, None)));
    assert_eq!(row(weekly).await, Some((true, Some(now))), "weekly stays");
    let msgs: Vec<String> = st.log.read(10, Some("WAKE"), None).iter().rev().map(|e| e["msg"].as_str().unwrap().to_string()).collect();
    assert_eq!(msgs.len(), 4, "{msgs:?}");
    assert_eq!(msgs.iter().filter(|m| m.starts_with("Scheduled wake") && m.contains("Desktop")).count(), 2, "{msgs:?}");
    assert!(msgs.iter().any(|m| m.starts_with("One-time wake schedule of Desktop") && m.ends_with("removed – it has run")), "{msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("removed – the date has passed without waking")), "{msgs:?}");

    // a second pass a few seconds later does nothing
    assert_eq!(run_due_wakes(&st, &(now + ChDuration::seconds(15)).with_timezone(&chrono::Local)).await.unwrap(), 0);
    assert_eq!(st.log.read(10, Some("WAKE"), None).len(), 4);

    // failure (MAC removed) is logged and the one-time schedule is removed, not retried
    let w2 = ins(Some(now + ChDuration::seconds(30)), None, 0).await;
    sqlx::query("UPDATE devices SET mac=NULL WHERE id=$1").bind(a).execute(&st.db).await.unwrap();
    assert_eq!(run_due_wakes(&st, &(now + ChDuration::seconds(40)).with_timezone(&chrono::Local)).await.unwrap(), 1);
    let last: Vec<String> = st.log.read(2, Some("WAKE"), None).iter().map(|e| e["msg"].as_str().unwrap().to_string()).collect();
    assert!(last[1].contains("failed") && last[0].contains("removed"), "{last:?}");
    assert_eq!(row(w2).await, None);
}

#[tokio::test]
async fn past_one_time_wakes_are_hidden_and_removed() {
    setup!(_g, st);
    scan_at(&st, &[host("192.168.1.160", Some("AA:BB:CC:DD:EE:60"))], Utc::now()).await;
    let a = dev_id_by_mac(&st, "AA:BB:CC:DD:EE:60").await;
    sqlx::query("UPDATE devices SET alias='Server' WHERE id=$1").bind(a).execute(&st.db).await.unwrap();
    let ins = |sql: &'static str| {
        let db = st.db.clone();
        async move { sqlx::query_scalar::<_, i32>(sql).bind(a).fetch_one(&db).await.unwrap() }
    };
    // switched off, date passed 1 min ago
    let off = ins("INSERT INTO wake_schedules(device_id, once_at, enabled) VALUES($1, now() - interval '1 minute', FALSE) RETURNING id").await;
    // already ran (e.g. from a 0.14 database where they were only switched off)
    let ran = ins("INSERT INTO wake_schedules(device_id, once_at, enabled, last_run) VALUES($1, now() - interval '2 days', FALSE, now() - interval '2 days') RETURNING id").await;
    // still due within the allowed delay -> shown, runs
    let due = ins("INSERT INTO wake_schedules(device_id, once_at, created_at) VALUES($1, now() - interval '2 minutes', now() - interval '1 day') RETURNING id").await;
    let future = ins("INSERT INTO wake_schedules(device_id, once_at) VALUES($1, now() + interval '1 day') RETURNING id").await;
    let weekly = ins("INSERT INTO wake_schedules(device_id, time_of_day, days, enabled) VALUES($1, '03:00', 1, FALSE) RETURNING id").await;

    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (_, list, _) = call(&app, "GET", &format!("/api/devices/{a}/wake-schedules"), Some(&c), None).await;
    let shown: Vec<i64> = list.as_array().unwrap().iter().map(|w| w["id"].as_i64().unwrap()).collect();
    assert_eq!(shown, vec![due as i64, future as i64, weekly as i64], "past one-time schedules are not shown");

    run_due_wakes(&st, &Utc::now().with_timezone(&chrono::Local)).await.unwrap();
    let left: Vec<i32> = sqlx::query_scalar("SELECT id FROM wake_schedules ORDER BY id").fetch_all(&st.db).await.unwrap();
    assert_eq!(left, vec![future, weekly], "past and executed one-time schedules are deleted, a disabled weekly one stays");
    let msgs: Vec<String> = st.log.read(20, Some("WAKE"), None).iter().map(|e| e["msg"].as_str().unwrap().to_string()).collect();
    assert!(msgs.iter().any(|m| m.starts_with("One-time wake schedule of Server") && m.ends_with("removed – the date has passed, it was switched off")), "{msgs:?}");
    assert_eq!(msgs.iter().filter(|m| m.ends_with("removed – it has run")).count(), 2, "the old executed one and the one that just ran: {msgs:?}");
    let _ = (off, ran);
}

#[tokio::test]
async fn manual_wake_is_logged() {
    setup!(_g, st);
    scan_at(&st, &[host("192.168.1.98", Some("AA:BB:CC:DD:EE:03"))], Utc::now()).await;
    let a = dev_id_by_mac(&st, "AA:BB:CC:DD:EE:03").await;
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, _, _) = call(&app, "POST", &format!("/api/devices/{a}/wake"), Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    let e = &st.log.read(1, Some("WAKE"), None)[0];
    assert!(e["msg"].as_str().unwrap().contains("AA:BB:CC:DD:EE:03") && e["msg"].as_str().unwrap().contains("manual"));
}

// ======================= v0.15: automatic backup – ZIP archive, frequency, directory, history period =======================

fn temp_dir() -> std::path::PathBuf {
    let n: u64 = rand::random();
    std::env::temp_dir().join(format!("devices-monitor-backups-{n}"))
}

fn cfg(freq: &str, dir: Option<&std::path::Path>, history_days: i64) -> BackupCfg {
    BackupCfg { frequency: freq.into(), custom_dir: dir.map(|d| d.display().to_string()), history_days }
}

fn files_in(dir: &std::path::Path) -> Vec<String> {
    let mut f: Vec<String> = std::fs::read_dir(dir).map(|r| r.map(|e| e.unwrap().file_name().into_string().unwrap()).collect()).unwrap_or_default();
    f.sort();
    f
}

fn nd(y: i32, m: u32, d: u32) -> chrono::NaiveDate {
    chrono::NaiveDate::from_ymd_opt(y, m, d).unwrap()
}

/// all files of a ZIP archive
fn unzip(bytes: &[u8]) -> std::collections::BTreeMap<String, String> {
    use std::io::Read;
    let mut ar = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    (0..ar.len())
        .map(|i| {
            let mut f = ar.by_index(i).unwrap();
            let mut s = String::new();
            f.read_to_string(&mut s).unwrap();
            (f.name().to_string(), s)
        })
        .collect()
}

fn make_zip(files: &[(&str, &str)]) -> Vec<u8> {
    use std::io::Write;
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (n, d) in files {
        w.start_file(*n, zip::write::SimpleFileOptions::default()).unwrap();
        w.write_all(d.as_bytes()).unwrap();
    }
    w.finish().unwrap().into_inner()
}

async fn post_zip(app: &Router, uri: &str, cookie: &str, body: Vec<u8>) -> (StatusCode, Value) {
    let req = HttpRequest::builder().method("POST").uri(uri).header(header::COOKIE, cookie).header(header::CONTENT_TYPE, "application/zip").body(Body::from(body)).unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let s = res.status();
    let b = res.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn get_bytes(app: &Router, uri: &str, cookie: &str) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let req = HttpRequest::builder().uri(uri).header(header::COOKIE, cookie).body(Body::empty()).unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let (s, h) = (res.status(), res.headers().clone());
    (s, h, res.into_body().collect().await.unwrap().to_bytes().to_vec())
}

/// a device with sessions 40 days, 10 days and 2 hours ago, pings, IP history, scans and log lines
async fn device_with_long_history(st: &AppState) -> i32 {
    let now = Utc::now();
    let mac = "AA:00:00:00:02:00";
    scan_at(st, &[host("192.168.1.200", Some(mac))], now - ChDuration::days(40)).await;
    scan_at(st, &[host("192.168.1.201", Some(mac))], now - ChDuration::days(10)).await;
    scan_at(st, &[host("192.168.1.201", Some(mac))], now - ChDuration::hours(2)).await;
    let id = dev_id_by_mac(st, mac).await;
    sqlx::query("UPDATE devices SET alias='Laptop', note='desk', approved=TRUE WHERE id=$1").bind(id).execute(&st.db).await.unwrap();
    sqlx::query("UPDATE presence SET end_ts = start_ts + interval '30 minutes' WHERE device_id=$1").bind(id).execute(&st.db).await.unwrap();
    for (ago_h, rtt) in [(24 * 40, Some(1.5)), (24 * 3, None), (1, Some(2.25))] {
        sqlx::query("INSERT INTO ping_results(device_id, ts, rtt_ms) VALUES($1, now() - make_interval(hours => $2), $3)")
            .bind(id).bind(ago_h as i32).bind(rtt).execute(&st.db).await.unwrap();
    }
    st.log.write("SYSTEM", "line for the backup");
    id
}

#[test]
fn backup_names_are_validated() {
    assert_eq!(auto_backup_name(nd(2026, 11, 29)), "auto-backup-2026-11-29.zip");
    assert_eq!(backup_file_date("auto-backup-2026-11-29.zip"), Some(nd(2026, 11, 29)));
    assert_eq!(backup_file_date("auto-backup-2026-11-29.json"), Some(nd(2026, 11, 29)), "0.13 JSON backups are listed too");
    for bad in ["auto-backup-2026-13-01.zip", "auto-backup-2026-11-29.zip.tmp", ".auto-backup-2026-11-29.zip.tmp", "../etc/passwd",
                "auto-backup-../../x.zip", "auto-backup-2026-1-2.zip", "other.zip", "auto-backup-2026-11-29.txt", ""] {
        assert!(!valid_backup_name(bad), "{bad}");
    }
}

#[test]
fn backup_periods() {
    assert!(same_period("weekly", nd(2026, 11, 30), nd(2026, 12, 6)));
    assert!(!same_period("weekly", nd(2026, 12, 6), nd(2026, 12, 7)));
    assert!(same_period("weekly", nd(2026, 12, 31), nd(2027, 1, 1)), "ISO week across the year end");
    assert!(!same_period("weekly", nd(2025, 12, 31), nd(2026, 12, 30)));
    assert!(same_period("monthly", nd(2026, 11, 1), nd(2026, 11, 30)));
    assert!(!same_period("monthly", nd(2026, 11, 30), nd(2026, 12, 1)));
    assert!(!same_period("monthly", nd(2025, 11, 5), nd(2026, 11, 5)));
    assert!(same_period("daily", nd(2026, 11, 5), nd(2026, 11, 5)));
    assert!(!same_period("daily", nd(2026, 11, 5), nd(2026, 11, 6)));
    assert!(valid_history_days(0) && valid_history_days(7) && valid_history_days(3650));
    assert!(!valid_history_days(-1) && !valid_history_days(3651));
}

#[test]
fn backup_dir_validation() {
    let d = temp_dir().join("nested").join("deeper");
    assert_eq!(check_backup_dir(&d.display().to_string()).unwrap(), d, "created recursively");
    assert!(files_in(&d).is_empty(), "write test file removed");
    for bad in ["", "   ", "relative/dir", "/tmp/../etc", "/data/./x/../y"] {
        assert!(check_backup_dir(bad).is_err(), "{bad:?}");
    }
    let f = temp_dir();
    std::fs::write(&f, "file").unwrap();
    assert!(check_backup_dir(&f.display().to_string()).is_err(), "a file, not a directory");
    assert!(check_backup_dir(&format!("/{}", "x".repeat(600))).is_err(), "too long");
    let _ = std::fs::remove_file(f);
    let _ = std::fs::remove_dir_all(d.parent().unwrap().parent().unwrap());
}

#[test]
fn event_log_merge() {
    let log = EventLog::new(temp_log());
    std::fs::write(log.path(), "02-11-2026 10:00:00 [SYSTEM] b\n04-11-2026 10:00:00 [SYSTEM] d\n").unwrap();
    let added = log.merge("01-11-2026 10:00:00 [NEW] a\n02-11-2026 10:00:00 [SYSTEM] b\n03-11-2026 09:00:00 [ONLINE] c\ngarbage line\n03-11-2026 09:00:00 [ONLINE] c\n");
    assert_eq!(added, 2, "existing, duplicate and invalid lines are skipped");
    let text = std::fs::read_to_string(log.path()).unwrap();
    let msgs: Vec<&str> = text.lines().map(|l| &l[l.len() - 1..]).collect();
    assert_eq!(msgs, vec!["a", "b", "c", "d"], "sorted by time (dd-mm-yyyy is not sortable as text)");
    assert_eq!(log.merge(&text), 0, "idempotent");
    let _ = std::fs::remove_file(log.path());
}

#[tokio::test]
async fn archive_contains_everything_of_the_period() {
    setup!(_g, st);
    device_with_long_history(&st).await;
    let all = unzip(&archive::build_archive(&st, 0).await.unwrap());
    assert_eq!(all.keys().cloned().collect::<Vec<_>>(),
        vec!["config.json", "events.log", "ip_history.csv", "manifest.json", "ping_results.csv", "presence.csv", "scans.csv", "users.json"]);
    let m: Value = serde_json::from_str(&all["manifest.json"]).unwrap();
    assert_eq!((m["app"].as_str(), m["format"].as_i64(), m["history_days"].as_i64()), (Some("devices-monitor"), Some(2), Some(0)));
    assert!(m["history_from"].is_null());
    assert_eq!(m["counts"]["presence"], 3);
    assert_eq!(m["counts"]["ping_results"], 3);
    assert_eq!(m["counts"]["ip_history"], 2);
    assert_eq!(m["counts"]["scans"], 3);
    assert_eq!(m["counts"]["users"], 1);
    assert!(all["presence.csv"].starts_with("device_key,start,end\nmac:AA:00:00:00:02:00,"));
    assert!(all["ping_results.csv"].contains(",1.5\n") && all["ping_results.csv"].contains(",2.25\n"));
    assert!(all["ping_results.csv"].lines().any(|l| l.ends_with(',')), "no answer = empty rtt");
    assert!(all["events.log"].contains("line for the backup"));
    let users: Value = serde_json::from_str(&all["users.json"]).unwrap();
    assert_eq!(users[0]["username"], "admin");
    assert!(users[0]["password_hash"].as_str().unwrap().starts_with("$argon2"));
    let c: Value = serde_json::from_str(&all["config.json"]).unwrap();
    assert_eq!(c["devices"][0]["alias"], "Laptop");

    // last 7 days: the old sessions / pings / scans are left out, the IP valid at the start is kept
    let week = unzip(&archive::build_archive(&st, 7).await.unwrap());
    let m: Value = serde_json::from_str(&week["manifest.json"]).unwrap();
    assert_eq!(m["history_days"], 7);
    assert!(m["history_from"].is_string());
    assert_eq!((m["counts"]["presence"].as_i64(), m["counts"]["ping_results"].as_i64(), m["counts"]["scans"].as_i64()), (Some(1), Some(2), Some(1)));
    assert_eq!(m["counts"]["ip_history"], 1);
    assert!(week["ip_history.csv"].contains(",192.168.1.201,"), "{}", week["ip_history.csv"]);
    assert!(week["events.log"].contains("line for the backup"), "today's log line is in the period");
}

#[tokio::test]
async fn archive_roundtrip_into_an_empty_database() {
    setup!(_g, st);
    let id = device_with_long_history(&st).await;
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    call(&app, "POST", "/api/password", Some(&c), Some(json!({"old_password": "admin", "new_password": "s3cret-pass"}))).await;
    call(&app, "POST", &format!("/api/devices/{id}/wake-schedules"), Some(&c), Some(json!({"time": "07:30", "days": [1, 2]}))).await;
    let (s, h, zipb) = get_bytes(&app, "/api/backup.zip", &c).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h[header::CONTENT_TYPE], "application/zip");
    assert!(h[header::CONTENT_DISPOSITION].to_str().unwrap().contains(".zip"));
    let count = |db: PgPool, q: &'static str| async move { sqlx::query_scalar::<_, i64>(q).fetch_one(&db).await.unwrap() };
    let before = [
        count(st.db.clone(), "SELECT count(*) FROM presence").await,
        count(st.db.clone(), "SELECT count(*) FROM ping_results").await,
        count(st.db.clone(), "SELECT count(*) FROM ip_history").await,
        count(st.db.clone(), "SELECT count(*) FROM scans").await,
    ];

    // disaster: database and log are gone
    sqlx::raw_sql("DROP SCHEMA public CASCADE; CREATE SCHEMA public;").execute(&st.db).await.unwrap();
    init_db(&st.db).await.unwrap();
    std::fs::write(st.log.path(), "").unwrap();
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap(); // fresh default account
    let (s, r) = post_zip(&app, "/api/restore", &c, zipb.clone()).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["devices_new"], 1);
    assert_eq!(r["wake_schedules"], 1);
    assert_eq!(r["history"]["users"], 1);
    let after = [
        count(st.db.clone(), "SELECT count(*) FROM presence").await,
        count(st.db.clone(), "SELECT count(*) FROM ping_results").await,
        count(st.db.clone(), "SELECT count(*) FROM ip_history").await,
        count(st.db.clone(), "SELECT count(*) FROM scans").await,
    ];
    assert_eq!(before, after, "all history back");
    assert!(login(&app, "admin", "admin").await.is_none(), "the backed-up password is back");
    let c = login(&app, "admin", "s3cret-pass").await.unwrap();
    let (_, d, _) = call(&app, "GET", "/api/devices?period=all", Some(&c), None).await;
    let dev = &d["devices"][0];
    assert_eq!((dev["alias"].as_str(), dev["note"].as_str(), dev["approved"].as_bool()), (Some("Laptop"), Some("desk"), Some(true)));
    assert!((dev["connected_secs"].as_f64().unwrap() - 3.0 * 1800.0).abs() < 2.0, "connected time from the restored sessions: {}", dev["connected_secs"]);
    let first: DateTime<Utc> = serde_json::from_value(dev["first_seen"].clone()).unwrap();
    assert!(first < Utc::now() - ChDuration::days(39), "first seen follows the restored history");
    assert!(std::fs::read_to_string(st.log.path()).unwrap().contains("line for the backup"), "event log merged");

    // restoring again adds nothing
    let (_, r) = post_zip(&app, "/api/restore", &c, zipb).await;
    for k in ["presence", "ping_results", "ip_history", "scans", "events"] {
        assert_eq!(r["history"][k], 0, "{k}");
    }
}

#[tokio::test]
async fn archive_restore_keeps_newer_data_and_skips_overlaps() {
    setup!(_g, st);
    let id = device_with_long_history(&st).await;
    let zipb = archive::build_archive(&st, 0).await.unwrap();
    // since the backup: the old session was extended (overlaps the backed-up one), a new ping
    sqlx::query("UPDATE presence SET end_ts = end_ts + interval '1 hour' WHERE device_id=$1").bind(id).execute(&st.db).await.unwrap();
    sqlx::query("DELETE FROM ping_results WHERE rtt_ms IS NULL").execute(&st.db).await.unwrap();
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, r) = post_zip(&app, "/api/restore", &c, zipb).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["history"]["presence"], 0, "overlapping sessions are not duplicated");
    assert_eq!(r["history"]["ping_results"], 1, "only the missing ping is added");
    let longest: f64 = sqlx::query_scalar("SELECT max(EXTRACT(EPOCH FROM end_ts - start_ts))::float8 FROM presence").fetch_one(&st.db).await.unwrap();
    assert!((longest - 5400.0).abs() < 1.0, "the newer, longer session is kept");
}

#[tokio::test]
async fn invalid_archives_are_rejected() {
    setup!(_g, st);
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let cfg = r#"{"app":"devices-monitor"}"#;
    let man = r#"{"app":"devices-monitor","format":2}"#;
    for (body, why) in [
        (b"not a zip".to_vec(), "garbage"),
        (make_zip(&[("config.json", cfg)]), "no manifest"),
        (make_zip(&[("manifest.json", r#"{"app":"other"}"#), ("config.json", cfg)]), "other app"),
        (make_zip(&[("manifest.json", r#"{"app":"devices-monitor","format":99}"#), ("config.json", cfg)]), "newer format"),
        (make_zip(&[("manifest.json", man)]), "no config"),
        (make_zip(&[("manifest.json", man), ("config.json", cfg), ("users.json", "nope")]), "broken users.json"),
    ] {
        let (s, _) = post_zip(&app, "/api/restore", &c, body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{why}");
    }
    // invalid lines are skipped and reported, the rest is restored
    let z = make_zip(&[
        ("manifest.json", man),
        ("config.json", r#"{"app":"devices-monitor","devices":[{"device_key":"mac:AA:00:00:00:03:00","ip":"192.168.1.30"}]}"#),
        ("presence.csv", "device_key,start,end\nmac:AA:00:00:00:03:00,2026-11-01T10:00:00Z,2026-11-01T11:00:00Z\nmac:AA:00:00:00:03:00,bad,2026-11-01T11:00:00Z\nmac:AA:00:00:00:03:00,2026-11-02T11:00:00Z,2026-11-02T10:00:00Z\ntoo,many,fields,here\n"),
        ("ping_results.csv", "device_key,ts,rtt_ms\nmac:AA:00:00:00:03:00,2026-11-01T10:00:00Z,-5\nnokey,2026-11-01T10:00:00Z,1\n"),
        ("users.json", r#"[{"username":"x","password_hash":"plain-text"}]"#),
    ]);
    let (s, r) = post_zip(&app, "/api/restore", &c, z).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["history"]["presence"], 1);
    assert_eq!(r["history"]["users"], 0, "a non-Argon2 hash is never stored");
    assert_eq!(r["skipped"], json!(["6 invalid history line(s)"]));
    let (s, _) = post_zip(&app, "/api/restore", "sid=invalid", make_zip(&[])).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn auto_backup_frequencies_and_nothing_is_deleted() {
    setup!(_g, st);
    device_with_long_history(&st).await;
    let d = temp_dir();
    assert_eq!(run_auto_backup(&st, nd(2026, 11, 1), &cfg("never", Some(&d), 0)).await.unwrap(), None);
    assert!(!d.exists(), "nothing created when off");

    // daily
    assert_eq!(run_auto_backup(&st, nd(2026, 11, 1), &cfg("daily", Some(&d), 0)).await.unwrap().as_deref(), Some("auto-backup-2026-11-01.zip"));
    assert_eq!(run_auto_backup(&st, nd(2026, 11, 1), &cfg("daily", Some(&d), 0)).await.unwrap(), None);
    for day in 2..=20 {
        run_auto_backup(&st, nd(2026, 11, day), &cfg("daily", Some(&d), 0)).await.unwrap();
    }
    std::fs::write(d.join("my-notes.txt"), "keep me").unwrap();
    assert_eq!(files_in(&d).len(), 21, "20 archives + foreign file: nothing is ever deleted");
    let a = unzip(&std::fs::read(d.join("auto-backup-2026-11-05.zip")).unwrap());
    assert!(a["presence.csv"].lines().count() > 1, "archives contain the history");
    let _ = std::fs::remove_dir_all(&d);

    // weekly: one per ISO week
    let w = temp_dir();
    let mut written = vec![];
    for day in (0..15).map(|i| nd(2026, 11, 30) + ChDuration::days(i)) {
        if let Some(n) = run_auto_backup(&st, day, &cfg("weekly", Some(&w), 30)).await.unwrap() {
            written.push(n);
        }
    }
    assert_eq!(written, vec!["auto-backup-2026-11-30.zip", "auto-backup-2026-12-07.zip", "auto-backup-2026-12-14.zip"]);
    let _ = std::fs::remove_dir_all(&w);

    // monthly; an old 0.13 JSON backup (no history) does not count
    let m = temp_dir();
    std::fs::create_dir_all(&m).unwrap();
    std::fs::write(m.join("auto-backup-2026-11-03.json"), "{}").unwrap();
    let mut written = vec![];
    for day in (0..70).map(|i| nd(2026, 11, 15) + ChDuration::days(i)) {
        if let Some(n) = run_auto_backup(&st, day, &cfg("monthly", Some(&m), 0)).await.unwrap() {
            written.push(n);
        }
    }
    assert_eq!(written, vec!["auto-backup-2026-11-15.zip", "auto-backup-2026-12-01.zip", "auto-backup-2027-01-01.zip"]);
    assert!(m.join("auto-backup-2026-11-03.json").exists(), "the old file is kept");
    let _ = std::fs::remove_dir_all(&m);
}

#[tokio::test]
async fn auto_backup_default_dir_and_errors() {
    setup!(_g, st);
    let mut st = st;
    st.backup_dir = temp_dir();
    assert!(run_auto_backup(&st, nd(2026, 11, 1), &cfg("daily", None, 0)).await.unwrap().is_some());
    assert_eq!(files_in(&st.backup_dir), vec!["auto-backup-2026-11-01.zip"], "no temp files left");
    let f = temp_dir();
    std::fs::write(&f, "a file").unwrap();
    assert!(run_auto_backup(&st, nd(2026, 11, 2), &cfg("daily", Some(&f), 0)).await.is_err());
    assert_eq!(run_auto_backup(&st, nd(2026, 11, 3), &cfg("hourly", None, 0)).await.unwrap(), None);
    let _ = std::fs::remove_file(f);
    let _ = std::fs::remove_dir_all(&st.backup_dir);
}

#[tokio::test]
async fn backup_settings_api() {
    setup!(_g, st);
    let mut st = st;
    st.backup_dir = temp_dir();
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();

    let (s, b, _) = call(&app, "GET", "/api/backup-settings", Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!((b["frequency"].as_str(), b["history_days"].as_i64()), (Some("weekly"), Some(0)), "weekly, whole history by default");
    assert!(b.get("keep").is_none(), "no automatic deleting");
    assert_eq!(b["dir"], st.backup_dir.display().to_string());

    let custom = temp_dir().join("bk");
    let (s, b, _) = call(&app, "PUT", "/api/backup-settings", Some(&c), Some(json!({"frequency": "daily", "dir": custom.display().to_string(), "history_days": 90}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!((b["frequency"].as_str(), b["history_days"].as_i64(), b["dir"].as_str()), (Some("daily"), Some(90), Some(custom.to_str().unwrap())));
    assert!(st.log.read(1, Some("SYSTEM"), None)[0]["msg"].as_str().unwrap().contains("history of the last 90 days"));
    let (_, b, _) = call(&app, "PUT", "/api/backup-settings", Some(&c), Some(json!({"frequency": "MONTHLY"}))).await;
    assert_eq!((b["frequency"].as_str(), b["history_days"].as_i64(), b["custom_dir"].as_str()), (Some("monthly"), Some(90), Some(custom.to_str().unwrap())));
    for bad_body in [json!({"frequency": "hourly"}), json!({"history_days": -1}), json!({"history_days": 4000}), json!({"dir": "relative/x"}), json!({"dir": "/tmp/../etc"})] {
        let (s, _, _) = call(&app, "PUT", "/api/backup-settings", Some(&c), Some(bad_body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad_body}");
    }

    // back up now -> listed, downloadable, restorable from the server
    let (s, r, _) = call(&app, "POST", "/api/backups/run", Some(&c), None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let name = r["name"].as_str().unwrap().to_string();
    assert!(name.ends_with(".zip") && r["size"].as_u64().unwrap() > 100);
    let (_, l, _) = call(&app, "GET", "/api/backups", Some(&c), None).await;
    assert_eq!((l["files"][0]["name"].as_str(), l["files"][0]["kind"].as_str()), (Some(name.as_str()), Some("archive")));
    let (s, h, body) = get_bytes(&app, &format!("/api/backups/{name}"), &c).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h[header::CONTENT_TYPE], "application/zip");
    let m: Value = serde_json::from_str(&unzip(&body)["manifest.json"]).unwrap();
    assert_eq!(m["history_days"], 90);
    let (s, r, _) = call(&app, "POST", &format!("/api/backups/{name}/restore"), Some(&c), None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert!(r["history"].is_object());
    let (s, _, _) = call(&app, "POST", "/api/backups/auto-backup-2000-01-01.zip/restore", Some(&c), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call(&app, "POST", "/api/backups/other.zip/restore", Some(&c), None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // explicit period for the download
    let (_, _, z) = get_bytes(&app, "/api/backup.zip?days=7", &c).await;
    assert_eq!(serde_json::from_str::<Value>(&unzip(&z)["manifest.json"]).unwrap()["history_days"], 7);
    let (s, _, _) = get_bytes(&app, "/api/backup.zip?days=-3", &c).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // "" = default directory again
    let (_, b, _) = call(&app, "PUT", "/api/backup-settings", Some(&c), Some(json!({"dir": ""}))).await;
    assert!(b["custom_dir"].is_null());
    let (_, l, _) = call(&app, "GET", "/api/backups", Some(&c), None).await;
    assert_eq!(l["files"], json!([]), "the list follows the current directory");

    for (m, u) in [("GET", "/api/backup-settings"), ("PUT", "/api/backup-settings"), ("POST", "/api/backups/run"), ("GET", "/api/backups"),
                   ("GET", "/api/fs/dirs"), ("GET", "/api/backup.zip"), ("POST", "/api/backups/x/restore")] {
        let (s, _, _) = call(&app, m, u, None, Some(json!({}))).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{m} {u}");
    }
    let _ = std::fs::remove_dir_all(custom.parent().unwrap());
    let _ = std::fs::remove_dir_all(&st.backup_dir);
}

#[tokio::test]
async fn backup_download_rejects_bad_names() {
    setup!(_g, st);
    let mut st = st;
    st.backup_dir = temp_dir();
    run_auto_backup(&st, nd(2026, 11, 2), &cfg("daily", None, 0)).await.unwrap();
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, _, _) = get_bytes(&app, "/api/backups/auto-backup-2026-11-02.zip", &c).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = get_raw(&app, "/api/backups/auto-backup-2026-10-01.zip", Some(&c)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    for bad in ["..%2F..%2Fetc%2Fpasswd", "other.zip", "auto-backup-..%2Fx.zip"] {
        let (s, _, _) = get_raw(&app, &format!("/api/backups/{bad}"), Some(&c)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    let _ = std::fs::remove_dir_all(&st.backup_dir);
}

#[tokio::test]
async fn directory_picker() {
    setup!(_g, st);
    let root = temp_dir();
    for d in ["b-dir", "A-dir", ".hidden", "c-dir/sub"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    std::fs::write(root.join("file.txt"), "x").unwrap();
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let q = |p: &std::path::Path| format!("/api/fs/dirs?path={}", p.display().to_string().replace('/', "%2F"));
    let (s, r, _) = call(&app, "GET", &q(&root), Some(&c), None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["dirs"], json!(["A-dir", "b-dir", "c-dir"]), "only directories, sorted, no hidden ones");
    assert_eq!(r["writable"], true);
    assert_eq!(r["parent"], root.parent().unwrap().display().to_string());
    let (_, r, _) = call(&app, "GET", &q(&root.join("c-dir/new/deeper")), Some(&c), None).await;
    assert_eq!(r["path"], root.join("c-dir").canonicalize().unwrap().display().to_string());
    assert_eq!(r["dirs"], json!(["sub"]));
    let (_, r, _) = call(&app, "GET", "/api/fs/dirs?path=%2F", Some(&c), None).await;
    assert!(r["parent"].is_null());
    let (s, _, _) = call(&app, "GET", "/api/fs/dirs?path=relative", Some(&c), None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn backup_restore_carries_backup_settings_but_not_dir() {
    setup!(_g, st);
    let mut st = st;
    st.backup_dir = temp_dir();
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let custom = temp_dir();
    call(&app, "PUT", "/api/backup-settings", Some(&c), Some(json!({"frequency": "monthly", "history_days": 30, "dir": custom.display().to_string()}))).await;
    let (_, bk, _) = call(&app, "GET", "/api/backup", Some(&c), None).await;
    assert_eq!(bk["backup"], json!({"frequency": "monthly", "history_days": 30}), "no directory in the file");
    call(&app, "PUT", "/api/backup-settings", Some(&c), Some(json!({"frequency": "never", "history_days": 0, "dir": ""}))).await;
    let (s, r, _) = call(&app, "POST", "/api/restore", Some(&c), Some(bk)).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let (_, b, _) = call(&app, "GET", "/api/backup-settings", Some(&c), None).await;
    assert_eq!((b["frequency"].as_str(), b["history_days"].as_i64()), (Some("monthly"), Some(30)));
    assert!(b["custom_dir"].is_null(), "directory of this server is kept");

    // 0.13 / 0.14 backups: backup_keep 0 = off, other "keep" values are simply ignored
    let (s, r, _) = call(&app, "POST", "/api/restore", Some(&c), Some(json!({"app": "devices-monitor", "settings": {"backup_keep": 0}}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r["skipped"], json!([]));
    let (_, b, _) = call(&app, "GET", "/api/backup-settings", Some(&c), None).await;
    assert_eq!(b["frequency"], "never");
    let (_, r, _) = call(&app, "POST", "/api/restore", Some(&c), Some(json!({"app": "devices-monitor", "backup": {"frequency": "daily", "keep": 4}}))).await;
    assert_eq!(r["skipped"], json!([]));
    let bad = json!({"app": "devices-monitor", "backup": {"frequency": "hourly", "history_days": -5}});
    let (_, r, _) = call(&app, "POST", "/api/restore", Some(&c), Some(bad)).await;
    assert_eq!(r["skipped"], json!(["backup frequency hourly", "backup history period"]));
    let _ = std::fs::remove_dir_all(&custom);
    let _ = std::fs::remove_dir_all(&st.backup_dir);
}

#[tokio::test]
async fn legacy_backup_keep_zero_means_never() {
    setup!(_g, st);
    sqlx::query("INSERT INTO settings(key,value) VALUES('backup_keep','0')").execute(&st.db).await.unwrap();
    assert_eq!(load_backup_cfg(&st.db).await.frequency, "never");
    sqlx::query("UPDATE settings SET value='5' WHERE key='backup_keep'").execute(&st.db).await.unwrap();
    assert_eq!(load_backup_cfg(&st.db).await.frequency, "weekly");
}

// ======================= v0.14: fixes from the code review =======================

async fn call_h(app: &Router, method: &str, uri: &str, cookie: &str, headers: &[(&str, &str)], body: &str) -> StatusCode {
    let mut b = HttpRequest::builder().method(method).uri(uri).header(header::COOKIE, cookie);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    app.clone().oneshot(b.body(Body::from(body.to_string())).unwrap()).await.unwrap().status()
}

#[tokio::test]
async fn saving_other_flags_keeps_ping_down_state() {
    setup!(_g, st);
    scan_at(&st, &[host("192.168.1.120", Some("AA:00:00:00:01:20"))], Utc::now()).await;
    let id = dev_id_by_mac(&st, "AA:00:00:00:01:20").await;
    sqlx::query("UPDATE devices SET ping=TRUE, ping_down=TRUE, ping_fail=5 WHERE id=$1").bind(id).execute(&st.db).await.unwrap();
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    // the dialog sends all flags when "approved" is ticked
    call(&app, "PUT", &format!("/api/devices/{id}"), Some(&c), Some(json!({"watch": false, "ping": true, "approved": true}))).await;
    let (down, fail): (bool, i32) = sqlx::query_as("SELECT ping_down, ping_fail FROM devices WHERE id=$1").bind(id).fetch_one(&st.db).await.unwrap();
    assert_eq!((down, fail), (true, 5), "unchanged ping flag does not reset the state");
    // switching ping off and on really resets it
    call(&app, "PUT", &format!("/api/devices/{id}"), Some(&c), Some(json!({"ping": false}))).await;
    let (down, fail): (bool, i32) = sqlx::query_as("SELECT ping_down, ping_fail FROM devices WHERE id=$1").bind(id).fetch_one(&st.db).await.unwrap();
    assert_eq!((down, fail), (false, 0));
}

#[tokio::test]
async fn cross_site_requests_are_blocked() {
    setup!(_g, st);
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let body = r#"{"app":"devices-monitor"}"#;
    let json_ct = ("content-type", "application/json");
    // form post from another site (text/plain, no preflight)
    assert_eq!(call_h(&app, "POST", "/api/restore", &c, &[("content-type", "text/plain"), ("sec-fetch-site", "cross-site")], body).await, StatusCode::FORBIDDEN);
    assert_eq!(call_h(&app, "POST", "/api/scan", &c, &[("sec-fetch-site", "same-site")], "").await, StatusCode::FORBIDDEN, "other port / subdomain");
    assert_eq!(call_h(&app, "POST", "/api/scan", &c, &[("origin", "http://evil.example"), ("host", "nas:8011")], "").await, StatusCode::FORBIDDEN);
    // restore without JSON content type (old browsers without Sec-Fetch-*)
    assert_eq!(call_h(&app, "POST", "/api/restore", &c, &[("content-type", "text/plain")], body).await, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    // own page and scripts are fine
    assert_eq!(call_h(&app, "POST", "/api/restore", &c, &[json_ct, ("sec-fetch-site", "same-origin")], body).await, StatusCode::OK);
    assert_eq!(call_h(&app, "POST", "/api/scan", &c, &[("origin", "http://nas:8011"), ("host", "nas:8011")], "").await, StatusCode::OK);
    assert_eq!(call_h(&app, "POST", "/api/scan", &c, &[], "").await, StatusCode::OK, "curl");
    // reading is always allowed
    assert_eq!(call_h(&app, "GET", "/api/me", &c, &[("sec-fetch-site", "cross-site")], "").await, StatusCode::OK);
}

#[tokio::test]
async fn one_mac_on_two_ips_in_one_scan_is_not_an_ip_change() {
    setup!(_g, st);
    let mac = Some("AA:00:00:00:01:30");
    let t = Utc::now() - ChDuration::minutes(5);
    for i in 0..3 {
        scan_at(&st, &[host("192.168.1.130", mac), host("192.168.1.131", mac)], t + ChDuration::minutes(i)).await;
    }
    assert!(st.log.read(10, Some("IP_CHANGE"), None).is_empty());
    let id = dev_id_by_mac(&st, "AA:00:00:00:01:30").await;
    let (ip, n): (String, i64) = sqlx::query_as("SELECT d.ip, (SELECT count(*) FROM ip_history WHERE device_id=d.id) FROM devices d WHERE id=$1").bind(id).fetch_one(&st.db).await.unwrap();
    assert_eq!((ip.as_str(), n), ("192.168.1.130", 1));
    let sess: i64 = sqlx::query_scalar("SELECT count(*) FROM presence WHERE device_id=$1").bind(id).fetch_one(&st.db).await.unwrap();
    assert_eq!(sess, 1);
}

#[tokio::test]
async fn grace_includes_scan_round_duration() {
    setup!(_g, st);
    assert_eq!(grace_secs(&st.db).await, 60 * 3 + 15);
    // two networks, the last scan of each took 20 s and 9.5 s (an older, longer one does not count)
    sqlx::query("INSERT INTO networks(name,cidr) VALUES('B','10.1.0.0/24')").execute(&st.db).await.unwrap();
    let ids: Vec<i32> = sqlx::query_scalar("SELECT id FROM networks ORDER BY id").fetch_all(&st.db).await.unwrap();
    for (net, ago, ms) in [(ids[0], 120, 90_000), (ids[0], 10, 20_000), (ids[1], 5, 9_500), (ids[1], 7200, 500_000)] {
        sqlx::query("INSERT INTO scans(network_id, ts, online_count, duration_ms) VALUES($1, now() - make_interval(secs => $2), 1, $3)")
            .bind(net).bind(ago as f64).bind(ms).execute(&st.db).await.unwrap();
    }
    let s = load_settings(&st.db).await;
    assert_eq!(s.round_secs, 30, "20 s + 9.5 s rounded up");
    assert_eq!(s.grace(), (60 + 30) * 3 + 15);
}

#[tokio::test]
async fn settings_without_ping_fields_keep_ping_values() {
    setup!(_g, st);
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    call(&app, "PUT", "/api/settings", Some(&c), Some(json!({"scan_interval": 60, "offline_after_misses": 3, "retention_days": 365, "ping_interval": 120, "ping_fail_threshold": 9}))).await;
    call(&app, "PUT", "/api/settings", Some(&c), Some(json!({"scan_interval": 90, "offline_after_misses": 3, "retention_days": 365}))).await;
    let (_, s, _) = call(&app, "GET", "/api/settings", Some(&c), None).await;
    assert_eq!((s["scan_interval"].as_i64(), s["ping_interval"].as_i64(), s["ping_fail_threshold"].as_i64()), (Some(90), Some(120), Some(9)));
}

#[tokio::test]
async fn restore_normalises_network_sets_watch_state_and_checks_ip() {
    setup!(_g, st);
    scan_at(&st, &[host("192.168.1.140", Some("AA:00:00:00:01:40"))], Utc::now()).await;
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let b = json!({"app": "devices-monitor",
        "networks": [{"name": "Lab", "cidr": "10.7.0.5/24"}],
        "devices": [
            {"device_key": "mac:AA:00:00:00:01:40", "ip": "192.168.1.140", "watch": true},
            {"device_key": "mac:AA:00:00:00:01:41", "ip": "10.7.0.9", "network_cidr": "10.7.0.5/24"},
            {"device_key": "mac:AA:00:00:00:01:42", "ip": "not-an-ip"}]});
    let (s, r, _) = call(&app, "POST", "/api/restore", Some(&c), Some(b)).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["skipped"], json!(["device mac:AA:00:00:00:01:42"]));
    let net: Option<String> = sqlx::query_scalar("SELECT n.cidr FROM devices d JOIN networks n ON n.id=d.network_id WHERE d.device_key='mac:AA:00:00:00:01:41'").fetch_optional(&st.db).await.unwrap();
    assert_eq!(net.as_deref(), Some("10.7.0.0/24"), "device assigned to the normalised network");
    let state: Option<bool> = sqlx::query_scalar("SELECT state_online FROM devices WHERE mac='AA:00:00:00:01:40'").fetch_one(&st.db).await.unwrap();
    assert_eq!(state, Some(true), "watched + online now -> no spurious ONLINE event on the next scan");
    scan_at(&st, &[host("192.168.1.140", Some("AA:00:00:00:01:40"))], Utc::now()).await;
    assert!(st.log.read(10, Some("ONLINE"), None).is_empty());
}

#[tokio::test]
async fn re_enabling_a_weekly_wake_does_not_fire_a_missed_run() {
    setup!(_g, st);
    scan_at(&st, &[host("192.168.1.150", Some("AA:BB:CC:DD:EE:50"))], Utc::now()).await;
    let a = dev_id_by_mac(&st, "AA:BB:CC:DD:EE:50").await;
    let now = Utc::now();
    let t = (now - ChDuration::minutes(3)).with_timezone(&chrono::Local).format("%H:%M").to_string();
    let wid: i32 = sqlx::query_scalar("INSERT INTO wake_schedules(device_id, time_of_day, days, enabled, created_at) VALUES($1,$2,127,FALSE, now() - interval '30 days') RETURNING id")
        .bind(a).bind(t).fetch_one(&st.db).await.unwrap();
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, _, _) = call(&app, "PUT", &format!("/api/wake-schedules/{wid}"), Some(&c), Some(json!({"enabled": true}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(run_due_wakes(&st, &Utc::now().with_timezone(&chrono::Local)).await.unwrap(), 0, "the run 3 min ago was while it was off");
    // enabling an already enabled schedule does not move its start
    let before: DateTime<Utc> = sqlx::query_scalar("SELECT created_at FROM wake_schedules WHERE id=$1").bind(wid).fetch_one(&st.db).await.unwrap();
    call(&app, "PUT", &format!("/api/wake-schedules/{wid}"), Some(&c), Some(json!({"enabled": true}))).await;
    let after: DateTime<Utc> = sqlx::query_scalar("SELECT created_at FROM wake_schedules WHERE id=$1").bind(wid).fetch_one(&st.db).await.unwrap();
    assert_eq!(before, after);
}

// ======================= v0.16: LLDP / CDP network devices =======================

fn lldp_tlv(t: u8, v: &[u8]) -> Vec<u8> {
    let h = ((t as u16) << 9) | v.len() as u16;
    let mut o = h.to_be_bytes().to_vec();
    o.extend_from_slice(v);
    o
}

/// LLDP frame of a switch: chassis MAC, port gi0/3, TTL 120, name, description, caps bridge+router (bridge enabled), mgmt IPv4
fn lldp_frame(vlan: bool) -> Vec<u8> {
    let mut f = vec![0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e, 0x50, 0xC7, 0xBF, 0x11, 0x22, 0x33];
    if vlan {
        f.extend_from_slice(&[0x81, 0x00, 0x00, 0x0a]);
    }
    f.extend_from_slice(&[0x88, 0xcc]);
    f.extend(lldp_tlv(1, &[4, 0x50, 0xC7, 0xBF, 0x11, 0x22, 0x30]));
    f.extend(lldp_tlv(2, &[5, b'g', b'i', b'0', b'/', b'3']));
    f.extend(lldp_tlv(3, &[0, 120]));
    f.extend(lldp_tlv(4, b"Uplink to server"));
    f.extend(lldp_tlv(5, b"SW-Office"));
    f.extend(lldp_tlv(6, b"JetStream 8-Port Gigabit\nv2.0"));
    f.extend(lldp_tlv(7, &[0x00, 0x14, 0x00, 0x04]));
    f.extend(lldp_tlv(8, &[5, 1, 192, 168, 1, 2, 2, 0, 0, 0, 1, 0]));
    f.extend(lldp_tlv(0, &[]));
    f
}

fn cdp_frame() -> Vec<u8> {
    let tlv = |t: u16, v: &[u8]| { let mut o = t.to_be_bytes().to_vec(); o.extend(((v.len() + 4) as u16).to_be_bytes()); o.extend_from_slice(v); o };
    let mut body = vec![0x02, 180, 0x00, 0x00];
    body.extend(tlv(0x0001, b"core-sw.example"));
    // addresses: 1 entry, NLPID IPv4 (0xcc), 10.0.0.5
    body.extend(tlv(0x0002, &[0, 0, 0, 1, 1, 1, 0xcc, 0, 4, 10, 0, 0, 5]));
    body.extend(tlv(0x0003, b"GigabitEthernet1/0/24"));
    body.extend(tlv(0x0004, &[0, 0, 0, 0x29]));
    body.extend(tlv(0x0005, b"Cisco IOS Software, C2960X\nmore lines"));
    body.extend(tlv(0x0006, b"cisco WS-C2960X-24TS-L"));
    let mut f = vec![0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc, 0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E];
    f.extend(((body.len() + 8) as u16).to_be_bytes());
    f.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00]);
    f.extend(body);
    f
}

#[test]
fn lldp_frame_is_parsed() {
    for vlan in [false, true] {
        let n = parse_lldp(&lldp_frame(vlan)).expect("parsed");
        assert_eq!(n.protocol, "LLDP");
        assert_eq!(n.chassis_id, "50:C7:BF:11:22:30");
        assert_eq!(n.src_mac, "50:C7:BF:11:22:33");
        assert_eq!(n.port_id.as_deref(), Some("gi0/3"));
        assert_eq!(n.port_desc.as_deref(), Some("Uplink to server"));
        assert_eq!(n.name.as_deref(), Some("SW-Office"));
        assert_eq!(n.description.as_deref(), Some("JetStream 8-Port Gigabitv2.0"), "control characters removed");
        assert_eq!(n.capabilities, vec!["switch"], "enabled capabilities win over system capabilities");
        assert_eq!(n.mgmt_ip.as_deref(), Some("192.168.1.2"));
        assert_eq!(n.ttl, 120);
    }
}

#[test]
fn lldp_garbage_is_ignored() {
    let f = lldp_frame(false);
    assert!(parse_lldp(&f[..20]).is_none(), "truncated");
    assert!(parse_lldp(&f[..10]).is_none(), "shorter than a header");
    let mut ip = f.clone();
    ip[12] = 0x08;
    ip[13] = 0x00;
    assert!(parse_lldp(&ip).is_none(), "IPv4 frame");
    // no chassis TLV
    let mut nochassis = f[..14].to_vec();
    nochassis.extend(lldp_tlv(5, b"x"));
    nochassis.extend(lldp_tlv(0, &[]));
    assert!(parse_lldp(&nochassis).is_none());
    // TLV longer than the frame
    let mut bad = f[..14].to_vec();
    bad.extend_from_slice(&[0x02, 0x50, 4]);
    assert!(parse_lldp(&bad).is_none());
    assert!(parse_cdp(&f).is_none(), "LLDP is not CDP");
    // system capabilities only (nothing enabled): AP + router
    let mut caps = f[..14].to_vec();
    caps.extend(lldp_tlv(1, &[7, b'a', b'p', b'1']));
    caps.extend(lldp_tlv(7, &[0x00, 0x18, 0x00, 0x00]));
    let n = parse_lldp(&caps).unwrap();
    assert_eq!((n.chassis_id.as_str(), n.capabilities.clone()), ("ap1", vec!["access point".to_string(), "router".to_string()]));
}

#[test]
fn cdp_frame_is_parsed() {
    let n = parse_cdp(&cdp_frame()).expect("parsed");
    assert_eq!(n.protocol, "CDP");
    assert_eq!(n.chassis_id, "core-sw.example");
    assert_eq!(n.name.as_deref(), Some("core-sw.example"));
    assert_eq!(n.src_mac, "00:1A:2B:3C:4D:5E");
    assert_eq!(n.mgmt_ip.as_deref(), Some("10.0.0.5"));
    assert_eq!(n.port_id.as_deref(), Some("GigabitEthernet1/0/24"));
    assert_eq!(n.capabilities, vec!["router", "switch"]);
    assert_eq!(n.description.as_deref(), Some("cisco WS-C2960X-24TS-L – Cisco IOS Software, C2960X"));
    assert_eq!(n.ttl, 180);
    let mut f = cdp_frame();
    f[20] = 0x20;
    f[21] = 0x04;
    assert!(parse_cdp(&f).is_none(), "other SNAP protocol (e.g. VTP)");
    assert!(parse_cdp(&cdp_frame()[..24]).is_none());
    assert!(parse_lldp(&cdp_frame()).is_none());
}

#[tokio::test]
async fn neighbors_are_stored_listed_and_linked_to_devices() {
    setup!(_g, st);
    let n = parse_lldp(&lldp_frame(false)).unwrap();
    let now = Utc::now();
    assert!(store_neighbor(&st.db, &st.log, &n, "eno1", now).await.unwrap(), "first time");
    assert!(!store_neighbor(&st.db, &st.log, &n, "eno1", now + ChDuration::seconds(30)).await.unwrap());
    let ev = st.log.read(10, Some("NEIGHBOR"), None);
    assert_eq!(ev.len(), 1, "logged once");
    let m = ev[0]["msg"].as_str().unwrap();
    assert!(m.contains("via LLDP: SW-Office (switch, IP 192.168.1.2, MAC 50:C7:BF:11:22:33)") && m.contains("its port gi0/3"), "{m}");
    // an old, expired CDP neighbor
    let c = parse_cdp(&cdp_frame()).unwrap();
    store_neighbor(&st.db, &st.log, &c, "eno1", now - ChDuration::hours(2)).await.unwrap();

    // the switch's management IP is also found by the scan
    scan_at(&st, &[host("192.168.1.2", Some("50:C7:BF:11:22:33")), host("192.168.1.3", Some("AA:00:00:00:04:00"))], now).await;
    let sw = dev_id_by_mac(&st, "50:C7:BF:11:22:33").await;
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, r, _) = call(&app, "GET", "/api/neighbors", Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r["listening"], false, "no listener in tests");
    assert_eq!(r["status"], "not started");
    let list = r["neighbors"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!((list[0]["name"].as_str(), list[0]["active"].as_bool(), list[0]["device_id"].as_i64()), (Some("SW-Office"), Some(true), Some(sw as i64)));
    assert_eq!(list[0]["interface"], "eno1");
    assert_eq!((list[1]["protocol"].as_str(), list[1]["active"].as_bool()), (Some("CDP"), Some(false)), "expired after its TTL");
    assert!(list[1]["device_id"].is_null());
    let (_, d, _) = call(&app, "GET", "/api/devices?period=all", Some(&c), None).await;
    let caps = |id: i32| d["devices"].as_array().unwrap().iter().find(|x| x["id"] == id).unwrap()["net_caps"].clone();
    assert_eq!(caps(sw), json!(["switch"]));
    assert_eq!(caps(dev_id_by_mac(&st, "AA:00:00:00:04:00").await), json!([]));
    let (s, _, _) = call(&app, "GET", "/api/neighbors", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn lldp_timeout_setting() {
    setup!(_g, st);
    let now = Utc::now();
    store_neighbor(&st.db, &st.log, &parse_lldp(&lldp_frame(false)).unwrap(), "eno1", now - ChDuration::seconds(90)).await.unwrap();
    store_neighbor(&st.db, &st.log, &parse_cdp(&cdp_frame()).unwrap(), "eno1", now - ChDuration::minutes(30)).await.unwrap();
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (_, s0, _) = call(&app, "GET", "/api/settings", Some(&c), None).await;
    assert_eq!(s0["lldp_timeout"], 120, "default");
    let active = |r: &Value| r["neighbors"].as_array().unwrap().iter().filter(|n| n["active"] == true).count();
    let (_, r, _) = call(&app, "GET", "/api/neighbors", Some(&c), None).await;
    assert_eq!((active(&r), r["timeout"].as_i64()), (1, Some(120)), "heard 90 s ago = active, 30 min ago = not");

    let base = json!({"scan_interval": 60, "offline_after_misses": 3, "retention_days": 365});
    for (v, ok) in [(-1, false), (0, true), (29, false), (30, true), (86400, true), (86401, false)] {
        let mut b = base.clone();
        b["lldp_timeout"] = json!(v);
        let (s, _, _) = call(&app, "PUT", "/api/settings", Some(&c), Some(b)).await;
        assert_eq!(s == StatusCode::OK, ok, "value {v}");
    }
    let mut b = base.clone();
    b["lldp_timeout"] = json!(3600);
    call(&app, "PUT", "/api/settings", Some(&c), Some(b)).await;
    let (_, r, _) = call(&app, "GET", "/api/neighbors", Some(&c), None).await;
    assert_eq!(active(&r), 2, "longer timeout: both active");
    // a client without the field keeps the value
    call(&app, "PUT", "/api/settings", Some(&c), Some(base.clone())).await;
    let (_, s1, _) = call(&app, "GET", "/api/settings", Some(&c), None).await;
    assert_eq!(s1["lldp_timeout"], 3600);
    // 0 = not listening
    let mut b = base;
    b["lldp_timeout"] = json!(0);
    call(&app, "PUT", "/api/settings", Some(&c), Some(b)).await;
    let (_, r, _) = call(&app, "GET", "/api/neighbors", Some(&c), None).await;
    assert_eq!((r["listening"].as_bool(), r["status"].as_str()), (Some(false), Some("switched off in Settings")));
    // part of the backup
    let (_, bk, _) = call(&app, "GET", "/api/backup", Some(&c), None).await;
    assert_eq!(bk["settings"]["lldp_timeout"], 0);
}

// ======================= v0.17: internet monitoring, open ports, router MAC =======================

#[test]
fn default_gateway_from_proc_route() {
    let route = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                 eno1\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n\
                 eno1\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n";
    assert_eq!(parse_default_gateway(route).as_deref(), Some("192.168.1.1"));
    assert_eq!(parse_default_gateway("Iface\tDestination\tGateway\tFlags\neno1\t0001A8C0\t00000000\t0001\n"), None, "no default route");
    assert_eq!(parse_default_gateway("Iface\tDestination\tGateway\tFlags\nwg0\t00000000\t00000000\t0001\n"), None, "default route without gateway");
    assert_eq!(parse_default_gateway(""), None);
}

fn targets(a: Option<f64>, b: Option<f64>) -> Vec<(String, Option<f64>)> {
    vec![("1.1.1.1".into(), a), ("8.8.8.8".into(), b)]
}

fn ok_check() -> InetCheck {
    InetCheck { gateway_ms: Some(0.8), targets: targets(Some(9.5), Some(11.0)), dns_ms: Some(4.0) }
}

#[tokio::test]
async fn internet_outage_needs_two_failures_and_is_closed() {
    setup!(_g, st);
    let t0 = Utc::now() - ChDuration::minutes(30);
    let at = |m: i64| t0 + ChDuration::minutes(m);
    let isp_down = InetCheck { targets: targets(None, None), dns_ms: None, ..ok_check() };
    record_internet(&st.db, &st.log, &ok_check(), at(0)).await.unwrap();
    record_internet(&st.db, &st.log, &isp_down, at(1)).await.unwrap();
    record_internet(&st.db, &st.log, &ok_check(), at(2)).await.unwrap();
    assert!(st.log.read(10, Some("INTERNET"), None).is_empty(), "a single failed check is not an outage");
    // one answer of two targets is enough
    record_internet(&st.db, &st.log, &InetCheck { targets: targets(None, Some(12.0)), ..ok_check() }, at(3)).await.unwrap();
    record_internet(&st.db, &st.log, &InetCheck { targets: targets(Some(9.0), None), ..ok_check() }, at(4)).await.unwrap();
    assert!(st.log.read(10, Some("INTERNET"), None).is_empty());

    for m in 5..=8 {
        record_internet(&st.db, &st.log, &isp_down, at(m)).await.unwrap();
    }
    let ev = st.log.read(10, Some("INTERNET"), None);
    assert_eq!(ev.len(), 1, "opened once: {ev:?}");
    assert!(ev[0]["msg"].as_str().unwrap().starts_with("Internet down since") && ev[0]["msg"].as_str().unwrap().contains("internet provider"));
    let start: DateTime<Utc> = sqlx::query_scalar("SELECT start_ts FROM internet_outages WHERE end_ts IS NULL").fetch_one(&st.db).await.unwrap();
    assert_eq!(start.timestamp(), at(5).timestamp(), "the outage starts at the first failed check");
    record_internet(&st.db, &st.log, &ok_check(), at(10)).await.unwrap();
    let ev = st.log.read(1, Some("INTERNET"), None);
    assert!(ev[0]["msg"].as_str().unwrap().starts_with("Internet is back after 5 min 0 s"), "{ev:?}");
    let open: i64 = sqlx::query_scalar("SELECT count(*) FROM internet_outages WHERE end_ts IS NULL").fetch_one(&st.db).await.unwrap();
    assert_eq!(open, 0);

    // router down -> cause = router
    let lan_down = InetCheck::default();
    record_internet(&st.db, &st.log, &lan_down, at(11)).await.unwrap();
    record_internet(&st.db, &st.log, &lan_down, at(12)).await.unwrap();
    let cause: String = sqlx::query_scalar("SELECT cause FROM internet_outages WHERE end_ts IS NULL").fetch_one(&st.db).await.unwrap();
    assert_eq!(cause, "the router does not respond");
    record_internet(&st.db, &st.log, &ok_check(), at(13)).await.unwrap();

    // DNS only
    let no_dns = InetCheck { dns_ms: None, ..ok_check() };
    record_internet(&st.db, &st.log, &no_dns, at(14)).await.unwrap();
    record_internet(&st.db, &st.log, &no_dns, at(15)).await.unwrap();
    let (kind, cause): (String, String) = sqlx::query_as("SELECT kind, cause FROM internet_outages WHERE end_ts IS NULL").fetch_one(&st.db).await.unwrap();
    assert_eq!((kind.as_str(), cause.contains("DNS")), ("dns", true));
    record_internet(&st.db, &st.log, &ok_check(), at(16)).await.unwrap();
    assert!(st.log.read(1, Some("INTERNET"), None)[0]["msg"].as_str().unwrap().starts_with("DNS works again"));
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM internet_outages").fetch_one(&st.db).await.unwrap();
    assert_eq!(n, 3);
}

#[tokio::test]
async fn internet_api() {
    setup!(_g, st);
    let now = Utc::now();
    for i in 0..60 {
        let c = if i % 10 == 0 { InetCheck { targets: targets(None, None), ..ok_check() } } else { ok_check() };
        record_internet(&st.db, &st.log, &c, now - ChDuration::minutes(60 - i)).await.unwrap();
    }
    sqlx::query("INSERT INTO settings(key,value) VALUES('gateway_ip','192.168.1.1'),('gateway_mac','50:C7:BF:00:00:01')").execute(&st.db).await.unwrap();
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, r, _) = call(&app, "GET", "/api/internet", Some(&c), None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!((r["enabled"].as_bool(), r["interval"].as_i64()), (Some(true), Some(60)));
    assert_eq!(r["uptime"]["24h"]["checks"], 60);
    assert!((r["uptime"]["24h"]["percent"].as_f64().unwrap() - 90.0).abs() < 0.01);
    assert_eq!(r["last"]["internet_ok"], true);
    assert_eq!(r["gateway"]["mac"], "50:C7:BF:00:00:01");
    assert_eq!(r["outages"], json!([]), "single failures are no outages");
    assert_eq!(r["down"], false);
    let series = r["series"].as_array().unwrap();
    assert!(series.len() >= 6 && series.len() <= 145, "{}", series.len());
    assert_eq!(r["bucket_secs"], 600);
    let (_, r, _) = call(&app, "GET", "/api/internet?hours=720", Some(&c), None).await;
    assert_eq!(r["bucket_secs"], 18000);
    // switched off
    call(&app, "PUT", "/api/internet-settings", Some(&c), Some(json!({"enabled": false}))).await;
    let (_, r, _) = call(&app, "GET", "/api/internet", Some(&c), None).await;
    assert_eq!(r["enabled"], false);
    let (s, _, _) = call(&app, "GET", "/api/internet", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn internet_and_port_scan_settings() {
    setup!(_g, st);
    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (_, s0, _) = call(&app, "GET", "/api/settings", Some(&c), None).await;
    assert_eq!(s0["port_scan_hours"].as_i64(), Some(24), "default");
    let base = json!({"scan_interval": 60, "offline_after_misses": 3, "retention_days": 365});
    for (k, v, ok) in [                       ("port_scan_hours", 0, true), ("port_scan_hours", 1, true), ("port_scan_hours", 720, true), ("port_scan_hours", 721, false), ("port_scan_hours", -1, false)] {
        let mut b = base.clone();
        b[k] = json!(v);
        let (s, _, _) = call(&app, "PUT", "/api/settings", Some(&c), Some(b)).await;
        assert_eq!(s == StatusCode::OK, ok, "{k}={v}");
    }
    call(&app, "PUT", "/api/settings", Some(&c), Some(base)).await;
    let (_, s1, _) = call(&app, "GET", "/api/settings", Some(&c), None).await;
    assert_eq!(s1["port_scan_hours"].as_i64(), Some(720), "kept when not sent");
}

const PORTS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -Pn -sS --top-ports 100 -oX - 192.168.1.64">
<host><status state="up"/><address addr="192.168.1.64" addrtype="ipv4"/><address addr="AA:BB:CC:00:00:64" addrtype="mac"/>
 <ports><extraports state="closed" count="96"/>
  <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
  <port protocol="tcp" portid="554"><state state="open"/><service name="rtsp"/></port>
  <port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>
  <port protocol="tcp" portid="22"><state state="filtered"/><service name="ssh"/></port>
  <port protocol="tcp" portid="8000"><state state="closed"/></port>
 </ports></host>
<host><status state="up"/><address addr="192.168.1.103" addrtype="ipv4"/><ports><extraports state="closed" count="100"/></ports></host>
</nmaprun>"#;

#[test]
fn port_scan_xml_is_parsed() {
    let r = parse_ports_xml(PORTS_XML).unwrap();
    assert_eq!(r.len(), 2);
    assert_eq!(r[0].0, "192.168.1.64");
    let p: Vec<(i32, &str, Option<&str>)> = r[0].1.iter().map(|p| (p.port, p.proto.as_str(), p.service.as_deref())).collect();
    assert_eq!(p, vec![(80, "tcp", Some("http")), (554, "tcp", Some("rtsp")), (23, "tcp", Some("telnet"))], "only open ports");
    assert_eq!(r[1], ("192.168.1.103".to_string(), vec![]));
    assert!(parse_ports_xml("<nmaprun").is_err());
    assert!(risky_port(23) && risky_port(5555) && !risky_port(443) && !risky_port(554));
}

#[tokio::test]
async fn open_ports_are_stored_and_changes_logged() {
    setup!(_g, st);
    scan_at(&st, &[host("192.168.1.64", Some("AA:BB:CC:00:00:64"))], Utc::now()).await;
    let id = dev_id_by_mac(&st, "AA:BB:CC:00:00:64").await;
    sqlx::query("UPDATE devices SET alias='Cam 1' WHERE id=$1").bind(id).execute(&st.db).await.unwrap();
    let p = |port: i32, s: &str| OpenPort { port, proto: "tcp".into(), service: Some(s.into()) };
    let t = Utc::now();
    assert_eq!(record_ports(&st.db, &st.log, id, &[p(80, "http"), p(554, "rtsp")], t).await.unwrap(), (2, 0));
    assert!(st.log.read(10, Some("PORT"), None).is_empty(), "the first scan is stored silently");
    assert_eq!(record_ports(&st.db, &st.log, id, &[p(80, "http"), p(554, "rtsp")], t + ChDuration::hours(24)).await.unwrap(), (0, 0));
    assert!(st.log.read(10, Some("PORT"), None).is_empty(), "nothing changed");
    assert_eq!(record_ports(&st.db, &st.log, id, &[p(80, "http"), p(23, "telnet")], t + ChDuration::hours(48)).await.unwrap(), (1, 1));
    let ev: Vec<String> = st.log.read(10, Some("PORT"), None).iter().map(|e| e["msg"].as_str().unwrap().to_string()).collect();
    assert_eq!(ev.len(), 2);
    assert!(ev.iter().any(|m| m == "New open port(s) on Cam 1 (192.168.1.64): 23/tcp (telnet) – insecure remote access, check the device!"), "{ev:?}");
    assert!(ev.iter().any(|m| m == "Port(s) closed on Cam 1 (192.168.1.64): 554/tcp (rtsp)"), "{ev:?}");

    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, r, _) = call(&app, "GET", &format!("/api/devices/{id}/ports"), Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    let ports: Vec<(i64, bool)> = r["ports"].as_array().unwrap().iter().map(|x| (x["port"].as_i64().unwrap(), x["risky"].as_bool().unwrap())).collect();
    assert_eq!(ports, vec![(23, true), (80, false)]);
    let first: DateTime<Utc> = serde_json::from_value(r["ports"][1]["first_seen"].clone()).unwrap();
    assert_eq!(first.timestamp(), t.timestamp(), "open since the first scan");
    assert!(r["scanned_at"].is_string());
    assert_eq!((r["interval_hours"].as_i64(), r["top_ports"].as_i64()), (Some(24), Some(100)));
    let (s, _, _) = call(&app, "GET", "/api/devices/999999/ports", Some(&c), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // manual scan of an offline device is refused (no nmap call)
    sqlx::query("UPDATE devices SET last_seen = now() - interval '1 day' WHERE id=$1").bind(id).execute(&st.db).await.unwrap();
    let (s, _, _) = call(&app, "POST", &format!("/api/devices/{id}/portscan"), Some(&c), None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = call(&app, "POST", "/api/devices/999999/portscan", Some(&c), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // deleting the device removes its ports
    call(&app, "DELETE", &format!("/api/devices/{id}"), Some(&c), None).await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM device_ports").fetch_one(&st.db).await.unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn devices_due_for_a_port_scan() {
    setup!(_g, st);
    let now = Utc::now();
    scan_at(&st, &[host("192.168.1.70", Some("AA:00:00:00:07:00")), host("192.168.1.71", Some("AA:00:00:00:07:01")),
                   host("192.168.1.72", Some("AA:00:00:00:07:02")), host("192.168.1.73", None)], now).await;
    scan_at(&st, &[host("192.168.1.74", Some("AA:00:00:00:07:04"))], now - ChDuration::days(2)).await;
    let a = dev_id_by_mac(&st, "AA:00:00:00:07:00").await;
    let b = dev_id_by_mac(&st, "AA:00:00:00:07:01").await;
    let c = dev_id_by_mac(&st, "AA:00:00:00:07:02").await;
    sqlx::query("UPDATE devices SET ports_attempted_at = now() - interval '2 hours' WHERE id=$1").bind(a).execute(&st.db).await.unwrap();
    sqlx::query("UPDATE devices SET ports_attempted_at = now() - interval '30 hours' WHERE id=$1").bind(b).execute(&st.db).await.unwrap();
    let due: Vec<i32> = devices_due_for_port_scan(&st.db, 24, 195, now).await.unwrap().into_iter().map(|d| d.0).collect();
    assert_eq!(due, vec![c, b], "never scanned first, then the oldest; not: recently scanned, offline, without MAC (this server)");
    let due: Vec<i32> = devices_due_for_port_scan(&st.db, 1, 195, now).await.unwrap().into_iter().map(|d| d.0).collect();
    assert_eq!(due, vec![c, b, a]);
}

#[tokio::test]
async fn router_mac_change_is_a_security_event() {
    setup!(_g, st);
    let t = Utc::now();
    let gw = |mac: &str| host("192.168.1.1", Some(mac));
    // first sighting: remembered silently
    check_gateway(&st.db, &st.log, "192.168.1.1", &[gw("50:C7:BF:00:00:01"), host("192.168.1.5", Some("AA:00:00:00:00:05"))], t).await.unwrap();
    assert!(st.log.read(10, Some("SECURITY"), None).is_empty());
    assert_eq!(load_gateway(&st.db).await.unwrap().map(|g| g.1), Some("50:C7:BF:00:00:01".into()));
    // same router, router not in this scan: nothing
    check_gateway(&st.db, &st.log, "192.168.1.1", &[gw("50:c7:bf:00:00:01")], t).await.unwrap();
    check_gateway(&st.db, &st.log, "192.168.1.1", &[host("192.168.1.5", Some("AA:00:00:00:00:05"))], t).await.unwrap();
    assert!(st.log.read(10, Some("SECURITY"), None).is_empty(), "MAC compared case-insensitively");
    // another MAC answers for the router
    check_gateway(&st.db, &st.log, "192.168.1.1", &[gw("66:66:66:00:00:66")], t + ChDuration::minutes(1)).await.unwrap();
    let ev = st.log.read(10, Some("SECURITY"), None);
    assert_eq!(ev.len(), 1);
    let m = ev[0]["msg"].as_str().unwrap();
    assert!(m.starts_with("Router MAC address changed: 192.168.1.1 was MAC 50:C7:BF:00:00:01") && m.contains("now MAC 66:66:66:00:00:66") && m.contains("ARP spoofing"), "{m}");
    check_gateway(&st.db, &st.log, "192.168.1.1", &[gw("66:66:66:00:00:66")], t + ChDuration::minutes(2)).await.unwrap();
    assert_eq!(st.log.read(10, Some("SECURITY"), None).len(), 1, "logged once, the new MAC is now known");
    // two MACs answer as the router at once: logged once per combination
    let both = [gw("66:66:66:00:00:66"), gw("77:77:77:00:00:77")];
    check_gateway(&st.db, &st.log, "192.168.1.1", &both, t + ChDuration::minutes(3)).await.unwrap();
    check_gateway(&st.db, &st.log, "192.168.1.1", &both, t + ChDuration::minutes(4)).await.unwrap();
    let ev = st.log.read(10, Some("SECURITY"), None);
    assert_eq!(ev.len(), 2);
    assert!(ev[0]["msg"].as_str().unwrap().starts_with("Several devices answer as the router 192.168.1.1: MAC 66:66:66:00:00:66, 77:77:77:00:00:77"));
    assert_eq!(load_gateway(&st.db).await.unwrap().map(|g| g.1), Some("66:66:66:00:00:66".into()), "no change while ambiguous");
    // another network / router IP: remembered without alarm
    check_gateway(&st.db, &st.log, "10.0.0.1", &[host("10.0.0.1", Some("88:88:88:00:00:88"))], t).await.unwrap();
    assert_eq!(st.log.read(10, Some("SECURITY"), None).len(), 2);
    assert_eq!(load_gateway(&st.db).await.unwrap().map(|g| (g.0, g.1)), Some(("10.0.0.1".into(), "88:88:88:00:00:88".into())));
}


// ======================= v0.18: internet check settings =======================

#[test]
fn internet_targets_and_dns_name_are_validated() {
    assert_eq!(parse_targets("1.1.1.1, 8.8.8.8").unwrap(), vec!["1.1.1.1", "8.8.8.8"]);
    assert_eq!(parse_targets(" 9.9.9.9\n208.67.222.222;1.1.1.1 ").unwrap(), vec!["9.9.9.9", "208.67.222.222", "1.1.1.1"]);
    assert_eq!(parse_targets("1.1.1.1,1.1.1.1").unwrap(), vec!["1.1.1.1"], "duplicates removed");
    assert_eq!(parse_targets("2606:4700:4700::1111").unwrap(), vec!["2606:4700:4700::1111"], "IPv6");
    for bad in ["", " , ", "one.one.one.one", "1.1.1", "0.0.0.0", "224.0.0.1", "1.1.1.1, x", "1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5,6.6.6.6"] {
        assert!(parse_targets(bad).is_err(), "{bad:?}");
    }
    for ok in ["www.google.com", "cloudflare.com", "seznam.cz.", "a-b.example.org"] {
        assert!(valid_dns_name(ok), "{ok}");
    }
    for bad in ["", "localhost", "1.1.1.1", "-a.com", "a..com", "a_b.com", "a b.com", &format!("{}.com", "x".repeat(64))] {
        assert!(!valid_dns_name(bad), "{bad:?}");
    }
}

#[tokio::test]
async fn internet_settings_api() {
    setup!(_g, st);
    let app = build_app(st.clone());
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, r, _) = call(&app, "GET", "/api/internet-settings", Some(&c), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r, json!({"enabled": true, "interval": 60, "targets": ["1.1.1.1", "8.8.8.8"], "dns_name": "www.google.com",
                         "defaults": {"interval": 60, "targets": ["1.1.1.1", "8.8.8.8"], "dns_name": "www.google.com"}}));
    let (s, r, _) = call(&app, "PUT", "/api/internet-settings", Some(&c), Some(json!({"interval": 30, "targets": "9.9.9.9, 1.0.0.1", "dns_name": "seznam.cz"}))).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!((r["interval"].as_i64(), r["targets"].clone(), r["dns_name"].as_str()), (Some(30), json!(["9.9.9.9", "1.0.0.1"]), Some("seznam.cz")));
    assert!(st.log.read(1, Some("SYSTEM"), None)[0]["msg"].as_str().unwrap().contains("every 30 s, ping 9.9.9.9, 1.0.0.1, DNS seznam.cz"));
    // targets as a list, partial update keeps the rest
    let (_, r, _) = call(&app, "PUT", "/api/internet-settings", Some(&c), Some(json!({"targets": ["8.8.4.4"]}))).await;
    assert_eq!((r["targets"].clone(), r["interval"].as_i64()), (json!(["8.8.4.4"]), Some(30)));
    for bad in [json!({"interval": 5}), json!({"interval": 3601}), json!({"targets": "dns.google"}), json!({"targets": []}), json!({"targets": 5}), json!({"dns_name": "8.8.8.8"})] {
        let (s, _, _) = call(&app, "PUT", "/api/internet-settings", Some(&c), Some(bad.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    // off / on
    let (_, r, _) = call(&app, "PUT", "/api/internet-settings", Some(&c), Some(json!({"enabled": false}))).await;
    assert_eq!(r["enabled"], false);
    assert_eq!(st.log.read(1, Some("SYSTEM"), None)[0]["msg"], "Internet check switched off");
    let (_, i, _) = call(&app, "GET", "/api/internet", Some(&c), None).await;
    assert_eq!((i["enabled"].as_bool(), i["targets"].clone()), (Some(false), json!(["8.8.4.4"])));
    let cfg = load_internet_cfg(&st.db).await;
    assert_eq!(cfg, InternetCfg { enabled: false, interval: 30, targets: vec!["8.8.4.4".into()], dns_name: "seznam.cz".into() });
    // in the backup and restored
    let (_, bk, _) = call(&app, "GET", "/api/backup", Some(&c), None).await;
    assert_eq!(bk["internet"], json!({"targets": ["8.8.4.4"], "dns_name": "seznam.cz"}));
    assert_eq!((bk["settings"]["internet_enabled"].as_i64(), bk["settings"]["internet_interval"].as_i64()), (Some(0), Some(30)));
    call(&app, "PUT", "/api/internet-settings", Some(&c), Some(json!({"enabled": true, "interval": 60, "targets": ["1.1.1.1"], "dns_name": "www.google.com"}))).await;
    let (s, r, _) = call(&app, "POST", "/api/restore", Some(&c), Some(bk)).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(load_internet_cfg(&st.db).await, cfg);
    let (s, _, _) = call(&app, "PUT", "/api/internet-settings", None, Some(json!({"enabled": true}))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn internet_settings_from_0_17_interval_zero_means_off() {
    setup!(_g, st);
    sqlx::query("INSERT INTO settings(key,value) VALUES('internet_interval','0')").execute(&st.db).await.unwrap();
    let c = load_internet_cfg(&st.db).await;
    assert_eq!((c.enabled, c.interval), (false, 60));
    sqlx::query("UPDATE settings SET value='120' WHERE key='internet_interval'").execute(&st.db).await.unwrap();
    let c = load_internet_cfg(&st.db).await;
    assert_eq!((c.enabled, c.interval), (true, 120));
    // broken stored values fall back to the defaults
    sqlx::query("INSERT INTO settings(key,value) VALUES('internet_targets','nonsense'),('internet_dns','x')").execute(&st.db).await.unwrap();
    let c = load_internet_cfg(&st.db).await;
    assert_eq!((c.targets.clone(), c.dns_name.as_str()), (vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()], "www.google.com"));
}

#[tokio::test]
async fn internet_check_with_three_targets() {
    setup!(_g, st);
    let c = InetCheck { gateway_ms: Some(0.5), targets: vec![("9.9.9.9".into(), None), ("1.1.1.1".into(), Some(12.5)), ("8.8.8.8".into(), Some(8.25))], dns_ms: Some(3.0) };
    assert!(c.internet_ok());
    assert_eq!(c.best_ms(), Some(8.25));
    record_internet(&st.db, &st.log, &c, Utc::now()).await.unwrap();
    let app = build_app(st);
    let cookie = login(&app, "admin", "admin").await.unwrap();
    let (_, r, _) = call(&app, "GET", "/api/internet", Some(&cookie), None).await;
    assert_eq!(r["last"]["targets"], json!([{"ip": "9.9.9.9", "ms": null}, {"ip": "1.1.1.1", "ms": 12.5}, {"ip": "8.8.8.8", "ms": 8.25}]));
    assert!((r["series"][0]["ms"].as_f64().unwrap() - 8.25).abs() < 1e-9, "chart uses the fastest answer");
    assert_eq!(r["outage_after"], 2);
}

#[tokio::test]
async fn device_csv_contains_ports_ips_wakes_flags_and_lldp() {
    setup!(_g, st);
    let id = device_with_history(&st).await; // MAC AA:BB:CC:00:00:80, IP 192.168.1.80
    sqlx::query("UPDATE devices SET watch=TRUE, ping=TRUE, ping_down=TRUE WHERE id=$1").bind(id).execute(&st.db).await.unwrap();
    let p = |port: i32, s: &str| OpenPort { port, proto: "tcp".into(), service: Some(s.into()) };
    record_ports(&st.db, &st.log, id, &[p(80, "http"), p(23, "telnet")], Utc::now()).await.unwrap();
    sqlx::query("INSERT INTO ip_history(device_id, ip, ts) VALUES($1,'192.168.1.79', now() - interval '20 days'), ($1,'192.168.1.80', now() - interval '5 days')")
        .bind(id).execute(&st.db).await.unwrap();
    sqlx::query("INSERT INTO wake_schedules(device_id, time_of_day, days) VALUES($1,'07:30',31)").bind(id).execute(&st.db).await.unwrap();
    sqlx::query("INSERT INTO wake_schedules(device_id, once_at, enabled) VALUES($1, now() + interval '2 days', FALSE)").bind(id).execute(&st.db).await.unwrap();
    let mut n = parse_lldp(&lldp_frame(false)).unwrap();
    n.src_mac = "AA:BB:CC:00:00:80".into();
    store_neighbor(&st.db, &st.log, &n, "eno1", Utc::now()).await.unwrap();

    let app = build_app(st);
    let c = login(&app, "admin", "admin").await.unwrap();
    let (s, _, body) = get_raw(&app, &format!("/api/devices/{id}/export.csv"), Some(&c)).await;
    assert_eq!(s, StatusCode::OK);
    let has = |l: &str| body.lines().any(|x| x.starts_with(l));
    for l in [r#""device","watch_online_offline","yes""#, r#""device","ping_monitoring","yes""#, r#""device","ping_down","yes""#, r#""device","ip_conflict","no""#, r#""device","ports_scanned","#,
              r#""open_port","23/tcp","telnet","since "#, r#""open_port","80/tcp","http","since "#,
              r#""ip_history","192.168.1.80","#, r#""ip_history","192.168.1.79","#,
              r#""wake_schedule","weekly Mon,Tue,Wed,Thu,Fri 07:30","active","next "#, r#""wake_schedule","once "#,
              r#""network_device","protocol","LLDP""#, r#""network_device","name","SW-Office""#, r#""network_device","type","switch""#, r#""network_device","server_connected_to_port","gi0/3""#] {
        assert!(has(l), "missing {l}\n{body}");
    }
    assert!(body.lines().any(|x| x.starts_with(r#""open_port","23/tcp""#) && x.ends_with(r#" – insecure""#)), "{body}");
    assert!(body.lines().any(|x| x.starts_with(r#""wake_schedule","once "#) && x.contains(r#","off","#)));
    let ip_rows: Vec<&str> = body.lines().filter(|x| x.starts_with(r#""ip_history""#)).collect();
    assert!(ip_rows[0].contains("192.168.1.80"), "newest IP first: {ip_rows:?}");
}

// ======================= v0.19: speed, efficiency, stability =======================

#[tokio::test]
async fn performance_indexes_exist() {
    setup!(_g, st);
    let idx: Vec<String> = sqlx::query_scalar("SELECT indexname::text FROM pg_indexes WHERE schemaname='public'").fetch_all(&st.db).await.unwrap();
    for i in ["devices_ip_idx", "devices_mac_idx", "scans_net_ts_idx", "ping_ts_brin", "presence_dev_idx", "presence_end_idx", "internet_checks_ts_idx", "ip_history_ip_idx"] {
        assert!(idx.iter().any(|x| x == i), "missing index {i}");
    }
    // init is idempotent (every start runs it)
    init_db(&st.db).await.unwrap();
}

#[tokio::test]
async fn retention_deletes_in_batches() {
    setup!(_g, st);
    scan_at(&st, &[host("192.168.1.180", Some("AA:00:00:00:18:00"))], Utc::now()).await;
    let id = dev_id_by_mac(&st, "AA:00:00:00:18:00").await;
    // 45 000 old rows -> 3 batches, 100 recent rows stay
    sqlx::query("INSERT INTO ping_results(device_id, ts, rtt_ms) SELECT $1, now() - interval '400 days' - g * interval '1 s', 1.0 FROM generate_series(1, 45000) g")
        .bind(id).execute(&st.db).await.unwrap();
    sqlx::query("INSERT INTO ping_results(device_id, ts, rtt_ms) SELECT $1, now() - g * interval '1 min', 1.0 FROM generate_series(1, 100) g")
        .bind(id).execute(&st.db).await.unwrap();
    assert_eq!(delete_older(&st.db, "ping_results", "ts", 365).await.unwrap(), 45_000);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM ping_results").fetch_one(&st.db).await.unwrap();
    assert_eq!(left, 100);
    assert_eq!(delete_older(&st.db, "ping_results", "ts", 365).await.unwrap(), 0, "nothing left to delete");
    // the other tables of the hourly cleanup
    for (t, c) in [("presence", "end_ts"), ("scans", "ts"), ("internet_checks", "ts")] {
        delete_older(&st.db, t, c, 365).await.unwrap();
    }
}

#[tokio::test]
async fn scan_of_500_hosts_is_fast_and_correct() {
    setup!(_g, st);
    let nid = net_id(&st).await;
    let hosts = |ip_shift: u32| -> Vec<Host> {
        (0..500u32).map(|i| {
            let ip = if i == 7 { format!("10.1.{}.{}", 9, 200 + ip_shift) } else { format!("10.1.{}.{}", i / 250, i % 250 + 1) };
            host(&ip, Some(&format!("AA:00:00:00:{:02X}:{:02X}", i / 256, i % 256)))
        }).collect()
    };
    let t0 = Utc::now() - ChDuration::minutes(10);
    let mut times = vec![];
    for (k, shift) in [(0, 0), (1, 0), (2, 1)] {
        let start = std::time::Instant::now();
        record_scan(&st.db, &st.log, nid, &hosts(shift), 195, t0 + ChDuration::minutes(k), 5).await.unwrap();
        times.push(start.elapsed().as_millis());
    }
    eprintln!("record_scan 500 hosts: first {} ms, repeat {} ms, with IP change {} ms", times[0], times[1], times[2]);
    assert!(times.iter().all(|t| *t < 10_000), "{times:?}");
    let (devs, sess, ips): (i64, i64, i64) = sqlx::query_as("SELECT (SELECT count(*) FROM devices), (SELECT count(*) FROM presence), (SELECT count(*) FROM ip_history)")
        .fetch_one(&st.db).await.unwrap();
    assert_eq!((devs, sess, ips), (500, 500, 501), "sessions extended (not new ones), one IP change recorded");
    let longest: f64 = sqlx::query_scalar("SELECT max(EXTRACT(EPOCH FROM end_ts - start_ts))::float8 FROM presence").fetch_one(&st.db).await.unwrap();
    assert_eq!(longest, 120.0);
    assert_eq!(st.log.read(10, Some("IP_CHANGE"), None).len(), 1);
    // a gap longer than the grace period opens a new session
    record_scan(&st.db, &st.log, nid, &hosts(1)[..1], 195, t0 + ChDuration::minutes(30), 5).await.unwrap();
    let sess: i64 = sqlx::query_scalar("SELECT count(*) FROM presence").fetch_one(&st.db).await.unwrap();
    assert_eq!(sess, 501);
}

#[tokio::test]
async fn device_list_connected_time_matches_the_sessions() {
    setup!(_g, st);
    let a = device_with_history(&st).await; // sessions 240 h (60 min), 50 h (30 min), 5 h (120 min) ago
    scan_at(&st, &[host("192.168.1.181", Some("AA:00:00:00:18:01"))], Utc::now()).await;
    let b = dev_id_by_mac(&st, "AA:00:00:00:18:01").await;
    for (period, expect_a) in [("all", 210.0 * 60.0), ("7d", 150.0 * 60.0), ("24h", 120.0 * 60.0)] {
        let list = fetch_devices(&st.db, period, None).await.unwrap();
        let secs = |id: i32| list.iter().find(|d| d["id"] == id).unwrap()["connected_secs"].as_f64().unwrap();
        assert!((secs(a) - expect_a).abs() < 2.0, "{period}: {}", secs(a));
        assert!(secs(b) < 5.0, "{period}: just appeared");
        // one device only (device detail / CSV)
        let one = fetch_devices_where(&st.db, period, None, Some(a)).await.unwrap();
        assert_eq!(one.len(), 1);
        assert!((one[0]["connected_secs"].as_f64().unwrap() - expect_a).abs() < 2.0);
    }
    let list = fetch_devices(&st.db, "all", None).await.unwrap();
    assert_eq!(list[0]["id"], b, "online devices first");
}

#[tokio::test]
async fn a_failed_port_scan_attempt_is_not_retried_at_once() {
    setup!(_g, st);
    let now = Utc::now();
    scan_at(&st, &[host("192.168.1.182", Some("AA:00:00:00:18:02")), host("192.168.1.183", Some("AA:00:00:00:18:03"))], now).await;
    let a = dev_id_by_mac(&st, "AA:00:00:00:18:02").await;
    // tried (no answer), never scanned successfully
    sqlx::query("UPDATE devices SET ports_attempted_at = now() WHERE id=$1").bind(a).execute(&st.db).await.unwrap();
    let due: Vec<i32> = devices_due_for_port_scan(&st.db, 24, 195, now).await.unwrap().into_iter().map(|d| d.0).collect();
    assert!(!due.contains(&a), "{due:?}");
    assert_eq!(due.len(), 1);
    // its first real scan is still stored silently
    record_ports(&st.db, &st.log, a, &[OpenPort { port: 80, proto: "tcp".into(), service: None }], now).await.unwrap();
    assert!(st.log.read(10, Some("PORT"), None).is_empty());
}
