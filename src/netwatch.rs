//! Internet connectivity monitoring, open-port scans of devices and router (gateway) MAC watch.

use super::*;

// =====================================================================================
// internet connectivity
// =====================================================================================

/// Default targets pinged to decide whether the internet works (changeable in the settings).
pub(crate) const DEFAULT_TARGETS: [&str; 2] = ["1.1.1.1", "8.8.8.8"];
/// Default name resolved to check DNS.
pub(crate) const DEFAULT_DNS_NAME: &str = "www.google.com";
pub(crate) const DEFAULT_INTERNET_INTERVAL: i64 = 60;
pub(crate) const MAX_TARGETS: usize = 5;
/// An outage is recorded after this many failed checks in a row (one lost packet is not an outage).
pub(crate) const OUTAGE_AFTER: i64 = 2;

/// Default gateway of the host from /proc/net/route ("Iface Destination Gateway Flags …", hex, little endian).
pub(crate) fn parse_default_gateway(route: &str) -> Option<String> {
    route.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 4 || f[1] != "00000000" {
            return None;
        }
        let flags = u32::from_str_radix(f[3], 16).ok()?;
        if flags & 0x2 == 0 {
            return None; // RTF_GATEWAY not set
        }
        let g = u32::from_str_radix(f[2], 16).ok()?;
        (g != 0).then(|| std::net::Ipv4Addr::from(g.swap_bytes()).to_string())
    })
}

pub(crate) fn default_gateway() -> Option<String> {
    parse_default_gateway(&std::fs::read_to_string("/proc/net/route").ok()?)
}

/// Settings of the internet check.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct InternetCfg {
    pub enabled: bool,
    /// seconds between checks
    pub interval: i64,
    /// IP addresses pinged; the internet works when at least one answers
    pub targets: Vec<String>,
    /// name resolved to check DNS
    pub dns_name: String,
}

impl Default for InternetCfg {
    fn default() -> Self {
        InternetCfg {
            enabled: true,
            interval: DEFAULT_INTERNET_INTERVAL,
            targets: DEFAULT_TARGETS.iter().map(|s| s.to_string()).collect(),
            dns_name: DEFAULT_DNS_NAME.into(),
        }
    }
}

/// Targets: 1–5 IP addresses (IPv4 or IPv6) separated by commas, spaces or new lines, no duplicates.
/// Names are not allowed – the check must not depend on DNS.
pub(crate) fn parse_targets(text: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = vec![];
    for t in text.split(|c: char| c == ',' || c == ';' || c.is_whitespace()).filter(|t| !t.is_empty()) {
        let ip: std::net::IpAddr = t.parse().map_err(|_| format!("\"{t}\" is not an IP address (names are not allowed, the check must not depend on DNS)"))?;
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(format!("{t} cannot be pinged"));
        }
        let s = ip.to_string();
        if !out.contains(&s) {
            out.push(s);
        }
    }
    if out.is_empty() {
        return Err("Enter at least one IP address".into());
    }
    if out.len() > MAX_TARGETS {
        return Err(format!("At most {MAX_TARGETS} IP addresses"));
    }
    Ok(out)
}

/// A host name for the DNS check (letters, digits, '-', '.', at least one dot).
pub(crate) fn valid_dns_name(n: &str) -> bool {
    let n = n.trim().trim_end_matches('.');
    n.len() <= 253
        && n.contains('.')
        && n.parse::<std::net::IpAddr>().is_err()
        && n.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

pub(crate) async fn load_internet_cfg(db: &PgPool) -> InternetCfg {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT key, value FROM settings WHERE key IN ('internet_enabled','internet_interval','internet_targets','internet_dns')")
            .fetch_all(db)
            .await
            .unwrap_or_default();
    let get = |k: &str| rows.iter().find(|r| r.0 == k).map(|r| r.1.clone());
    let mut c = InternetCfg::default();
    let interval = get("internet_interval").and_then(|v| v.parse::<i64>().ok());
    // 0.17: interval 0 meant "off"
    c.enabled = match get("internet_enabled").as_deref() {
        Some("0") => false,
        Some(_) => true,
        None => interval != Some(0),
    };
    if let Some(i) = interval.filter(|i| (10..=3600).contains(i)) {
        c.interval = i;
    }
    if let Some(t) = get("internet_targets").and_then(|t| parse_targets(&t).ok()) {
        c.targets = t;
    }
    if let Some(d) = get("internet_dns").filter(|d| valid_dns_name(d)) {
        c.dns_name = d.trim().to_string();
    }
    c
}

fn internet_cfg_json(c: &InternetCfg) -> Value {
    json!({
        "enabled": c.enabled, "interval": c.interval, "targets": c.targets, "dns_name": c.dns_name,
        "defaults": {"interval": DEFAULT_INTERNET_INTERVAL, "targets": DEFAULT_TARGETS, "dns_name": DEFAULT_DNS_NAME},
    })
}

pub(crate) async fn get_internet_settings(State(st): State<AppState>) -> ApiResult {
    Ok(Json(internet_cfg_json(&load_internet_cfg(&st.db).await)).into_response())
}

#[derive(Deserialize)]
pub(crate) struct InternetSettingsReq {
    enabled: Option<bool>,
    interval: Option<i64>,
    /// list or text with IPs
    targets: Option<Value>,
    dns_name: Option<String>,
}

/// Validate and store internet check settings (only the fields sent are changed).
pub(crate) async fn save_internet_cfg(db: &PgPool, cur: &InternetCfg, r: InternetSettingsReq) -> Result<InternetCfg, AppError> {
    let mut c = cur.clone();
    if let Some(e) = r.enabled {
        c.enabled = e;
    }
    if let Some(i) = r.interval {
        if !(10..=3600).contains(&i) {
            return Err(bad("The check interval must be 10–3600 s"));
        }
        c.interval = i;
    }
    if let Some(t) = r.targets {
        let text = match t {
            Value::Array(a) => a.iter().map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| x.to_string())).collect::<Vec<_>>().join(","),
            Value::String(s) => s,
            _ => return Err(bad("Targets must be a list of IP addresses")),
        };
        c.targets = parse_targets(&text).map_err(|e| bad(&e))?;
    }
    if let Some(d) = r.dns_name {
        if !valid_dns_name(&d) {
            return Err(bad("Enter a host name for the DNS check, e.g. www.google.com"));
        }
        c.dns_name = d.trim().trim_end_matches('.').to_string();
    }
    for (k, v) in [
        ("internet_enabled", if c.enabled { "1".to_string() } else { "0".to_string() }),
        ("internet_interval", c.interval.to_string()),
        ("internet_targets", c.targets.join(",")),
        ("internet_dns", c.dns_name.clone()),
    ] {
        sqlx::query("INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value").bind(k).bind(v).execute(db).await?;
    }
    Ok(c)
}

pub(crate) async fn put_internet_settings(State(st): State<AppState>, Json(r): Json<InternetSettingsReq>) -> ApiResult {
    let cur = load_internet_cfg(&st.db).await;
    let c = save_internet_cfg(&st.db, &cur, r).await?;
    if c != cur {
        st.log.write(
            "SYSTEM",
            &if c.enabled {
                format!("Internet check: every {} s, ping {}, DNS {}", c.interval, c.targets.join(", "), c.dns_name)
            } else {
                "Internet check switched off".to_string()
            },
        );
        st.internet_now.notify_one();
    }
    Ok(Json(internet_cfg_json(&c)).into_response())
}

/// Result of one connectivity check.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct InetCheck {
    pub gateway_ms: Option<f64>,
    /// (target IP, response time)
    pub targets: Vec<(String, Option<f64>)>,
    pub dns_ms: Option<f64>,
}

impl InetCheck {
    pub(crate) fn internet_ok(&self) -> bool {
        self.targets.iter().any(|t| t.1.is_some())
    }
    pub(crate) fn dns_ok(&self) -> bool {
        self.dns_ms.is_some()
    }
    /// fastest answer of the targets
    pub(crate) fn best_ms(&self) -> Option<f64> {
        self.targets.iter().filter_map(|t| t.1).reduce(f64::min)
    }
}

async fn dns_lookup_ms(name: &str) -> Option<f64> {
    let t0 = std::time::Instant::now();
    let r = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(format!("{name}:443"))).await.ok()?.ok()?;
    (r.count() > 0).then(|| t0.elapsed().as_secs_f64() * 1000.0)
}

/// Run one check (all probes in parallel).
pub(crate) async fn probe_internet(gateway: Option<String>, cfg: &InternetCfg) -> InetCheck {
    let gw = async {
        match &gateway {
            Some(g) => ping_once(g).await,
            None => None,
        }
    };
    let pings = async {
        let mut set = tokio::task::JoinSet::new();
        for (i, t) in cfg.targets.iter().enumerate() {
            let t = t.clone();
            set.spawn(async move { (i, t.clone(), ping_once(&t).await) });
        }
        let mut v: Vec<(usize, String, Option<f64>)> = vec![];
        while let Some(Ok(r)) = set.join_next().await {
            v.push(r);
        }
        v.sort_by_key(|r| r.0);
        v.into_iter().map(|r| (r.1, r.2)).collect::<Vec<_>>()
    };
    let (gateway_ms, targets, dns_ms) = tokio::join!(gw, pings, dns_lookup_ms(&cfg.dns_name));
    InetCheck { gateway_ms, targets, dns_ms }
}

fn fmt_dur(secs: i64) -> String {
    let s = secs.max(0);
    if s < 60 {
        format!("{s} s")
    } else if s < 3600 {
        format!("{} min {} s", s / 60, s % 60)
    } else if s < 86400 {
        format!("{} h {} min", s / 3600, s % 3600 / 60)
    } else {
        format!("{} d {} h", s / 86400, s % 86400 / 3600)
    }
}

/// Store a check and open / close outages (internet, DNS) with log entries.
pub(crate) async fn record_internet(db: &PgPool, log: &EventLog, c: &InetCheck, now: DateTime<Utc>) -> Result<(), sqlx::Error> {
    let results: Value = c.targets.iter().map(|(ip, ms)| json!({"ip": ip, "ms": ms})).collect();
    sqlx::query("INSERT INTO internet_checks(ts, gateway_ms, best_ms, results, dns_ms, internet_ok, dns_ok) VALUES($1,$2,$3,$4,$5,$6,$7)")
        .bind(now)
        .bind(c.gateway_ms)
        .bind(c.best_ms())
        .bind(&results)
        .bind(c.dns_ms)
        .bind(c.internet_ok())
        .bind(c.dns_ok())
        .execute(db)
        .await?;
    let last: Vec<(DateTime<Utc>, bool, bool, Option<f64>)> =
        sqlx::query_as("SELECT ts, internet_ok, dns_ok, gateway_ms FROM internet_checks ORDER BY ts DESC LIMIT $1").bind(OUTAGE_AFTER).fetch_all(db).await?;
    let full = last.len() as i64 == OUTAGE_AFTER;
    let local = |t: DateTime<Utc>| t.with_timezone(&chrono::Local).format("%d-%m-%Y %H:%M:%S").to_string();

    for kind in ["internet", "dns"] {
        let open: Option<(i64, DateTime<Utc>)> = sqlx::query_as("SELECT id, start_ts FROM internet_outages WHERE kind=$1 AND end_ts IS NULL ORDER BY id DESC LIMIT 1")
            .bind(kind)
            .fetch_optional(db)
            .await?;
        // DNS is judged only while the internet works (otherwise it is part of the internet outage)
        let (ok_now, all_failed) = match kind {
            "internet" => (c.internet_ok(), full && last.iter().all(|r| !r.1)),
            _ => (c.dns_ok() || !c.internet_ok(), full && last.iter().all(|r| r.1 && !r.2)),
        };
        match open {
            None if all_failed => {
                let start = last.last().map(|r| r.0).unwrap_or(now);
                let cause = match kind {
                    "dns" => "DNS does not resolve names, the internet is reachable".to_string(),
                    _ if last.iter().all(|r| r.3.is_none()) => "the router does not respond".to_string(),
                    _ => "the router responds, the connection behind it does not (internet provider)".to_string(),
                };
                sqlx::query("INSERT INTO internet_outages(kind, cause, start_ts) VALUES($1,$2,$3)").bind(kind).bind(&cause).bind(start).execute(db).await?;
                let what = if kind == "dns" { "DNS not working" } else { "Internet down" };
                log.write("INTERNET", &format!("{what} since {} – {cause}", local(start)));
            }
            Some((id, start)) if ok_now => {
                sqlx::query("UPDATE internet_outages SET end_ts=$2 WHERE id=$1").bind(id).bind(now).execute(db).await?;
                let what = if kind == "dns" { "DNS works again" } else { "Internet is back" };
                log.write("INTERNET", &format!("{what} after {} (down since {})", fmt_dur((now - start).num_seconds()), local(start)));
            }
            _ => {}
        }
    }
    Ok(())
}

pub(crate) async fn internet_loop(st: AppState) {
    loop {
        let cfg = load_internet_cfg(&st.db).await;
        if cfg.enabled {
            let c = probe_internet(default_gateway(), &cfg).await;
            if let Err(e) = record_internet(&st.db, &st.log, &c, Utc::now()).await {
                tracing::error!("internet check: {e}");
            }
        }
        // a change in the settings starts the next check at once
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(cfg.interval as u64)) => {}
            _ = st.internet_now.notified() => {}
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct InternetQuery {
    hours: Option<i64>,
}

/// Status, availability, latency per bucket, outages and the router.
pub(crate) async fn internet_status(State(st): State<AppState>, Query(q): Query<InternetQuery>) -> ApiResult {
    let cfg = load_internet_cfg(&st.db).await;
    let hours = q.hours.unwrap_or(24).clamp(1, 24 * 30);
    let last = sqlx::query(
        "SELECT ts, gateway_ms, COALESCE(results, jsonb_build_array(jsonb_build_object('ip','1.1.1.1','ms',cf_ms), jsonb_build_object('ip','8.8.8.8','ms',google_ms))),
                dns_ms, internet_ok, dns_ok FROM internet_checks ORDER BY ts DESC LIMIT 1",
    )
    .fetch_optional(&st.db)
    .await?
    .map(|r| {
        json!({"ts": r.get::<DateTime<Utc>,_>(0), "gateway_ms": r.get::<Option<f64>,_>(1), "targets": r.get::<Value,_>(2),
               "dns_ms": r.get::<Option<f64>,_>(3), "internet_ok": r.get::<bool,_>(4), "dns_ok": r.get::<bool,_>(5)})
    });
    let mut uptime = serde_json::Map::new();
    for (k, iv) in [("24h", "24 hours"), ("7d", "7 days"), ("30d", "30 days")] {
        let v: (i64, Option<f64>) = sqlx::query_as(&format!(
            "SELECT count(*), 100.0 * avg(CASE WHEN internet_ok THEN 1 ELSE 0 END)::float8 FROM internet_checks WHERE ts > now() - interval '{iv}'"
        ))
        .fetch_one(&st.db)
        .await?;
        uptime.insert(k.into(), json!({"checks": v.0, "percent": v.1}));
    }
    // buckets so that a chart has ≤ 144 bars
    let bucket = (hours * 3600 / 144).max(60);
    let series: Vec<Value> = sqlx::query(
        "SELECT to_timestamp(floor(EXTRACT(EPOCH FROM ts) / $2) * $2) AS t,
                avg(COALESCE(best_ms, LEAST(COALESCE(cf_ms, google_ms), COALESCE(google_ms, cf_ms))))::float8,
                avg(gateway_ms)::float8,
                100.0 * avg(CASE WHEN internet_ok THEN 0 ELSE 1 END)::float8
         FROM internet_checks WHERE ts > now() - make_interval(hours => $1) GROUP BY 1 ORDER BY 1",
    )
    .bind(hours as i32)
    .bind(bucket as f64)
    .fetch_all(&st.db)
    .await?
    .iter()
    .map(|r| json!({"t": r.get::<DateTime<Utc>,_>(0), "ms": r.get::<Option<f64>,_>(1), "gateway_ms": r.get::<Option<f64>,_>(2), "loss": r.get::<Option<f64>,_>(3)}))
    .collect();
    let outages: Vec<Value> = sqlx::query(
        "SELECT kind, cause, start_ts, end_ts, EXTRACT(EPOCH FROM COALESCE(end_ts, now()) - start_ts)::float8 FROM internet_outages ORDER BY start_ts DESC LIMIT 100",
    )
    .fetch_all(&st.db)
    .await?
    .iter()
    .map(|r| json!({"kind": r.get::<String,_>(0), "cause": r.get::<String,_>(1), "start": r.get::<DateTime<Utc>,_>(2), "end": r.get::<Option<DateTime<Utc>>,_>(3), "secs": r.get::<f64,_>(4)}))
    .collect();
    let gw = load_gateway(&st.db).await?;
    Ok(Json(json!({
        "enabled": cfg.enabled, "interval": cfg.interval,
        "targets": cfg.targets, "dns_name": cfg.dns_name, "outage_after": OUTAGE_AFTER,
        "gateway": gw.map(|(ip, mac, since)| json!({"ip": ip, "mac": mac, "since": since})),
        "last": last, "uptime": uptime, "bucket_secs": bucket, "series": series, "outages": outages,
        "down": outages.iter().any(|o| o["end"].is_null() && o["kind"] == "internet"),
    }))
    .into_response())
}

// =====================================================================================
// router (gateway) MAC watch
// =====================================================================================

async fn get_setting(db: &PgPool, k: &str) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT value FROM settings WHERE key=$1").bind(k).fetch_optional(db).await
}

async fn put_setting(db: &PgPool, k: &str, v: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value").bind(k).bind(v).execute(db).await?;
    Ok(())
}

/// (ip, mac, since) of the router as last seen.
pub(crate) async fn load_gateway(db: &PgPool) -> Result<Option<(String, String, Option<DateTime<Utc>>)>, sqlx::Error> {
    let (ip, mac, since) = (get_setting(db, "gateway_ip").await?, get_setting(db, "gateway_mac").await?, get_setting(db, "gateway_since").await?);
    Ok(ip.zip(mac).map(|(i, m)| (i, m, since.and_then(|s| DateTime::parse_from_rfc3339(&s).ok()).map(|d| d.with_timezone(&Utc)))))
}

/// After a scan: compare the MAC answering for the router IP with the remembered one.
/// A different MAC or two MACs for the router IP are logged as SECURITY events.
pub(crate) async fn check_gateway(db: &PgPool, log: &EventLog, gw_ip: &str, hosts: &[Host], now: DateTime<Utc>) -> Result<(), sqlx::Error> {
    let mut macs: Vec<String> = hosts.iter().filter(|h| h.ip == gw_ip).filter_map(|h| h.mac.clone()).map(|m| m.to_uppercase()).collect();
    macs.sort();
    macs.dedup();
    if macs.is_empty() {
        return Ok(());
    }
    // several MACs answer for the router: log once per combination
    if macs.len() > 1 {
        let key = macs.join(",");
        if get_setting(db, "gateway_dup").await?.as_deref() != Some(key.as_str()) {
            put_setting(db, "gateway_dup", &key).await?;
            log.write(
                "SECURITY",
                &format!("Several devices answer as the router {gw_ip}: MAC {} – possible ARP spoofing or a second router / DHCP server", macs.join(", ")),
            );
        }
    }
    let stored = load_gateway(db).await?;
    let current = &macs[0];
    match stored {
        Some((ip, mac, since)) if ip == gw_ip && macs.len() == 1 && &mac != current => {
            let since_txt = since.map(|s| format!(" (known since {})", s.with_timezone(&chrono::Local).format("%d-%m-%Y"))).unwrap_or_default();
            log.write(
                "SECURITY",
                &format!(
                    "Router MAC address changed: {gw_ip} was MAC {mac}{since_txt}, now MAC {current}. If the router was not replaced, this may be ARP spoofing."
                ),
            );
            put_setting(db, "gateway_mac", current).await?;
            put_setting(db, "gateway_since", &now.to_rfc3339()).await?;
            put_setting(db, "gateway_dup", "").await?;
        }
        Some((ip, _, _)) if ip == gw_ip => {
            if macs.len() == 1 {
                put_setting(db, "gateway_dup", "").await?;
            }
        }
        // first time, or the router IP changed (other network): remember without alarm
        _ => {
            put_setting(db, "gateway_ip", gw_ip).await?;
            put_setting(db, "gateway_mac", current).await?;
            put_setting(db, "gateway_since", &now.to_rfc3339()).await?;
        }
    }
    Ok(())
}

// =====================================================================================
// open ports
// =====================================================================================

/// Number of most common TCP ports scanned per device.
pub(crate) const PORT_SCAN_TOP: u32 = 100;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct OpenPort {
    pub port: i32,
    pub proto: String,
    pub service: Option<String>,
}

/// Ports that give remote access without encryption or are typical IoT backdoors.
pub(crate) fn risky_port(port: i32) -> bool {
    matches!(port, 21 | 23 | 2323 | 5555 | 5900 | 3389 | 1080)
}

/// Open ports per IP from `nmap -oX` output (closed / filtered ports are ignored).
pub(crate) fn parse_ports_xml(xml: &str) -> Result<Vec<(String, Vec<OpenPort>)>, String> {
    // nmap output starts with <!DOCTYPE nmaprun>
    let opts = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(xml, opts).map_err(|e| format!("nmap xml: {e}"))?;
    let mut out = vec![];
    for h in doc.descendants().filter(|n| n.has_tag_name("host")) {
        let Some(ip) = h.children().find(|n| n.has_tag_name("address") && n.attribute("addrtype") == Some("ipv4")).and_then(|n| n.attribute("addr")) else {
            continue;
        };
        let mut ports = vec![];
        for p in h.descendants().filter(|n| n.has_tag_name("port")) {
            let open = p.children().any(|n| n.has_tag_name("state") && n.attribute("state") == Some("open"));
            let (Some(port), Some(proto)) = (p.attribute("portid").and_then(|x| x.parse::<i32>().ok()), p.attribute("protocol")) else { continue };
            if open {
                let service = p.children().find(|n| n.has_tag_name("service")).and_then(|n| n.attribute("name")).map(String::from);
                ports.push(OpenPort { port, proto: proto.to_string(), service });
            }
        }
        out.push((ip.to_string(), ports));
    }
    Ok(out)
}

/// Store the result of a port scan of one device. The first scan is stored silently,
/// later ones log newly opened and closed ports. Returns (opened, closed).
pub(crate) async fn record_ports(db: &PgPool, log: &EventLog, id: i32, ports: &[OpenPort], now: DateTime<Utc>) -> Result<(usize, usize), sqlx::Error> {
    let mut tx = db.begin().await?;
    let row: Option<(Option<DateTime<Utc>>, String, String)> =
        sqlx::query_as("SELECT ports_scanned_at, COALESCE(alias, hostname, ip), ip FROM devices WHERE id=$1 FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?;
    let Some((scanned, name, ip)) = row else { return Ok((0, 0)) };
    let old: Vec<(i32, String, Option<String>)> = sqlx::query_as("SELECT port, proto, service FROM device_ports WHERE device_id=$1").bind(id).fetch_all(&mut *tx).await?;
    let label = |p: i32, proto: &str, s: &Option<String>| format!("{p}/{proto}{}", s.as_deref().map(|x| format!(" ({x})")).unwrap_or_default());
    let opened: Vec<&OpenPort> = ports.iter().filter(|p| !old.iter().any(|o| o.0 == p.port && o.1 == p.proto)).collect();
    let closed: Vec<&(i32, String, Option<String>)> = old.iter().filter(|o| !ports.iter().any(|p| p.port == o.0 && p.proto == o.1)).collect();
    for p in ports {
        sqlx::query(
            "INSERT INTO device_ports(device_id, port, proto, service, first_seen, last_seen) VALUES($1,$2,$3,$4,$5,$5)
             ON CONFLICT (device_id, port, proto) DO UPDATE SET service=COALESCE(EXCLUDED.service, device_ports.service), last_seen=EXCLUDED.last_seen",
        )
        .bind(id)
        .bind(p.port)
        .bind(&p.proto)
        .bind(&p.service)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    for c in &closed {
        sqlx::query("DELETE FROM device_ports WHERE device_id=$1 AND port=$2 AND proto=$3").bind(id).bind(c.0).bind(&c.1).execute(&mut *tx).await?;
    }
    sqlx::query("UPDATE devices SET ports_scanned_at=$2 WHERE id=$1").bind(id).bind(now).execute(&mut *tx).await?;
    tx.commit().await?;
    if scanned.is_some() {
        if !opened.is_empty() {
            let risky = opened.iter().any(|p| risky_port(p.port));
            log.write(
                "PORT",
                &format!(
                    "New open port(s) on {name} ({ip}): {}{}",
                    opened.iter().map(|p| label(p.port, &p.proto, &p.service)).collect::<Vec<_>>().join(", "),
                    if risky { " – insecure remote access, check the device!" } else { "" }
                ),
            );
        }
        if !closed.is_empty() {
            log.write("PORT", &format!("Port(s) closed on {name} ({ip}): {}", closed.iter().map(|c| label(c.0, &c.1, &c.2)).collect::<Vec<_>>().join(", ")));
        }
    }
    Ok((opened.len(), closed.len()))
}

async fn run_port_nmap(ips: &[String]) -> Result<String, String> {
    let ports = format!("{PORT_SCAN_TOP}");
    let mut args: Vec<String> = ["-Pn", "-sS", "-T3", "--top-ports", &ports, "--max-retries", "1", "--max-rate", "100", "--host-timeout", "120s", "-oX", "-"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    args.extend(ips.iter().cloned());
    let child = tokio::process::Command::new("nmap").args(&args).kill_on_drop(true).output();
    let out = tokio::time::timeout(PORT_SCAN_TIMEOUT, child)
        .await
        .map_err(|_| format!("port scan timed out after {} s", PORT_SCAN_TIMEOUT.as_secs()))?
        .map_err(|e| format!("nmap spawn: {e}"))?;
    if !out.status.success() {
        return Err(format!("nmap failed: {}", String::from_utf8_lossy(&out.stderr)));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Scan the given devices (id, ip) and store the results. Returns the number of scanned devices.
/// Only one port scan at a time (periodic and "scan now" share the network and nmap).
static PORT_SCAN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// Limit for one nmap run (≤ 16 hosts).
const PORT_SCAN_TIMEOUT: Duration = Duration::from_secs(300);

pub(crate) async fn port_scan_devices(st: &AppState, devs: &[(i32, String)]) -> Result<usize, String> {
    let _guard = PORT_SCAN_LOCK.lock().await;
    let mut n = 0;
    let mut last_err = None;
    for chunk in devs.chunks(16) {
        let ids: Vec<i32> = chunk.iter().map(|d| d.0).collect();
        // every host of the chunk counts as tried: one that does not answer is retried after the
        // interval, not every 10 minutes (and a failing chunk never blocks the following ones)
        sqlx::query("UPDATE devices SET ports_attempted_at=now() WHERE id = ANY($1)").bind(&ids).execute(&st.db).await.map_err(|e| e.to_string())?;
        let ips: Vec<String> = chunk.iter().map(|d| d.1.clone()).collect();
        let res = match run_port_nmap(&ips).await.and_then(|x| parse_ports_xml(&x)) {
            Ok(r) => r,
            Err(e) => {
                tracing::error!("port scan of {}: {e}", ips.join(" "));
                last_err = Some(e);
                continue;
            }
        };
        let now = Utc::now();
        for (id, ip) in chunk {
            // a host missing in the output (host timeout) keeps its previous ports
            if let Some((_, ports)) = res.iter().find(|r| &r.0 == ip) {
                record_ports(&st.db, &st.log, *id, ports, now).await.map_err(|e| e.to_string())?;
                n += 1;
            }
        }
    }
    match (n, last_err) {
        (0, Some(e)) => Err(e),
        _ => Ok(n),
    }
}

/// Online devices (with a MAC, i.e. not this server) whose last port scan is older than `hours`.
pub(crate) async fn devices_due_for_port_scan(db: &PgPool, hours: i64, grace: i64, now: DateTime<Utc>) -> Result<Vec<(i32, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, ip FROM devices
         WHERE mac IS NOT NULL AND last_seen > $1 - make_interval(secs => $2)
           AND (ports_attempted_at IS NULL OR ports_attempted_at < $1 - make_interval(hours => $3))
         ORDER BY ports_attempted_at NULLS FIRST, id",
    )
    .bind(now)
    .bind(grace as f64)
    .bind(hours as i32)
    .fetch_all(db)
    .await
}

pub(crate) async fn port_scan_loop(st: AppState) {
    // let the first network scan finish first
    tokio::time::sleep(Duration::from_secs(120)).await;
    loop {
        let cfg = load_settings(&st.db).await;
        if cfg.port_scan_hours > 0 {
            match devices_due_for_port_scan(&st.db, cfg.port_scan_hours, cfg.grace(), Utc::now()).await {
                Ok(d) if !d.is_empty() => match port_scan_devices(&st, &d).await {
                    Ok(n) => tracing::info!("port scan: {n} device(s)"),
                    Err(e) => tracing::error!("port scan: {e}"),
                },
                Ok(_) => {}
                Err(e) => tracing::error!("port scan: {e}"),
            }
        }
        tokio::time::sleep(Duration::from_secs(600)).await;
    }
}

pub(crate) async fn device_ports(State(st): State<AppState>, Path(id): Path<i32>) -> ApiResult {
    let scanned: Option<Option<DateTime<Utc>>> = sqlx::query_scalar("SELECT ports_scanned_at FROM devices WHERE id=$1").bind(id).fetch_optional(&st.db).await?;
    let scanned = scanned.ok_or_else(|| not_found("Device not found"))?;
    let ports: Vec<Value> = sqlx::query("SELECT port, proto, service, first_seen FROM device_ports WHERE device_id=$1 ORDER BY proto, port")
        .bind(id)
        .fetch_all(&st.db)
        .await?
        .iter()
        .map(|r| {
            let port: i32 = r.get(0);
            json!({"port": port, "proto": r.get::<String,_>(1), "service": r.get::<Option<String>,_>(2), "first_seen": r.get::<DateTime<Utc>,_>(3), "risky": risky_port(port)})
        })
        .collect();
    let cfg = load_settings(&st.db).await;
    Ok(Json(json!({"scanned_at": scanned, "ports": ports, "interval_hours": cfg.port_scan_hours, "top_ports": PORT_SCAN_TOP})).into_response())
}

/// Scan one device now (also when the periodic scan is switched off).
pub(crate) async fn scan_device_ports(State(st): State<AppState>, Path(id): Path<i32>) -> ApiResult {
    let cfg = load_settings(&st.db).await;
    let row: Option<(String, bool)> = sqlx::query_as("SELECT ip, last_seen > now() - make_interval(secs => $2) FROM devices WHERE id=$1")
        .bind(id)
        .bind(cfg.grace() as f64)
        .fetch_optional(&st.db)
        .await?;
    let (ip, online) = row.ok_or_else(|| not_found("Device not found"))?;
    if !online {
        return Err(bad("The device is offline – ports can only be scanned while it is online"));
    }
    let n = port_scan_devices(&st, &[(id, ip)]).await.map_err(|e| bad(&format!("Port scan failed: {e}")))?;
    if n == 0 {
        return Err(bad("The device did not answer the port scan"));
    }
    device_ports(State(st), Path(id)).await
}
