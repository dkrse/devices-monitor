//! Discovery of managed network devices (switches, access points, routers, IP phones …) by listening
//! to the LLDP and CDP announcements they send to the local network (the interval is set on the
//! device, typically 30 s). Settings → `lldp_timeout`: active while heard within N s, 0 = off.
//!
//! Unmanaged switches send nothing and cannot be discovered this way (or any other way).
//! Needs a raw packet socket: `network_mode: host` + `NET_RAW` (both set in docker-compose.yml).

use super::*;

pub(crate) const ETH_P_LLDP: u16 = 0x88cc;
/// all 802.3 frames with an LLC header (CDP is LLC/SNAP)
const ETH_P_802_2: u16 = 0x0004;
const CDP_DST: [u8; 6] = [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc];

/// One received announcement.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Neighbor {
    pub protocol: String,
    /// LLDP chassis id / CDP device id – identifies the device
    pub chassis_id: String,
    /// sender MAC of the frame
    pub src_mac: String,
    pub name: Option<String>,
    pub description: Option<String>,
    /// port of the neighbor our host is connected to
    pub port_id: Option<String>,
    pub port_desc: Option<String>,
    pub mgmt_ip: Option<String>,
    pub capabilities: Vec<String>,
    /// seconds the information is valid
    pub ttl: i32,
}

pub(crate) fn fmt_mac(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":")
}

fn text(b: &[u8]) -> Option<String> {
    let s: String = String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).collect();
    let s = s.trim().to_string();
    (!s.is_empty()).then(|| s.chars().take(300).collect())
}

fn ip_from(family: u8, b: &[u8]) -> Option<String> {
    match (family, b.len()) {
        (1, 4) => Some(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string()),
        (2, 16) => Some(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?).to_string()),
        _ => None,
    }
}

/// LLDP chassis / port id: MAC subtypes as MAC, network address as IP, the rest as text.
fn lldp_id(subtype: u8, v: &[u8], mac_subtype: u8) -> Option<String> {
    if subtype == mac_subtype && v.len() == 6 {
        return Some(fmt_mac(v));
    }
    if subtype == 5 && !v.is_empty() && mac_subtype == 4 {
        return ip_from(v[0], &v[1..]).or_else(|| text(v));
    }
    text(v).or_else(|| (!v.is_empty()).then(|| v.iter().map(|x| format!("{x:02x}")).collect()))
}

const LLDP_CAPS: [&str; 11] =
    ["other", "repeater", "switch", "access point", "router", "phone", "docsis", "station", "c-vlan", "s-vlan", "tpmr"];

fn eth_payload(frame: &[u8]) -> Option<(u16, usize)> {
    if frame.len() < 14 {
        return None;
    }
    let mut off = 12;
    let mut t = u16::from_be_bytes([frame[off], frame[off + 1]]);
    // skip VLAN tags
    while (t == 0x8100 || t == 0x88a8) && frame.len() >= off + 6 {
        off += 4;
        t = u16::from_be_bytes([frame[off], frame[off + 1]]);
    }
    Some((t, off + 2))
}

/// Parse an Ethernet frame carrying LLDP.
pub(crate) fn parse_lldp(frame: &[u8]) -> Option<Neighbor> {
    let (etype, mut p) = eth_payload(frame)?;
    if etype != ETH_P_LLDP {
        return None;
    }
    let mut n = Neighbor { protocol: "LLDP".into(), src_mac: fmt_mac(&frame[6..12]), ttl: 120, ..Default::default() };
    while p + 2 <= frame.len() {
        let h = u16::from_be_bytes([frame[p], frame[p + 1]]);
        let (t, len) = ((h >> 9) as u8, (h & 0x1ff) as usize);
        p += 2;
        if t == 0 {
            break;
        }
        let v = frame.get(p..p + len)?;
        p += len;
        match t {
            1 if len >= 2 => n.chassis_id = lldp_id(v[0], &v[1..], 4)?,
            2 if len >= 2 => n.port_id = lldp_id(v[0], &v[1..], 3),
            3 if len >= 2 => n.ttl = u16::from_be_bytes([v[0], v[1]]) as i32,
            4 => n.port_desc = text(v),
            5 => n.name = text(v),
            6 => n.description = text(v),
            7 if len >= 4 => {
                let sys = u16::from_be_bytes([v[0], v[1]]);
                let en = u16::from_be_bytes([v[2], v[3]]);
                let bits = if en != 0 { en } else { sys };
                n.capabilities = (0..11).filter(|b| bits & (1 << b) != 0).map(|b| LLDP_CAPS[b].to_string()).collect();
            }
            8 if len >= 2 && n.mgmt_ip.is_none() => {
                let alen = v[0] as usize; // subtype + address
                if alen >= 2 && v.len() > alen {
                    n.mgmt_ip = ip_from(v[1], &v[2..1 + alen]);
                }
            }
            _ => {}
        }
    }
    (!n.chassis_id.is_empty()).then_some(n)
}

/// Parse an Ethernet (802.3 + LLC/SNAP) frame carrying CDP.
pub(crate) fn parse_cdp(frame: &[u8]) -> Option<Neighbor> {
    if frame.len() < 26 || frame[0..6] != CDP_DST || frame[14..17] != [0xaa, 0xaa, 0x03] || frame[17..20] != [0, 0, 0x0c] || frame[20..22] != [0x20, 0x00] {
        return None;
    }
    let mut n = Neighbor { protocol: "CDP".into(), src_mac: fmt_mac(&frame[6..12]), ttl: frame[23] as i32, ..Default::default() };
    let mut p = 26;
    let (mut platform, mut version) = (None, None);
    while p + 4 <= frame.len() {
        let t = u16::from_be_bytes([frame[p], frame[p + 1]]);
        let len = u16::from_be_bytes([frame[p + 2], frame[p + 3]]) as usize;
        if len < 4 {
            break;
        }
        let v = frame.get(p + 4..p + len)?;
        p += len;
        match t {
            0x0001 => n.chassis_id = text(v)?,
            0x0002 if v.len() >= 4 && n.mgmt_ip.is_none() => {
                // count, then: proto type, proto len, proto, addr len (2), addr
                let mut q = 4;
                let count = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
                for _ in 0..count.min(16) {
                    let plen = *v.get(q + 1)? as usize;
                    let proto = v.get(q + 2..q + 2 + plen)?;
                    let alen = u16::from_be_bytes([*v.get(q + 2 + plen)?, *v.get(q + 3 + plen)?]) as usize;
                    let addr = v.get(q + 4 + plen..q + 4 + plen + alen)?;
                    if proto == [0xcc] && alen == 4 {
                        n.mgmt_ip = ip_from(1, addr);
                        break;
                    }
                    q += 4 + plen + alen;
                }
            }
            0x0003 => n.port_id = text(v),
            0x0004 if v.len() == 4 => {
                let c = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
                let mut caps: Vec<String> = vec![];
                for (bit, name) in [(0x01, "router"), (0x0e, "switch"), (0x10, "station"), (0x40, "repeater"), (0x80, "phone")] {
                    if c & bit != 0 {
                        caps.push(name.into());
                    }
                }
                n.capabilities = caps;
            }
            // only the first line of the (long, multi-line) software version
            0x0005 => version = text(v.split(|b| *b == b'\n').next().unwrap_or(v)),
            0x0006 => platform = text(v),
            _ => {}
        }
    }
    // the device id is the name shown by Cisco tools
    n.name = Some(n.chassis_id.clone());
    n.description = match (platform, version) {
        (Some(p), Some(v)) => Some(format!("{p} – {v}")),
        (p, v) => p.or(v),
    };
    (!n.chassis_id.is_empty()).then_some(n)
}

/// Store an announcement; returns true when the device was seen for the first time.
pub(crate) async fn store_neighbor(db: &PgPool, log: &EventLog, n: &Neighbor, iface: &str, now: DateTime<Utc>) -> Result<bool, sqlx::Error> {
    let inserted: bool = sqlx::query_scalar(
        "INSERT INTO lldp_neighbors(protocol, chassis_id, src_mac, name, description, port_id, port_desc, mgmt_ip, capabilities, ttl, interface, first_seen, last_seen)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12)
         ON CONFLICT (protocol, chassis_id) DO UPDATE SET src_mac=EXCLUDED.src_mac, name=EXCLUDED.name, description=EXCLUDED.description,
            port_id=EXCLUDED.port_id, port_desc=EXCLUDED.port_desc, mgmt_ip=COALESCE(EXCLUDED.mgmt_ip, lldp_neighbors.mgmt_ip),
            capabilities=EXCLUDED.capabilities, ttl=EXCLUDED.ttl, interface=EXCLUDED.interface, last_seen=EXCLUDED.last_seen
         RETURNING (xmax = 0)",
    )
    .bind(&n.protocol)
    .bind(&n.chassis_id)
    .bind(&n.src_mac)
    .bind(&n.name)
    .bind(&n.description)
    .bind(&n.port_id)
    .bind(&n.port_desc)
    .bind(&n.mgmt_ip)
    .bind(&n.capabilities)
    .bind(n.ttl)
    .bind(iface)
    .bind(now)
    .fetch_one(db)
    .await?;
    if inserted {
        let kind = if n.capabilities.is_empty() { "device".to_string() } else { n.capabilities.join(", ") };
        log.write(
            "NEIGHBOR",
            &format!(
                "Network device discovered via {}: {} ({kind}{}, MAC {}){}",
                n.protocol,
                n.name.as_deref().unwrap_or(&n.chassis_id),
                n.mgmt_ip.as_deref().map(|i| format!(", IP {i}")).unwrap_or_default(),
                n.src_mac,
                n.port_id.as_deref().map(|p| format!(" – this server is connected to its port {p}")).unwrap_or_default(),
            ),
        );
    }
    Ok(inserted)
}

/// Neighbors with the device of the scan they belong to (same MAC or IP).
pub(crate) async fn list_neighbors(State(st): State<AppState>) -> ApiResult {
    let timeout = load_settings(&st.db).await.lldp_timeout;
    let rows = sqlx::query(
        "SELECT n.protocol, n.chassis_id, n.src_mac, n.name, n.description, n.port_id, n.port_desc, n.mgmt_ip, n.capabilities,
                n.interface, n.first_seen, n.last_seen, n.last_seen + make_interval(secs => $1) > now() AS active,
                (SELECT d.id FROM devices d WHERE d.mac = n.src_mac OR d.mac = n.chassis_id OR (n.mgmt_ip IS NOT NULL AND d.ip = n.mgmt_ip)
                 ORDER BY (d.mac = n.src_mac) DESC LIMIT 1) AS device_id
         FROM lldp_neighbors n ORDER BY active DESC, n.name NULLS LAST, n.chassis_id",
    )
    .bind(timeout.max(1) as f64)
    .fetch_all(&st.db)
    .await?;
    let v: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "protocol": r.get::<String,_>(0), "chassis_id": r.get::<String,_>(1), "mac": r.get::<String,_>(2),
                "name": r.get::<Option<String>,_>(3), "description": r.get::<Option<String>,_>(4),
                "port_id": r.get::<Option<String>,_>(5), "port_desc": r.get::<Option<String>,_>(6),
                "ip": r.get::<Option<String>,_>(7), "capabilities": r.get::<Vec<String>,_>(8),
                "interface": r.get::<Option<String>,_>(9), "first_seen": r.get::<DateTime<Utc>,_>(10),
                "last_seen": r.get::<DateTime<Utc>,_>(11), "active": r.get::<bool,_>(12), "device_id": r.get::<Option<i32>,_>(13),
            })
        })
        .collect();
    let status = if timeout == 0 { "switched off in Settings".to_string() } else { st.lldp_status.lock().unwrap().clone() };
    Ok(Json(json!({"listening": status == "listening", "status": status, "timeout": timeout, "neighbors": v})).into_response())
}

// ---------------- raw socket listener ----------------

struct RawSocket(std::os::fd::OwnedFd);

impl RawSocket {
    fn open(proto: u16) -> std::io::Result<Self> {
        use std::os::fd::FromRawFd;
        // SAFETY: plain socket(2) call; the returned descriptor is owned by OwnedFd
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, proto.to_be() as i32) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(RawSocket(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }))
    }

    /// Blocking receive: (frame length, interface name).
    fn recv(&self, buf: &mut [u8]) -> std::io::Result<(usize, String)> {
        use std::os::fd::AsRawFd;
        // SAFETY: buffers and lengths are valid for the duration of the calls
        unsafe {
            let mut addr: libc::sockaddr_ll = std::mem::zeroed();
            let mut alen = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            let n = libc::recvfrom(
                self.0.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
                &mut addr as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                &mut alen,
            );
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
            let iface = if libc::if_indextoname(addr.sll_ifindex as u32, name.as_mut_ptr()).is_null() {
                format!("if{}", addr.sll_ifindex)
            } else {
                std::ffi::CStr::from_ptr(name.as_ptr()).to_string_lossy().into_owned()
            };
            Ok((n as usize, iface))
        }
    }
}

/// Listen for LLDP and CDP announcements and store them. Runs for the lifetime of the app.
/// Receive frames of one protocol; a socket error re-opens the socket after a pause instead of
/// ending the thread. Returns only when the app no longer takes frames.
fn receive_loop(proto: u16, mut sock: RawSocket, parse: fn(&[u8]) -> Option<Neighbor>, tx: tokio::sync::mpsc::Sender<(Neighbor, String)>) {
    let mut buf = vec![0u8; 9216];
    loop {
        match sock.recv(&mut buf) {
            Ok((n, iface)) => {
                if let Some(nb) = parse(&buf[..n]) {
                    // a full channel (DB slow, announcement storm): drop the frame, the device repeats it
                    if let Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) = tx.try_send((nb, iface)) {
                        return;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                tracing::error!("lldp socket {proto:04x}: {e} – reopening in 30 s");
                loop {
                    std::thread::sleep(Duration::from_secs(30));
                    if tx.is_closed() {
                        return;
                    }
                    match RawSocket::open(proto) {
                        Ok(s) => {
                            sock = s;
                            break;
                        }
                        Err(e) => tracing::error!("lldp socket {proto:04x}: {e}"),
                    }
                }
            }
        }
    }
}

/// Listen for LLDP and CDP announcements and store them. Runs for the lifetime of the app.
pub(crate) async fn lldp_listener(st: AppState) {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(Neighbor, String)>(256);
    let mut started = 0;
    let mut errors = vec![];
    for (proto, parse) in [(ETH_P_LLDP, parse_lldp as fn(&[u8]) -> Option<Neighbor>), (ETH_P_802_2, parse_cdp)] {
        match RawSocket::open(proto) {
            Ok(sock) => {
                let tx = tx.clone();
                if std::thread::Builder::new().name(format!("lldp-{proto:04x}")).spawn(move || receive_loop(proto, sock, parse, tx)).is_ok() {
                    started += 1;
                }
            }
            Err(e) => errors.push(e.to_string()),
        }
    }
    drop(tx);
    let status = if started > 0 {
        "listening".to_string()
    } else {
        format!("not available: {} (needs network_mode: host and the NET_RAW capability)", errors.first().cloned().unwrap_or_default())
    };
    tracing::info!("LLDP/CDP listener: {status}");
    *st.lldp_status.lock().unwrap() = status;
    // the on/off setting is read at most every 30 s, not per received frame
    let mut timeout: Option<(std::time::Instant, i64)> = None;
    while let Some((n, iface)) = rx.recv().await {
        let t = match timeout {
            Some((at, v)) if at.elapsed() < Duration::from_secs(30) => v,
            _ => {
                let v = load_settings(&st.db).await.lldp_timeout;
                timeout = Some((std::time::Instant::now(), v));
                v
            }
        };
        if t == 0 {
            continue; // switched off in the settings
        }
        if let Err(e) = store_neighbor(&st.db, &st.log, &n, &iface, Utc::now()).await {
            tracing::error!("store neighbor: {e}");
        }
    }
    *st.lldp_status.lock().unwrap() = "stopped (all receive threads ended)".into();
    tracing::error!("LLDP/CDP listener stopped");
}
