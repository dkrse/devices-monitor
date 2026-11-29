# Devices Monitor

A small self-hosted web app that continuously watches your local network and shows **which devices are connected and for how long** – today, this week, this month, this year or any other period – with statistics, an event log, ping monitoring and Wake-on-LAN.

Written in **Rust** (Axum + SQLx), stores data in **PostgreSQL**, runs in **Docker**.

> Screenshots use demo data; MAC addresses and IP host parts are masked.

![Overview](docs/screenshots/02-overview.png)

## Features

- **Continuous network scanning** with `nmap` ARP ping (default pause 60 s between scans, minimum 10 s, network `192.168.1.0/24`); any number of user-defined networks (CIDR).
- **Devices identified by MAC address** – the IP may change, name, note and history stay with the device.
- **Connected time** per device for today / this week / month / year / last 24 h / 7 d / 30 d / all time.
- **Device detail**: custom name, note, **complete statistics** (connected time & availability per period, sessions, active days, hour-of-day and weekday profiles, ping), hourly / daily / weekly / monthly history, **day timeline** (00–24 h), recent sessions and **per-device CSV download**.
- **Statistics**: online now, known / new / unknown devices, online devices in the last 24 h, activity by hour of day, devices and connected hours per day, longest connected devices, vendors.
- **Known / unknown devices** – new devices are flagged until you approve them.
- **Random (private) MAC detection**, filter *random MAC only*, **bulk delete** of shown devices and optional **automatic cleanup** of unknown devices not seen for N days.
- **IP history** per device (with other devices that used the same IP), `IP_CHANGE` log events and an **IP conflict** tag when two MACs answer with the same IP in one scan.
- **Event log** (`events.log` + *Log* tab): new device, online / offline of watched devices, ping down / up, IP change, wake, scan stalled / resumed.
- **Ping monitoring** for selected devices: latency, availability for 24 h / 7 d / 30 d, down / up events.
- **Network devices via LLDP / CDP**: managed switches, access points, routers and IP phones that announce themselves (interval set on the device, typically 30 s) are listed on the *Networks* page (type, IP, MAC, the port this server is connected to) and get a badge in the device list. Settings: active while heard within N seconds (default 120), 0 = do not listen. Unmanaged switches send nothing and cannot be discovered.
- **Internet monitoring** (*Internet* tab; *Settings → Internet monitoring*: on / off, interval, 1–5 IP addresses to ping – default 1.1.1.1, 8.8.8.8 – and the host name for the DNS check): availability for 24 h / 7 d / 30 d, response time and lost checks chart, last check (router, every ping target, DNS), outages with start, end, duration and cause (*router does not respond* vs. *internet provider*, DNS-only outages); an outage needs 2 failed checks in a row; `INTERNET` log events.
- **Open ports** per device (device detail): periodic TCP scan of the 100 most common ports of online devices (interval in hours in Settings, 0 = off) + *Scan ports now*; links to web interfaces, *insecure* badge for telnet / FTP / ADB / VNC / RDP; new and closed ports are logged (`PORT`).
- **Router MAC watch**: if another MAC answers for the router IP, or several at once, a `SECURITY` event is logged (possible ARP spoofing / second router).
- **Wake-on-LAN** – manual, **once at a date and time** or **weekly** (time + days of the week). A wake more than 10 min late (app was down) is skipped. One-time schedules are removed once their date has passed (logged).
- **Backup / restore** as a **ZIP archive** with everything: settings, names, notes, flags, networks, wake schedules, user accounts (password hashes) and the history of a chosen period (sessions, ping results, IP history, scans, event log). Restore from an uploaded file or directly from a stored backup; missing history is added, existing data is kept, restoring twice changes nothing.
- **Automatic backup** daily / weekly (default) / monthly / never into a directory chosen in Settings (server-side directory picker; default `/data/backups` or `BACKUP_DIR`). History period: last 7 / 30 / 90 / 365 days or everything. Backups are **never deleted automatically**. In Docker only mounted directories (e.g. `/data`) survive a rebuild.
- **Log → device**: log entries link to the device they are about (by MAC, device id or IP).
- **Health check** `/api/health` (public, HTTP 200 / 503) and a **scan watchdog** that logs when scanning stalls.
- **CSV export** (opens correctly in Excel, formula-injection safe).
- **Light / dark theme**, accent colour presets, pagination with separate rows per page for devices and log.
- Login with password change, dates in `dd-mm-yyyy` format.

## Screenshots

| | |
|---|---|
| ![Overview](docs/screenshots/02-overview.png) **Overview** – online now, known / new / unknown devices, charts, longest connected, vendors | ![Internet](docs/screenshots/14-internet.png) **Internet** – availability 24 h / 7 d / 30 d, response time and lost checks, last check per target, outages with cause |
| ![Devices](docs/screenshots/03-devices.png) **Devices** – status, connected time, badges (watch, ping, wake, access point / switch / router, unknown, random MAC, IP conflict, ping down), filters, *Approve / Delete shown* | ![Device detail](docs/screenshots/04-device-detail.png) **Device detail** of a phone with a random MAC – actions, tip to turn off the private MAC, wake schedule, **IP history** with other devices that used the same IP, statistics |
| ![Device statistics](docs/screenshots/05-device-statistics.png) **Workday PC** – wake schedules, **open ports** (*insecure* RDP), IP history, hour-of-day / weekday profile, day timeline, connected time, recent sessions (24 h) | ![Wake schedule](docs/screenshots/11-wake-schedule.png) **Scheduled Wake-on-LAN** – once (`dd-mm-yyyy hh:mm`) or weekly (time + days), next / last run |
| ![Log](docs/screenshots/07-log.png) **Event log** – new device, online / offline, ping, IP change, wake, system; *device* link opens the device | ![Settings](docs/screenshots/08-settings.png) **Settings** – scanning, port scan, LLDP, cleanup, **internet monitoring** (on / off, interval, ping targets, DNS name), status, backup, account, appearance |
| ![Backup](docs/screenshots/12-backup.png) **Backup** – ZIP archive with everything, daily / weekly / monthly / never, history period, stored backups with download / restore | ![Directory picker](docs/screenshots/13-directory-picker.png) **Choosing the backup directory** on the server |
| ![Networks](docs/screenshots/06-networks.png) **Networks** + network devices announced via LLDP / CDP | ![Light theme](docs/screenshots/10-light-theme.png) **Light theme** (violet accent) |
| ![Change password](docs/screenshots/09-change-password.png) **Change password** | ![Login](docs/screenshots/01-login.png) **Sign in** |

Screenshots use fictional demo data; IP addresses and MACs are masked.

## Quick start

Requirements: Docker with Compose, a running PostgreSQL server with an (empty) database – the app creates its tables itself.

```bash
git clone <repo> devices-monitor && cd devices-monitor
cp .env.example .env          # set DATABASE_URL (user, password, host, database)
docker compose up -d --build
```

Open **http://&lt;server&gt;:8011** and sign in with **`admin` / `admin`** – then change the password in *Settings → Account*.

### Configuration (`.env`)

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | – (required) | `postgres://user:password@host:5432/devices` |
| `BIND` | `0.0.0.0:8011` | listen address |
| `APP_TZ` | `Europe/Bratislava` | time zone for days / weeks / months in statistics |
| `LOG_FILE` | `/data/events.log` | event log file (mounted to `./data` by compose) |
| `RUST_LOG` | `info` | log level |

Everything else is configured in the web UI (*Settings*): scan interval, after how many missed scans a device is offline, history retention, ping interval and ping-failure threshold, and appearance (theme, accent colour, rows per page for devices and for the log) – all saved automatically on change.

### Why `network_mode: host`

ARP scanning (and therefore MAC addresses) only works from inside the LAN, so the container uses the host network and the `NET_RAW` / `NET_ADMIN` capabilities. Consequently the database is reached via `127.0.0.1` and the app listens directly on port 8011 of the host.

## Network impact

**In short** (measured on a real home network with all checks of 0.19, details below): the app generates **≈ 5 kbit/s** in normal operation and ≈ 50 kbit/s during the ≈ 20 s daily port scan; latency of routers, access points, cameras and Wi-Fi IoT devices **does not change** during device scans or port scans, and **0 of ≈ 14 400 pings were lost**.

Scanning is deliberately gentle:

- the device scan uses ARP requests only on the local segment;
- `nmap` options `--max-rate 50 --max-parallelism 16 --max-retries 1` → a `/24` scan sends ~515 small ARP requests (most addresses are unused and get one retry) in ~11 s, i.e. ~22 kB;
- reverse-DNS lookups at the router for hosts that are up;
- ping monitoring sends one ICMP echo per watched device per ping interval;
- the *scan interval* is the **pause after a scan**, so scans start every *interval + scan time* (≈ 11 s for a `/24`);
- **internet check** (default every 60 s, can be switched off): one ping to the router and to each target (default 1.1.1.1, 8.8.8.8) and one DNS lookup – a few hundred bytes;
- **port scan** (default every 24 h per online device, 0 = off): TCP SYN to the 100 most common ports, `--max-rate 100 --max-retries 1`, measured ≈ 190 packets per device (SYN + answers), all devices in ≈ 20 s. Some IDS / security software may report this as a port scan;
- the **LLDP / CDP** listener only listens and sends nothing.

### Measured (device scan only, 28-11-2026)

Measured on a real home network (wired gigabit server, `/24`, ~20 devices online incl. Wi-Fi cameras and ESP IoT devices) on 28-11-2026.
Traffic was captured with `tcpdump` on the server; latency was measured with `ping -i 0.5` to five devices for the whole time and split into samples taken **during** a scan and **between** scans (scan start / end from the `scans` table).

**Traffic of the app** (ARP requests + replies, reverse DNS):

| Scan interval | Duration | Scans | Scan starts every | Scan length | ARP requests / scan | Traffic | Peak |
|---|---|---|---|---|---|---|---|
| 20 s | 15 min | 29 | 31.5 s | 11.0 s | ~515 | 904 B/s ≈ 7.2 kbit/s | 76 packets/s |
| 10 s | 15 min | 42 | 21.4 s | 11.3 s | ~515 | 1 276 B/s ≈ 10.2 kbit/s | – |

On a 1 Gbit/s link that is ~0.001 % of the capacity. With the default 60 s interval the traffic is roughly a third of the 20 s value.

**Latency (ping) during vs. between scans** – 10 s interval, 15 min, ~1 790 samples per device:

| Device | Between scans: median / p95 / p99 | During a scan: median / p95 / p99 | Lost |
|---|---|---|---|
| Router (wired) | 0.71 / 0.90 / 1.00 ms | 0.65 / 0.84 / 0.95 ms | 0 / 0 |
| NAS (wired) | 0.38 / 0.70 / 0.71 ms | 0.34 / 0.66 / 0.70 ms | 0 / 0 |
| Wi-Fi access point | 0.41 / 0.70 / 0.71 ms | 0.34 / 0.66 / 0.70 ms | 0 / 0 |
| ESP IoT device (Wi-Fi) | 1.75 / 3.87 / 4.98 ms | 1.64 / 4.00 / 5.42 ms | 0 / 1 |
| IP camera | 0.49 / 0.70 / 0.76 ms | 0.44 / 0.69 / 1.00 ms | 0 / 0 |

The 20 s run (8 min, ~950 samples per device) gave the same picture with no lost packets.
**Result: no measurable effect** – latency during a scan is the same as between scans (differences of a few hundredths of a millisecond are noise), and of ~13 700 pings exactly one was lost (ESP device, which also shows 70–80 ms spikes without any scan).
Not measured: throughput (would need a second test host) and the battery impact on sleeping Wi-Fi devices, which have to receive the ARP broadcasts.

### Measured again with all checks of 0.19 (29-11-2026)

Same network (~18 devices online), version 0.19 with the default settings: device scan every 60 s, internet check every 60 s, port scan every 24 h.
Two runs: **15 min of normal operation** with one periodic port scan (16 devices, 20 s), and **7 min with the port scan running back to back** (14 scans, port scan active 237 s of 423 s) to get enough latency samples during a port scan.
Scripts: [`tools/network-impact`](tools/network-impact).

**Traffic of the app, normal operation (15 min):**

| Traffic | Packets | Average |
|---|---|---|
| Device scan (ARP) | 6 958 | 3.1 kbit/s |
| Port scan – SYN + answers (one scan of 16 devices, ≈ 190 packets per device) | 2 958 | 1.7 kbit/s (during the 20 s of the scan ≈ 77 kbit/s, peak 100 packets/s) |
| DNS (internet check + reverse DNS of the scan) | 473 | 0.4 kbit/s |
| Internet check (ping to 1.1.1.1 / 8.8.8.8) | 60 | 0.1 kbit/s |
| **Total** | | **≈ 5.2 kbit/s** |

While a port scan is running the app sends ≈ 50 kbit/s (peaks up to 182 packets/s in one second); a port scan of all devices runs once per 24 h and takes ≈ 20 s.

**Latency (ping every 0.5 s) idle vs. during a port scan vs. during a device scan** – back-to-back port scans, ~290 / ~485 / ~59 samples per device:

| Device | Idle: median / p95 / p99 | During a port scan | During a device scan | Lost |
|---|---|---|---|---|
| Router (wired) | 0.69 / 0.89 / 0.95 ms | 0.54 / 0.75 / 0.82 ms | 0.64 / 0.79 / 0.83 ms | 0 |
| Wi-Fi access point | 0.44 / 0.68 / 0.69 ms | 0.36 / 0.45 / 0.48 ms | 0.38 / 0.65 / 0.68 ms | 0 |
| ESP IoT device (Wi-Fi) | 1.72 / 2.84 / 4.41 ms | 1.56 / 3.37 / 5.00 ms | 1.64 / 4.12 / 4.56 ms | 0 |
| IP camera 1 | 1.73 / 2.41 / 2.91 ms | 1.64 / 2.51 / 3.09 ms | 1.69 / 2.45 / 2.61 ms | 0 |
| IP camera 3 | 0.64 / 1.35 / 1.94 ms | 0.51 / 1.26 / 1.74 ms | 0.52 / 0.85 / 1.22 ms | 0 |

The 15-min run gave the same picture (router 0.72 / 0.91 ms idle vs. 0.55 / 0.74 ms during the port scan, 0 lost of ~6 000 pings).
**Result: no measurable slowdown** – medians during a port scan are even slightly lower (the server's NIC / CPU stays in a busier, lower-latency state), the p95 / p99 of the Wi-Fi ESP device moves by about half a millisecond, which is within its normal variation, and **not a single ping of ~8 400 + ~6 000 was lost**. The internet check and the LLDP listener (only listens) add nothing noticeable.

## Performance

Measured with a synthetic database of **500 devices and one year of history** (365 k sessions, 2.6 M ping results, 900 k scans, 525 k internet checks), median of 5 requests:

| Request | Time |
|---|---|
| Device list – today / all time / this year | 30 / 83 / 129 ms |
| Overview statistics | 79 ms |
| Device statistics, ping, CSV | 33–64 ms |
| Internet tab (24 h / 30 days) | 17 / 55 ms |
| CSV export of all devices (all time) | 83 ms |
| Backup archive with 30 days of history (12 MB) | ≈ 3 s |
| Recording one scan of 500 hosts | ≈ 0.3 s |

Old rows are deleted hourly in batches of 20 000 (short locks also after a long downtime).

## How it works

```
nmap -sn (ARP) ──► record_scan ──► devices (keyed by MAC)
   every N s                    └► presence (start/end sessions; extended while seen,
                                    new session after N missed scans)
ping -c1 ─────────► record_ping ──► ping_results, PING_DOWN / PING_UP
events ───────────► data/events.log
Axum API + single-page UI (static/index.html)
```

- A device is *online* while it was seen within `scan interval × missed scans + 15 s`.
- Connected time = sum of session overlaps with the selected period.

## API

All endpoints (except `POST /api/login` and `/`) require the session cookie.

| Method | Path | |
|---|---|---|
| POST | `/api/login`, `/api/logout`, `/api/password` | auth |
| GET | `/api/devices?period=day\|week\|month\|year\|24h\|7d\|30d\|all&network=ID` | device list with connected time |
| PUT / DELETE | `/api/devices/:id` | `alias`, `note`, `watch`, `ping`, `approved` (partial update) |
| GET | `/api/devices/:id/history?group=hour\|day\|week\|month` | connected time buckets |
| GET | `/api/devices/:id/timeline?date=YYYY-MM-DD` | sessions of one day |
| GET | `/api/devices/:id/sessions`, `/api/devices/:id/ping` | sessions, ping statistics |
| GET | `/api/devices/:id/stats`, `/api/devices/:id/export.csv` | complete device statistics (JSON / CSV) |
| POST | `/api/devices/:id/wake` | Wake-on-LAN |
| POST | `/api/devices/approve` `{ids, approved}` | bulk approve |
| POST | `/api/devices/delete` `{ids}` | bulk delete |
| GET | `/api/devices/:id/ips` | IP history |
| GET / POST | `/api/devices/:id/wake-schedules` `{once_at}` or `{time:"HH:MM", days:[1..7]}` | wake schedules (1 = Mon) |
| PUT / DELETE | `/api/wake-schedules/:id` `{enabled}` | enable / disable, delete |
| GET | `/api/backup.zip?days=N` | full backup archive (0 = whole history) |
| GET / POST | `/api/backup`, `/api/restore` | settings-only JSON / restore (`application/zip` or `application/json`) |
| POST | `/api/backups/:name/restore` | restore a stored backup |
| GET | `/api/backups`, `/api/backups/:name` | automatic backups: list / download |
| GET / PUT | `/api/backup-settings` `{frequency, dir, history_days}` | automatic backup settings |
| POST | `/api/backups/run` | write a backup now |
| GET | `/api/fs/dirs?path=` | directory picker (sub-directories on the server) |
| GET | `/api/neighbors` | network devices announced via LLDP / CDP + listener status |
| GET | `/api/internet?hours=24\|168\|720` | internet status, availability, latency series, outages, router |
| GET / POST | `/api/devices/:id/ports`, `/api/devices/:id/portscan` | open ports / scan now |
| GET / PUT | `/api/internet-settings` `{enabled, interval, targets, dns_name}` | internet check settings |
| GET (public) | `/api/health` | 200 OK / 503 (DB down or scanning stalled) |
| GET | `/api/stats`, `/api/export.csv`, `/api/log`, `/api/log/download` | statistics, CSV, log |
| GET / POST / PUT / DELETE | `/api/networks[/:id]`, `/api/settings`, `/api/scan` | configuration |
| GET (public) / PUT | `/api/ui` | theme, accent colour, rows per page |

## Development & tests

```bash
./run-tests.sh            # frontend helper tests (node) + unit + integration tests (rust container)
./run-tests.sh ping       # filter by test name
```

Integration tests use a separate database `devices_test` (created automatically, **wiped on every test**). They cover authentication, networks, MAC-based identity, sessions and connected time, statistics, timeline, ping statistics and alerts, approval, merging, CSV, event log, settings and a performance guard with one year of synthetic history.

Project layout:

```
src/main.rs       API, scanner, pinger, statistics
src/eventlog.rs   events.log writer / reader
src/tests.rs      backend tests
tests/ui.test.js  frontend helper tests
static/index.html single-page UI (no build step, no external dependencies)
```

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE) © 2026 krse
