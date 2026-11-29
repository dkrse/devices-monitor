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
- **Wake-on-LAN** – manual, **once at a date and time** or **weekly** (time + days of the week). A wake more than 10 min late (app was down) is skipped.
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
| ![Devices](docs/screenshots/03-devices.png) **Devices** – status, connected time, badges (watch, ping, wake, unknown, random MAC, IP conflict, ping down), filters *unknown / random MAC only*, *Approve / Delete shown* | ![Device detail](docs/screenshots/04-device-detail.png) **Device detail** of a phone with a random MAC – actions, tip to turn off the private MAC, wake schedule, **IP history** with other devices that used the same IP, statistics |
| ![Device statistics](docs/screenshots/05-device-statistics.png) **Statistics of a workday device** – wake schedules, hour-of-day / weekday profile, day timeline, connected time, recent sessions (24 h) | ![Wake schedule](docs/screenshots/11-wake-schedule.png) **Scheduled Wake-on-LAN** – once (`dd-mm-yyyy hh:mm`) or weekly (time + days), next / last run |
| ![Log](docs/screenshots/07-log.png) **Event log** – new device, online / offline, ping, IP change, wake, system; *device* link opens the device | ![Settings](docs/screenshots/08-settings.png) **Settings** – scanning, cleanup of unknown devices, status (health), backup, account, appearance |
| ![Backup](docs/screenshots/12-backup.png) **Backup** – ZIP archive with everything, daily / weekly / monthly / never, history period, stored backups with download / restore | ![Directory picker](docs/screenshots/13-directory-picker.png) **Choosing the backup directory** on the server |
| ![Networks](docs/screenshots/06-networks.png) **Networks** | ![Light theme](docs/screenshots/10-light-theme.png) **Light theme** (violet accent) |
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

Scanning is deliberately gentle:

- ARP requests only on the local segment – no port scanning, nothing sent to the internet;
- `nmap` options `--max-rate 50 --max-parallelism 16 --max-retries 1` → a `/24` scan sends ~515 small ARP requests (most addresses are unused and get one retry) in ~11 s, i.e. ~22 kB;
- reverse-DNS lookups at the router for hosts that are up;
- ping monitoring sends one ICMP echo per watched device per ping interval;
- the *scan interval* is the **pause after a scan**, so scans start every *interval + scan time* (≈ 11 s for a `/24`).

### Measured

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
