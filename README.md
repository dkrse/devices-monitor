# Devices Monitor

A small self-hosted web app that continuously watches your local network and shows **which devices are connected and for how long** – today, this week, this month, this year or any other period – with statistics, an event log, ping monitoring and Wake-on-LAN.

Written in **Rust** (Axum + SQLx), stores data in **PostgreSQL**, runs in **Docker**.

> Screenshots use demo data; MAC addresses and IP host parts are masked.

![Overview](docs/screenshots/02-overview.png)

## Features

- **Continuous network scanning** with `nmap` ARP ping (default every 60 s, network `192.168.1.0/24`); any number of user-defined networks (CIDR).
- **Devices identified by MAC address** – the IP may change, name, note and history stay with the device.
- **Connected time** per device for today / this week / month / year / last 24 h / 7 d / 30 d / all time.
- **Device detail**: custom name, note, **complete statistics** (connected time & availability per period, sessions, active days, hour-of-day and weekday profiles, ping), hourly / daily / weekly / monthly history, **day timeline** (00–24 h), recent sessions and **per-device CSV download**.
- **Statistics**: online now, known / new / unknown devices, online devices in the last 24 h, activity by hour of day, devices and connected hours per day, longest connected devices, vendors.
- **Known / unknown devices** – new devices are flagged until you approve them.
- **Random (private) MAC detection** and **merging** of duplicate devices (phones rotating their MAC).
- **Event log** (`events.log` + *Log* tab): new device, online / offline of watched devices, ping down / up, merges.
- **Ping monitoring** for selected devices: latency, availability for 24 h / 7 d / 30 d, down / up events.
- **Wake-on-LAN**.
- **CSV export** (opens correctly in Excel, formula-injection safe).
- **Light / dark theme**, accent colour presets, pagination with separate rows per page for devices and log.
- Login with password change, dates in `dd-mm-yyyy` format.

## Screenshots

| | |
|---|---|
| ![Devices](docs/screenshots/03-devices.png) **Devices** – status, connected time, badges (watch, ping, unknown, random MAC, ping down), pagination | ![Device detail](docs/screenshots/04-device-detail.png) **Device detail** – complete statistics, CSV download, timeline, ping, history |
| ![Device statistics](docs/screenshots/05-device-statistics.png) **Statistics of a workday device** – hour-of-day / weekday profile, day timeline, sessions | ![Log](docs/screenshots/07-log.png) **Event log** with pagination |
| ![Networks](docs/screenshots/06-networks.png) **Networks** | ![Settings](docs/screenshots/08-settings.png) **Settings** – saved automatically, theme, accent colour, rows per page |
| ![Light theme](docs/screenshots/10-light-theme.png) **Light theme** (violet accent) | ![Change password](docs/screenshots/09-change-password.png) **Change password** |
| ![Login](docs/screenshots/01-login.png) **Sign in** | |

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

Scanning is deliberately gentle and never blocks the network:

- ARP requests only on the local segment – no port scanning, nothing sent to the internet;
- rate-limited to 50 packets/s, max. 16 in parallel, 1 retry → a `/24` scan is ~256 tiny packets (~15 kB) per minute;
- a few reverse-DNS lookups at the router;
- ping monitoring sends one ICMP echo per watched device per interval.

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
- Merged MAC addresses are stored in `device_aliases`, so a rotating private MAC keeps counting for the same device.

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
| POST | `/api/devices/:id/wake`, `/api/devices/:id/merge` `{into}` | Wake-on-LAN, merge |
| POST | `/api/devices/approve` `{ids, approved}` | bulk approve |
| GET | `/api/stats`, `/api/export.csv`, `/api/log`, `/api/log/download` | statistics, CSV, log |
| GET / POST / PUT / DELETE | `/api/networks[/:id]`, `/api/settings`, `/api/scan` | configuration |
| GET (public) / PUT | `/api/ui` | theme, accent colour, rows per page |

## Development & tests

```bash
./run-tests.sh            # frontend helper tests (node) + unit + integration tests (rust container)
./run-tests.sh merge      # filter by test name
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
