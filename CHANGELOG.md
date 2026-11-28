# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.7.0] – 2026-11-28 — Performance & stability

### Changed
- PostgreSQL JIT disabled for the app's connections. JIT compilation cost ~240 ms per statistics query while the query itself ran in ~10 ms; `/api/stats` with a year of history went from ~240 ms to ~20–40 ms.
- The 30-day daily statistics query no longer range-joins every day against the whole history (new `presence(end_ts)` index, sessions split per day with `LATERAL`).
- Each scan is stored in a single database transaction (one commit instead of ~4 per host); events are written to the log only after the commit.
- All settings are loaded with one query instead of up to eight per request.
- "Activity by hour of day" is cached for 5 minutes (cleared when settings are saved).
- The Log tab reads only the last 2 MB of `events.log` and no longer blocks event writing.
- Password verification runs off the async worker threads.
- At most 32 pings run at the same time.
- Frontend: window-resize redraws are debounced; auto-refresh pauses while the browser tab is hidden.
- Header icon is an inline SVG (the emoji did not render without an emoji font).

### Fixed
- Online-devices charts counted a network twice when it was scanned twice within the same minute (e.g. after "Scan now").
- `nmap` and `ping` had no timeout — a hung `nmap` would have stopped scanning forever (now 10 min / 30 s per host / 5 s).
- CSV export: values starting with `=`, `+`, `-`, `@` (e.g. a crafted DNS hostname) are neutralised against spreadsheet formula injection.
- "Download .log" link was not styled as a button.

### Added
- Failed logins are delayed by 400 ms.
- The app retries the database connection on start-up (up to 60 s) instead of crashing.
- Graceful shutdown on SIGTERM (`docker stop` takes ~0.1 s instead of 10 s).
- Tests for all of the above, including a performance guard with one year of synthetic history.

## [0.6.0] – 2026-11-28 — Approval, random MACs, ping alerts

### Added
- **Known / unknown devices**: every new device is *unknown* until approved; "unknown" badge, "unknown only" filter, *Unknown* tile on the overview, "Approve shown" bulk action.
- **Random (locally administered) MAC detection** with a "random MAC" badge; noted in `NEW` log entries.
- **Merge devices**: history, ping data, name, note and flags move to the target device; the merged MAC is remembered, so later sightings count for the target device. Overlapping sessions are coalesced. Logged as `MERGE`.
- **Ping down / up events** (`PING_DOWN` after N consecutive failures, `PING_UP` on recovery); "ping down" badge; configurable threshold.

## [0.5.0] – 2026-11-28 — Event log, timeline, ping, CSV

### Added
- Event log file `events.log` (`dd-mm-yyyy HH:MM:SS [KIND] message`, rotated at 10 MB) and a **Log** tab with filter, search and download.
- `NEW` event when a device appears for the first time.
- Per-device "Log online / offline events" (`ONLINE` / `OFFLINE`).
- **Day timeline** (00–24 h bar) in the device detail with date picker.
- **Ping monitoring** per device: last / avg / min / max latency, availability for 24 h / 7 d / 30 d and a 24 h latency chart.
- **CSV export** of the device list for the selected period and network.

### Changed
- "Change password" opens in a modal dialog (from Settings → Account).
- Pages use the full window width.

## [0.4.0] – 2026-11-28 — Date format & tests

### Changed
- All dates are shown as `dd-mm-yyyy`.

### Fixed
- History charts counted empty hours / days as fully connected (`LEAST(NULL, …)` ignores NULL in PostgreSQL).

### Added
- Unit and integration test suite (`./run-tests.sh`).

## [0.3.0] – 2026-11-28 — English UI & Wake-on-LAN

### Changed
- User interface and API messages translated to English.
- Note in the device list is shortened to 10 characters without an icon.

### Added
- **Wake-on-LAN** button (magic packet to the network and global broadcast).

## [0.2.0] – 2026-11-28 — MAC-based identity & notes

### Added
- Notes per device.
- Name and note are bound to the MAC address and survive IP changes.

### Changed
- Gentler scanning: ARP ping only, rate-limited to 50 packets/s.

## [0.1.0] – 2026-11-28 — Initial release

### Added
- Rust / Axum web app in Docker on port 8011, PostgreSQL storage.
- Periodic network scanning with `nmap` (default network `192.168.1.0/24`), user-defined networks.
- Connected time per device for today / week / month / year / custom periods, per-device hourly, daily, weekly and monthly history.
- Statistics: online now, new devices, 24 h timeline, activity by hour, daily totals, top devices, vendors.
- Login (default `admin` / `admin`) with password change.
