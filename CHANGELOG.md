# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.10.2] – 2026-11-28 — Network impact measured

### Added
- **Network impact measurement** in the README: traffic captured with `tcpdump` and ping latency to five devices during vs. between scans, at 20 s and 10 s scan intervals (15 min each). Result: ~7–10 kbit/s, no measurable latency increase, 1 lost ping of ~13 700.
- Test for the new minimum scan interval.

### Changed
- Minimum scan interval lowered from 15 s to 10 s.

### Fixed
- README described the network load inaccurately: a `/24` scan sends ~515 ARP requests (not ~256), the 50 packets/s limit is an average (peaks of 76/s were measured), and the scan interval is the pause *after* a scan, not the time between scan starts.

## [0.10.1] – 2026-11-28 — Screenshots

### Changed
- New screenshots (demo data, MAC addresses and IP host parts masked): device detail with statistics, device statistics of a workday device, pagination, auto-saving settings with accent colours, light theme.
- README screenshot gallery updated.

### Fixed
- Values in the device statistics boxes wrapped onto two lines (e.g. "23 h 59 / min").

## [0.10.0] – 2026-11-28 — Device statistics & CSV

### Added
- **Complete statistics in the device detail**: connected time and availability for every period (today … all time), number of sessions (total / 30 days), average, longest and shortest session, active days and average per active day, busiest day, 30-day ping summary, average per hour of day (30 days) and per weekday (12 weeks) charts.
- **Download CSV** in the device detail: device info, all of the statistics above, daily totals, hour-of-day and weekday profiles and every recorded session (`GET /api/devices/:id/export.csv`, statistics as JSON at `GET /api/devices/:id/stats`).
- Tests for statistics (periods, availability, sessions, profiles, ping, merged devices, new device), the device CSV (sections, escaping, formula guard, `dd-mm-yyyy`), 404 / auth, performance with a year of history and the dialog.

### Fixed
- Opening another device while the previous one was still loading could show the previous device's timeline, history, ping or sessions.
- Times in `events.log` and CSV files used the container's `TZ`, while statistics used `APP_TZ`; the app now uses `APP_TZ` for both (and compose passes it as `TZ`).

## [0.9.1] – 2026-11-28 — Separate page sizes, fixes

### Changed
- **Rows per page are set separately for Devices (default 50) and Log (default 100).** `/api/ui` is `{theme, devices_page_size, log_page_size, accent}`; the old single `page_size` is still accepted and applied to both.
- `PUT /api/ui` is a partial update (only the sent fields change) and returns the stored value.

### Fixed
- Auto-save started a full network scan on every changed settings field – now only when the scan interval changes; the hourly-activity cache is cleared only when the offline grace period changes.
- Quick successive appearance changes (e.g. theme then accent) could overwrite each other – saves are queued and each sends only its own field.
- Coming back to the browser tab refreshed Settings and overwrote a value being typed.
- Changing one page size no longer resets the current page of the other list.

### Added
- Tests: independent / partial / legacy page sizes, invalid stored values, rescan only on interval change, cache invalidation, frontend page-size handling.

## [0.9.0] – 2026-11-28 — Auto-saving settings, accent colours

### Changed
- **Settings save automatically** – no Save buttons; every change is stored at once (number fields on Enter / leaving the field), confirmed by a toast; an invalid value is reported and put back.
- Button colours replaced by **accent colour presets** (violet, blue, cyan, teal, green, amber, orange, rose, red, slate) in the style of the photoalbum app: gradient primary buttons, neutral secondary buttons, soft danger buttons; the accent also colours tabs, inputs, checkboxes and charts.
- Theme is chosen with a Dark / Light switch. `/api/ui` is now `{theme, page_size, accent}`; values stored by 0.8.x are upgraded automatically.

## [0.8.1] – 2026-11-28 — Bug fixes

### Fixed
- Changing the password now signs out all other sessions of the user; password hashing / verification no longer blocks async workers and a wrong current password is delayed like a failed login.
- Ping monitoring no longer pings a stale IP that has since been taken by another device (which caused wrong latency and false "ping up" events).
- Log tab right after a log rotation showed (almost) nothing – it now also reads the end of `events.log.1`.
- Saving a network with an empty name stored an empty name (now defaults to the CIDR, like when adding); changing a network triggers a scan.
- `PUT` / `DELETE` of a non-existent device or network returned 200 – now 404.
- Device detail crashed when the device had been deleted meanwhile.
- Light theme: the secondary-button colour follows the theme when switching (instead of staying dark).
- `run-tests.sh` contained the database password – it is now derived from `DATABASE_URL` in `.env`.

### Added
- 10 new backend tests (session sign-out, 404s, network rename / rescan, stale-IP ping, log rotation, single-line log messages, log limit, network filter, index page) and 17 frontend tests (`tests/ui.test.js`: pagination, `dd-mm-yyyy` parsing, contrast, durations), run by `./run-tests.sh`.

## [0.8.0] – 2026-11-28 — Pagination & appearance

### Added
- **Pagination** for the Devices list and the Log (first / previous / page numbers / next / last).
- **Settings → Appearance**: rows per page, **light / dark theme**, colours of the primary, secondary and danger buttons (live preview, reset to defaults). Stored server-side (`GET /api/ui` – public, also used by the sign-in page; `PUT /api/ui`).
- Tests for UI preferences (validation, partial update, corrupt value fallback).

### Changed
- Day timeline date is entered and shown as `dd-mm-yyyy` (with a calendar button) instead of the browser's locale date input.
- Charts take their axis colours from the active theme.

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
