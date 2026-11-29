# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.19.0] – 2026-11-29 — Speed, efficiency, stability

Measured on a synthetic database with 500 devices and a year of history (see README → Performance).

### Changed
- **Device list**: connected time of all devices is summed in one pass instead of one sub-query per device – *all time* 399 → 83 ms, *this year* 362 → 129 ms, CSV export of all devices 347 → 83 ms.
- **Recording a scan**: one database round trip per host instead of three (previous IP, upsert and extension of the current session in one statement) – a scan of 500 hosts takes ≈ 0.3 s.
- **New indexes**: `devices(ip)`, `devices(mac)` (IP conflicts, ping targets, LLDP), `scans(network_id, ts)`, BRIN on `ping_results(ts)` (retention).
- **Retention** deletes in batches of 20 000 rows (short transactions / locks, also after a long downtime or lowered retention), errors are logged instead of ignored; `internet_checks` joined the batch cleanup.
- **Backup archive**: history rows are streamed into the CSV files instead of being loaded into memory first; reading the event log (archive, download, restore merge) and backup files no longer blocks async worker threads.
- Database pool 10 → 16 connections (8 background loops + requests).
- UI: the device name column wraps its badges, so the *details · wake* column is no longer cut off at 1440 px; checkbox labels in settings forms are on one line; the *lost checks* chart no longer shows "0 %" on every grid line.
- UI: only one refresh at a time – a slow request no longer piles up behind the 30 s timer; a tab switch during a refresh runs it once more afterwards.

### Documentation
- **Network impact measured again** on the real network with all checks of 0.19 (README → *Network impact*): app traffic ≈ 5.2 kbit/s in normal operation (≈ 50 kbit/s during the ≈ 20 s daily port scan), **no measurable latency increase and 0 lost pings** during device scans and port scans (≈ 14 400 pings). Measurement scripts in `tools/network-impact`; the *Network impact* section starts with a short summary of the result and lists the measured packets per device of the port scan (≈ 190).
- README: *Performance* section with measurements; new screenshots of all pages (fictional demo data, IPs / MACs masked) incl. the new *Internet* tab, open ports and LLDP devices.

### Fixed
- **LLDP / CDP listener**: a socket error ended the receive thread for good while the status still said *listening*; the socket is now reopened after 30 s, the status shows when the listener stopped, a full queue drops frames instead of blocking, and the on/off setting is read at most every 30 s instead of once per frame.
- **Port scan**: a failing nmap run (one chunk of 16 hosts) aborted the whole round and the same hosts were retried every 10 minutes; now the round continues, every tried host waits for the next interval (new column `ports_attempted_at`), the port scan has its own 5 min timeout and a manual *Scan ports now* never runs in parallel with the periodic scan.

## [0.18.0] – 2026-11-29 — Internet check settings, complete device CSV

### Added
- **Settings → Internet monitoring**: switch on / off, check interval (10–3600 s), **1–5 IP addresses to ping** (IPv4 / IPv6; the internet works when at least one answers; names are refused because they would depend on DNS) and the **host name for the DNS check**; *Reset to defaults* (60 s, 1.1.1.1, 8.8.8.8, www.google.com). Saved automatically, a change starts the next check at once and is logged. Part of the backup.
- *Internet* tab shows every ping target of the last check; the chart uses the fastest answer.
- **Device CSV** now contains everything of the device dialog: watch / ping / ping down / IP conflict flags, last port scan, **open ports** (service, open since, *insecure*), **IP history**, **wake schedules** (active / off, next and last run) and the **LLDP / CDP** data (type, name, port this server is connected to).

### Changed
- The internet check interval moved from *Scanning* to the new card; a 0.17 interval of 0 is read as *off*.

## [0.17.0] – 2026-11-29 — Internet monitoring, open ports, router MAC watch

### Added
- **Internet monitoring** – new *Internet* tab: every N seconds (setting *Internet check every N seconds*, default 60, 0 = off) a ping to the router, 1.1.1.1 and 8.8.8.8 and a DNS lookup. Status, availability 24 h / 7 d / 30 d, outages in 30 days, response time and lost-check charts (24 h / 7 days / 30 days), last check values, the router (IP, MAC, since). Outages (after 2 failed checks in a row) with cause: *router does not respond* (problem at home) or *router responds, the connection behind it does not* (internet provider); DNS-only outages separately. `INTERNET` log events with duration.
- **Open ports** – periodic TCP SYN scan of the 100 most common ports of online devices (setting *Port scan … every N hours*, default 24, 0 = off), *Scan ports now* in the device detail, list with service, open since, links to web interfaces and an *insecure* badge (telnet, FTP, ADB, VNC, RDP, …). The first scan is stored silently, later new and closed ports are logged (`PORT`).
- **Router MAC watch** – the router IP (default gateway of the host) is checked after each scan: a different MAC, or several MACs at once, is logged as `SECURITY` (possible ARP spoofing / second router or DHCP server).

## [0.16.0] – 2026-11-29 — LLDP / CDP network devices

### Added
- **Discovery of managed network devices via LLDP and CDP**: a raw-socket listener (needs `network_mode: host` + `NET_RAW`, already set) receives the announcements that managed switches, access points, routers and IP phones send periodically (the interval is set on the device, typically 30 s). **Setting** *Network devices (LLDP / CDP): active while heard within N seconds* (default 120, 30–86400; 0 = do not listen). *Networks* page: name, model / software, type (switch, access point, router, phone …), management IP, MAC, the port of the neighbor this server is connected to, interface, last seen (active while heard within the set time), link to the matching scanned device; listener status. Device list: badge *switch* / *access point* / *router* / *phone*. First discovery is logged as `NEIGHBOR`. Old entries follow the history retention.
- Unmanaged switches send nothing and stay invisible – the UI says so.

## [0.15.0] – 2026-11-29 — Full backup archive

### Added
- **Backup = ZIP archive with everything**: `manifest.json`, `config.json` (names, notes, flags, networks, settings, wake schedules), `users.json` (Argon2 password hashes), `presence.csv`, `ping_results.csv`, `ip_history.csv`, `scans.csv`, `events.log`.
- **History period** of the backup: last 7 / 30 / 90 / 365 days or everything (default). The IP a device had at the start of the period is included.
- Restore of archives (upload or directly from the list of stored backups): configuration is overwritten, **missing history is added** (overlapping sessions and rows with the same time are skipped), event log lines are merged in time order, restoring twice adds nothing. Invalid lines are skipped and reported; archives of a newer format and non-Argon2 password hashes are refused.
- `GET /api/backup.zip?days=N`, `POST /api/backups/:name/restore`.

### Changed
- Automatic backups write `auto-backup-YYYY-MM-DD.zip`; default frequency is **weekly**.
- **Backups are never deleted automatically** – the "backups to keep" setting is removed.
- *Download backup* downloads the archive; `GET /api/backup` still returns the settings-only JSON.
- **One-time wake schedules whose date has passed are deleted** (after they ran, when they were switched off, or when they were missed by more than 10 min) and every removal is logged as `WAKE` ("One-time wake schedule of … removed – …"); the device dialog no longer shows them.
- No emoji in the UI (they need a colour-emoji font that servers and minimal systems often lack): the *wake* badge in the device list is plain text, the directory picker uses an SVG folder icon.

### Documentation
- New screenshots of all pages (fictional demo data, IPs / MACs masked), new ones for the wake schedule, backup and directory picker; README features, API table and screenshot captions updated.

## [0.14.0] – 2026-11-29 — Backup frequency and directory, review fixes

### Added
- **Automatic backup: daily / weekly / monthly / never** (weekly = ISO week, monthly = calendar month) and a **chosen directory** – server-side directory picker (navigate, new folder) or typed path; validated (absolute, writable). *Back up now* button, *Default* resets the directory. Frequency and number to keep are part of the backup file, the directory is not (server specific). 0.13 setting `backup_keep = 0` is read as *never*.
- **Cross-site request protection**: changing requests with `Sec-Fetch-Site` other than same-origin, or a foreign `Origin`, are rejected (403); restore requires `Content-Type: application/json`.

### Fixed
- Ticking *approved* / *watch* in the device dialog reset the *ping down* state (and logged a second PING_DOWN later).
- Device dialog could show (and then save) the wrong device after opening two devices quickly.
- A MAC answering on two IPs in one scan logged IP_CHANGE twice per scan.
- Long scan rounds (several networks, 1 missed scan allowed) split presence sessions and made watched devices flap; the online grace now includes the last scan round duration.
- Restore: watched devices got no initial state (spurious ONLINE event), non-normalised `network_cidr` left devices without a network, invalid IPs were accepted.
- Re-enabling a weekly wake right after its time ran it immediately.
- Saving settings without the ping fields reset them to 30 s / 3.
- One failed ping task dropped the rest of the round's results.
- Failed saves of flags, sessions loading, scan, approve and network delete were silent.
- `TZ` is set before the async runtime starts its threads.

## [0.13.0] – 2026-11-29 — Automatic backup, log links

### Added
- **Automatic daily backup** (JSON, same format as the manual backup) to `/data/backups` (env `BACKUP_DIR`), written atomically; the newest N are kept (setting, default 7, 0 = off). List + download in Settings → Backup. A failure is logged once.
- **Log → device**: every log entry about a device has a *device* link that opens its detail (matched by MAC, `device #id` or a unique IP).

## [0.12.0] – 2026-11-29 — Scheduled wake, backup, health, IP history

### Added
- **Scheduled Wake-on-LAN** in the device dialog: once at a date and time, or weekly (time + days of the week). Shows next / last run; a wake more than 10 min late is skipped; `WAKE` log events (manual wakes are logged too).
- **IP history** per device with the other devices that used the same IP; `IP_CHANGE` log events; **IP conflict** tag when two MACs answer with the same IP in one scan.
- **Random-MAC duplicates**: *random MAC only* filter, *Delete shown* (bulk delete), setting *Delete unknown devices not seen for N days* (0 = off; approved / watched / pinged / scheduled devices are kept) and a tip how to turn off the private MAC on the phone.
- **Backup / restore** (Settings): JSON with names, notes, flags, networks, settings, UI preferences and wake schedules; restore keeps history and is idempotent.
- **Health check** `GET /api/health` (public, 200 / 503) + status card in Settings; **scan watchdog** logs *Scanning stalled* / *Scanning resumed*.

### Changed
- Device dialog: action buttons aligned to the right.
- Wake schedule inputs use the app format `dd-mm-yyyy hh:mm` and `hh:mm` (24 h) instead of the browser date/time pickers.

## [0.11.0] – 2026-11-29 — Merge removed

### Changed
- Device dialog: **Recent sessions** shows only the last 24 h (with loading / empty state); the full history stays in *Download CSV*.
- Device dialog: action buttons in one row – Delete, Wake (WoL), Download CSV, Close.

### Fixed
- Saving name/note or deleting a device failed silently on an error – now an alert is shown.
- Sessions of the previously opened device were briefly shown when opening another one.
- `GET /api/devices/:id/sessions` returned `[]` for a non-existent device instead of 404.

### Removed
- **Device merge** (UI button, `POST /api/devices/:id/merge`, `MERGE` log kind, merged-MAC aliases). Every MAC is always its own device; the `device_aliases` table is dropped on startup.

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
