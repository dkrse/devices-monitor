# Network impact measurement

Scripts used for the measurements in the main README (*Network impact → Measured*).

1. `capture.sh <seconds> <server-ip> <ip1> … <ip5>` – run in an `alpine` container with `--network host --cap-add NET_RAW --cap-add NET_ADMIN`
   and `/out` mounted: captures the traffic of the server (`tcpdump`, headers only) and pings five devices every 0.5 s.
2. Optional `portscan-loop.sh <seconds> <ip …>` – runs the app's port scan (same `nmap` options) repeatedly and writes the start / end
   of every run to `/out/pwin.txt`; run it in the app image with `--network host --cap-add NET_RAW`.
3. Device-scan windows from the database:
   `SELECT extract(epoch from ts) - duration_ms/1000.0, extract(epoch from ts) FROM scans WHERE ts > now() - interval '15 minutes'` → `swin.txt`
4. `tcpdump -tt -n -e -r cap.pcap > cap.txt`, then
   `python3 analyze.py <out> <pwin.txt> <swin.txt> <ip1,ip2,…>` – traffic per category and ping latency idle / during port scan / during device scan.
