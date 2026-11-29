"""Evaluate the network impact capture.

argv: <out dir> <port-scan windows file: "start_epoch end_epoch" per line> <device-scan windows file>
Reads `tcpdump -tt -n -e -r cap.pcap` output from <out>/cap.txt and the ping-*.txt files.
"""
import sys, re, glob, os, statistics

out, pwin_file, swin_file = sys.argv[1], sys.argv[2], sys.argv[3]
SRV = sys.argv[5] if len(sys.argv) > 5 else "192.168.1.189"
TEST_IPS = sys.argv[4].split(",") if len(sys.argv) > 4 else []

def windows(f):
    w = []
    for l in open(f):
        p = l.split()
        if len(p) == 2:
            w.append((float(p[0]), float(p[1])))
    return w

pwin, swin = windows(pwin_file), windows(swin_file)
inside = lambda t, ws: any(a <= t <= b for a, b in ws)

# ---------------- traffic ----------------
cats = {}
first = last = None
for l in open(os.path.join(out, "cap.txt"), errors="replace"):
    # with -e the first "length N" is the size of the frame on the wire
    m = re.match(r"(\d+\.\d+) .*? length (\d+)", l)
    if not m:
        continue
    t, ln = float(m.group(1)), int(m.group(2))
    first = t if first is None else first
    last = t
    if "ARP" in l:
        c = "device scan (ARP)"
    elif "ICMP echo" in l and (" 1.1.1.1" in l or " 8.8.8.8" in l or "> 1.1.1.1" in l or "> 8.8.8.8" in l):
        c = "internet check (ping 1.1.1.1 / 8.8.8.8)"
    elif "ICMP echo" in l and any(f" {ip}" in l or f"> {ip}:" in l for ip in TEST_IPS):
        c = "measurement pings of this test (not the app)"
    elif "ICMP echo" in l:
        c = "ping monitoring of the app"
    elif ".53:" in l or ".53 " in l or ".domain" in l:
        c = "DNS (internet check + reverse DNS)"
    elif re.search(r"Flags \[S\]", l) and f"{SRV}." in l.split(">")[0]:
        c = "port scan (TCP SYN)"
    elif re.search(r"Flags \[(R\.|S\.|R)\]", l) and f"> {SRV}." in l:
        c = "port scan (answers)"
    else:
        c = "other traffic of this server (not the app)"
    n, b = cats.get(c, (0, 0))
    cats[c] = (n + 1, b + ln)
dur = (last - first) if first else 1
print(f"capture: {dur:.0f} s")
print("| Traffic | Packets | Bytes | Average |")
print("|---|---|---|---|")
for c, (n, b) in sorted(cats.items(), key=lambda x: -x[1][1]):
    print(f"| {c} | {n} | {b:,} B | {b / dur:,.0f} B/s ≈ {b * 8 / dur / 1000:.1f} kbit/s |".replace(",", " "))
app = sum(b for c, (n, b) in cats.items() if not c.startswith("other") and not c.startswith("measurement"))
print(f"app total: {app:,} B = {app / dur:,.0f} B/s ≈ {app * 8 / dur / 1000:.1f} kbit/s".replace(",", " "))
# port scan peak packets/s
ps = {}
for l in open(os.path.join(out, "cap.txt"), errors="replace"):
    m = re.match(r"(\d+)\.\d+ ", l)
    if m and re.search(r"Flags \[S\]", l) and f"{SRV}." in l.split(">")[0]:
        ps[m.group(1)] = ps.get(m.group(1), 0) + 1
if ps:
    print(f"port scan: SYN packets {sum(ps.values())}, peak {max(ps.values())} /s, active {len(ps)} s")

# ---------------- latency ----------------
def pct(v, p):
    v = sorted(v)
    return v[min(len(v) - 1, int(round(p / 100 * (len(v) - 1))))]

print()
print("| Device | Idle: median / p95 / p99 | During port scan: median / p95 / p99 | During device scan: median / p95 / p99 | Lost (idle / port / device scan) |")
print("|---|---|---|---|---|")
for f in sorted(glob.glob(os.path.join(out, "ping-*.txt"))):
    ip = f.split("ping-")[1][:-4]
    got = {}
    seqmax = 0
    t0 = None
    for l in open(f):
        m = re.match(r"\[(\d+\.\d+)\].*icmp_seq=(\d+).*time=([\d.]+) ms", l)
        if m:
            t, s, ms = float(m.group(1)), int(m.group(2)), float(m.group(3))
            got[s] = (t, ms)
            seqmax = max(seqmax, s)
            if t0 is None:
                t0 = t - (s - 1) * 0.5
    groups = {"idle": [], "port": [], "scan": []}
    lost = {"idle": 0, "port": 0, "scan": 0}
    for s in range(1, seqmax + 1):
        t = got[s][0] if s in got else t0 + (s - 1) * 0.5
        g = "port" if inside(t, pwin) else "scan" if inside(t, swin) else "idle"
        if s in got:
            groups[g].append(got[s][1])
        else:
            lost[g] += 1
    fmt = lambda v: f"{statistics.median(v):.2f} / {pct(v, 95):.2f} / {pct(v, 99):.2f} ms ({len(v)})" if v else "–"
    print(f"| {ip} | {fmt(groups['idle'])} | {fmt(groups['port'])} | {fmt(groups['scan'])} | {lost['idle']} / {lost['port']} / {lost['scan']} |")
