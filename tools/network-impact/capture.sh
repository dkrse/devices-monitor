#!/bin/sh
# capture.sh <seconds> <server-ip> <ip …> – see README.md
set -e
DUR=$1; SRV=$2; shift 2
apk add --no-cache tcpdump iputils >/dev/null
cd /out
tcpdump -i any -s 96 -n -w cap.pcap "host $SRV and (net 192.168.0.0/16 or host 1.1.1.1 or host 8.8.8.8 or port 53) and not port 8011 and not port 5432" 2>tcpdump.err &
TP=$!
for ip in "$@"; do ping -D -n -i 0.5 -W 2 -w "$DUR" "$ip" > "ping-$ip.txt" 2>&1 & done
sleep "$DUR"; sleep 3
kill $TP; wait 2>/dev/null || true
