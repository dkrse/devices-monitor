#!/bin/sh
# portscan-loop.sh <seconds> <ip …> – the app's port scan options, repeated; windows in /out/pwin.txt
DUR=$1; shift
END=$(($(date +%s) + DUR))
while [ "$(date +%s)" -lt "$END" ]; do
  S=$(date +%s.%N)
  nmap -Pn -sS -T3 --top-ports 100 --max-retries 1 --max-rate 100 --host-timeout 120s -oX /dev/null "$@" >/dev/null 2>&1
  echo "$S $(date +%s.%N)" >> /out/pwin.txt
  sleep 5
done
