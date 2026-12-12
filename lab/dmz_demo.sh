#!/usr/bin/env bash
# Minimal DMZ-to-internal lab: a DMZ page that leaks an internal host, and
# listeners on the internal side. Root required. Run from the repo root.
set -euo pipefail

DMZ_PORT=8080
HOST=db01.corp.internal
INTERNAL_PORTS="80 443 5432 3306 2222"

pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT

grep -q " $HOST" /etc/hosts || echo "127.0.0.1 $HOST" >>/etc/hosts

python3 -m http.server "$DMZ_PORT" --bind 127.0.0.1 --directory lab/dmz >/dev/null 2>&1 &
pids+=($!)

python3 - "$INTERNAL_PORTS" <<'PY' &
import select, socket, sys

socks = []
for port in sys.argv[1].split():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", int(port)))
    listener.listen(8)
    socks.append(listener)

while True:
    ready, _, _ = select.select(socks, [], [])
    for listener in ready:
        conn, _ = listener.accept()
        conn.sendall(b"ok")
        conn.close()
PY
pids+=($!)

sleep 1
python3 -m egress "http://127.0.0.1:$DMZ_PORT/" --confirm --budget 6