#!/usr/bin/env bash
# Minimal DMZ-to-internal lab. Root required. Run from the repo root.
# The target is the address of the interface egress binds, never loopback:
# a socket bound to eth1 cannot reach 127.0.0.1.
set -euo pipefail

DMZ_PORT=8080
HOST=db01.corp.internal
INTERNAL_PORTS="80 443 5432 3306 2222"

pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT

IFACE=$(python3 -c "from egress import guards; print(guards._real_iface())")
IP=$(ip -4 -o addr show "$IFACE" | awk '{print $4}' | cut -d/ -f1 | head -1)
[ -n "$IP" ] || { echo "no IPv4 on $IFACE" >&2; exit 1; }
echo "auditor iface $IFACE, dmz address $IP"

grep -q " $HOST" /etc/hosts || echo "$IP $HOST" >>/etc/hosts

python3 -m http.server "$DMZ_PORT" --bind "$IP" --directory lab/dmz >/dev/null 2>&1 &
pids+=($!)

python3 - "$IP" "$INTERNAL_PORTS" <<'PY' &
import select, socket, sys

address, ports = sys.argv[1], sys.argv[2]
socks = []
for port in ports.split():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((address, int(port)))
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
python3 -m egress "http://$IP:$DMZ_PORT/" --transport real --confirm --budget 6 --scanports --scan-timeout 1