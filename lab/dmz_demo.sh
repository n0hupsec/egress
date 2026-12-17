#!/usr/bin/env bash
# Minimal DMZ-to-internal lab. Root required. Run from the repo root.
# The target is the address of the interface egress binds, never loopback:
# a socket bound to eth1 cannot reach 127.0.0.1.
#
#   sudo bash lab/dmz_demo.sh           run the lab
#   bash lab/dmz_demo.sh --dry-run      print the plan, start nothing
set -euo pipefail

DMZ_PORT=8080
HOST=db01.corp.internal
INTERNAL_PORTS="80 443 5432 3306 2222"
DRY_RUN=0
if [ "${1:-}" = "--dry-run" ]; then DRY_RUN=1; fi

pids=()
cleanup() {
  if [ ${#pids[@]} -gt 0 ]; then
    kill "${pids[@]}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
  echo "root required: the lab binds 80 and 443" >&2
  exit 1
fi

IFACE=$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')
IP=""
if [ -n "$IFACE" ]; then
  IP=$(ip -4 -o addr show "$IFACE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)
fi
[ -n "$IP" ] || IP=$(hostname -I 2>/dev/null | awk '{print $1}')
[ -n "$IP" ] || { echo "no usable IPv4 address found" >&2; exit 1; }

echo "dmz address $IP${IFACE:+, auditor iface $IFACE}"
echo "plan: serve lab/dmz on $IP:$DMZ_PORT, listen on $INTERNAL_PORTS, then run egress"

if [ "$DRY_RUN" -eq 1 ]; then
  echo "dry run: nothing started"
  exit 0
fi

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
python3 -m egress "http://$IP:$DMZ_PORT/" --transport real --confirm --budget 30 \
    --scanports --scan-timeout 1
