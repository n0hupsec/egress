"""One batch invocation of the OBSERVE_HOST reads (SPEC §12, ticket 07b)."""
import ipaddress
import socket
from dataclasses import replace

from egress.collect.reads import frame
from egress.collect.reads.parsers import (
    parse_id,
    parse_ifaces,
    parse_mounts,
    parse_neigh,
    parse_resolv,
    parse_routes,
    parse_sockets,
)
from egress.collect.reads.types import ReadBatch, ReadEntry

READINGS = ("id", "routes", "ifaces", "neigh", "sockets", "resolv", "mounts")
PRIVILEGED = frozenset({"sockets", "neigh"})

PARSERS = {
    "id": parse_id,
    "routes": parse_routes,
    "ifaces": parse_ifaces,
    "neigh": parse_neigh,
    "sockets": parse_sockets,
    "resolv": parse_resolv,
    "mounts": parse_mounts,
}

_COMMANDS = {
    "id": "id",
    "routes": "cat /proc/net/route",
    "ifaces": (
        "sh -c 'for d in /sys/class/net/*; do "
        'echo "$(basename "$d") $(cat "$d/flags" 2>/dev/null) '
        '$(cat "$d/mtu" 2>/dev/null)"; done\''
    ),
    "neigh": "cat /proc/net/arp",
    "sockets": (
        "sh -c 'for f in tcp tcp6 udp; do echo \"##$f\"; cat /proc/net/$f; done'"
    ),
    "resolv": "cat /etc/resolv.conf",
    "mounts": "cat /proc/mounts",
}

_HEADER = """set -u
emit() {
  n=$1; shift
  printf '@@EGRESS:%s@@\\n' "$n"
  "$@" 2>/dev/null | base64 | tr -d '\\n'
  printf '\\n@@END:%s@@\\n' "$n"
}
"""


def build_script(privileged=True):
    lines = [_HEADER]
    for name in READINGS:
        if name in PRIVILEGED and not privileged:
            continue
        lines.append(f"emit {name} {_COMMANDS[name]}\n")
    return "".join(lines)


def parse_stream(text, privileged=True):
    frames = dict(frame.decode(text))
    entries = []
    for name in READINGS:
        if name in PRIVILEGED and not privileged:
            entries.append(ReadEntry(name, False, True, "needs root"))
            continue
        if name not in frames:
            entries.append(ReadEntry(name, False, True, "frame missing"))
            continue
        payload = frames[name]
        if not payload.strip():
            entries.append(ReadEntry(name, False, True, "empty output"))
            continue
        try:
            value = PARSERS[name](payload)
        except ValueError as exc:
            entries.append(ReadEntry(name, False, True, f"unparsable: {exc}"))
            continue
        entries.append(ReadEntry(name, True, False, "", value))
    batch = ReadBatch(tuple(entries))
    if batch.value("id") is None:
        entries = [
            replace(entry, ok=False, degraded=True, reason=entry.reason or "no identity")
            for entry in entries
        ]
        return ReadBatch(tuple(entries), identity_lost=True)
    return batch


def run(transport, privileged=True):
    return parse_stream(transport(build_script(privileged)), privileged=privileged)


def _internal(address, search):
    if search and any(address.endswith("." + domain) for domain in search):
        return True
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return parsed.is_private or parsed.is_link_local


def resolve_neighbours(neighbours, resolv=None, resolver=None):
    resolver = resolver or socket.gethostbyaddr
    search = tuple(resolv.search) if resolv else ()
    out = []
    for neighbour in neighbours:
        if not _internal(neighbour.ip, search):
            out.append(neighbour)
            continue
        try:
            name = resolver(neighbour.ip)[0]
        except (OSError, socket.herror):
            name = None
        out.append(replace(neighbour, name=name))
    return tuple(out)
