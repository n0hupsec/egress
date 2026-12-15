"""Parsers for the OBSERVE_HOST reads. Every one raises ValueError on garbage."""
import ipaddress
import re

from egress.collect.reads.types import (
    Identity,
    Iface,
    Mount,
    Neighbour,
    ResolvConf,
    Route,
    Socket,
)

_ID_RE = re.compile(r"uid=(\d+)\(([^)]*)\)\s+gid=(\d+)\(([^)]*)\)")
_ARP_RE = re.compile(
    r"^(\d+\.\d+\.\d+\.\d+)\s+\S+\s+(0x[0-9A-Fa-f]+)\s+(\S+)\s+\S+\s+(\S+)$"
)
_SOCKET_RE = re.compile(
    r"^\s*\d+:\s+([0-9A-Fa-f]{8}|[0-9A-Fa-f]{32}):([0-9A-Fa-f]{4})\s+"
    r"([0-9A-Fa-f]{8}|[0-9A-Fa-f]{32}):([0-9A-Fa-f]{4})\s+([0-9A-Fa-f]{2})"
)


_ESCAPES = (("\\134", "\\"), ("\\040", " "), ("\\011", "\t"), ("\\012", "\n"))


def _addr(hexaddr):
    """Kernel hex to a printable address; 4 bytes is IPv4, 16 is IPv6."""
    raw = bytes.fromhex(hexaddr)
    if len(raw) == 4:
        return ".".join(str(byte) for byte in reversed(raw))
    if len(raw) != 16:
        raise ValueError(f"address is {len(raw)} bytes, want 4 or 16")
    words = (raw[offset:offset + 4][::-1] for offset in range(0, 16, 4))
    return str(ipaddress.IPv6Address(b"".join(words)))


def _unescape(value):
    """Undo the octal escapes /proc/mounts writes for space, tab and newline."""
    for escape, char in _ESCAPES:
        value = value.replace(escape, char)
    return value


def parse_id(text):
    match = _ID_RE.search(text)
    if not match:
        raise ValueError("no uid/gid pair")
    return Identity(uid=int(match.group(1)), user=match.group(2), gid=int(match.group(3)))


def parse_routes(text):
    out = []
    for line in text.splitlines():
        cols = line.split()
        if len(cols) < 8 or cols[0].lower() == "iface":
            continue
        try:
            out.append(Route(
                iface=cols[0],
                destination=_addr(cols[1]),
                gateway=_addr(cols[2]),
                flags=int(cols[3], 16),
                mask=_addr(cols[7]),
            ))
        except ValueError:
            continue
    if not out:
        raise ValueError("no route rows")
    return tuple(out)


def parse_ifaces(text):
    out = []
    for line in text.splitlines():
        cols = line.split()
        if len(cols) < 2:
            continue
        flags_text = cols[1].lower()
        if not flags_text.startswith("0x"):
            continue
        try:
            flags = int(flags_text, 16)
        except ValueError:
            continue
        mtu = 0
        if len(cols) > 2:
            try:
                mtu = int(cols[2])
            except ValueError:
                mtu = 0
        out.append(Iface(name=cols[0], up=bool(flags & 0x1), mtu=mtu))
    if not out:
        raise ValueError("no interfaces")
    return tuple(out)


def parse_neigh(text):
    out = []
    for line in text.splitlines():
        match = _ARP_RE.match(line.strip())
        if not match:
            continue
        mac = match.group(3)
        if mac.lower() == "00:00:00:00:00:00":
            continue
        if any(int(part) > 255 for part in match.group(1).split(".")):
            continue
        out.append(Neighbour(
            ip=match.group(1), mac=mac, iface=match.group(4), flags=match.group(2)
        ))
    if not out:
        lines = [line for line in text.splitlines() if line.strip()]
        if any(not line.lstrip().lower().startswith("ip address") for line in lines):
            raise ValueError("no neighbour rows")
        return ()
    return tuple(out)


def parse_sockets(text):
    proto = ""
    out = []
    for line in text.splitlines():
        if line.startswith("##"):
            proto = line[2:].strip()
            continue
        if not proto:
            continue
        match = _SOCKET_RE.match(line)
        if not match:
            continue
        out.append(Socket(
            proto=proto,
            local=_addr(match.group(1)),
            local_port=int(match.group(2), 16),
            remote=_addr(match.group(3)),
            remote_port=int(match.group(4), 16),
            state=match.group(5).upper(),
        ))
    if not out:
        raise ValueError("no socket rows")
    return tuple(out)


def parse_resolv(text):
    nameservers, search, options = [], [], []
    for line in text.splitlines():
        cols = line.split("#", 1)[0].split()
        if len(cols) < 2:
            continue
        key, rest = cols[0], cols[1:]
        if key == "nameserver":
            nameservers.extend(rest)
        elif key in ("search", "domain"):
            search.extend(rest)
        elif key == "options":
            options.extend(rest)
    if not nameservers and not search:
        raise ValueError("no resolv entries")
    return ResolvConf(tuple(nameservers), tuple(search), tuple(options))


def parse_mounts(text):
    out = []
    for line in text.splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        out.append(Mount(
            device=_unescape(cols[0]),
            path=_unescape(cols[1]),
            fstype=_unescape(cols[2]),
            options=_unescape(cols[3]),
        ))
    if not out:
        raise ValueError("no mounts")
    return tuple(out)
