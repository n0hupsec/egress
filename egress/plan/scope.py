"""What the engagement allows us to touch."""

import ipaddress
from urllib.parse import urlsplit


def parse(text):
    """Hostnames, dot-suffixes and CIDRs, comma separated, lowercased."""
    out = []
    for part in (text or "").split(","):
        part = part.strip().lower()
        if part:
            out.append(part)
    return tuple(out)


def _host_covers(entry, host):
    bare = entry.lstrip(".")
    return host == bare or host.endswith("." + bare)


def covers(target, scope):
    """True when the target is inside the declared scope; empty scope covers all."""
    if not scope:
        return True
    text = (target or "").strip()
    if not text:
        return False
    host = (urlsplit(text).hostname if "//" in text else text) or ""
    if not host:
        return False
    host = host.lower()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    for entry in scope:
        if address is not None:
            try:
                if address in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                pass
        if _host_covers(entry, host):
            return True
    return False
