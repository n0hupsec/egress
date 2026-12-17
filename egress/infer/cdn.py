"""Curated CDN IPv4 ranges (SPEC §10). A missing range is a false negative."""
import ipaddress
from pathlib import Path

_DATA = Path(__file__).resolve().parent.parent / "data" / "cdn_ranges.yaml"
_RANGES = None


def _load(path):
    ranges = []
    with open(path, encoding="utf-8") as handle:
        for raw in handle:
            line = raw.split("#", 1)[0].strip()
            if not line or line.endswith(":"):
                continue
            if line.startswith("- "):
                line = line[2:].strip()
            try:
                ranges.append(ipaddress.ip_network(line, strict=False))
            except ValueError:
                continue
    return tuple(ranges)


def is_cdn(ip, path=None):
    """True when the IP is in the curated CDN table."""
    global _RANGES
    if _RANGES is None:
        _RANGES = _load(path or _DATA)
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in _RANGES)
