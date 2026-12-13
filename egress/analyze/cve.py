"""Offline version to known-CVE match (SPEC 8; OWASP A06)."""
import json
import re
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).resolve().parents[2] / "data" / "cves.json"
BANNER_RE = re.compile(
    r"^[a-z0-9-]+:\s*(?P<product>[A-Za-z][A-Za-z0-9._-]*)/(?P<version>[0-9][0-9A-Za-z._-]*)"
)


@lru_cache(maxsize=1)
def _table():
    if not DATA.is_file():
        return ()
    raw = json.loads(DATA.read_text(encoding="utf-8")) or {}
    return tuple(raw.get("entries") or ())


def _numbers(version):
    parts = []
    for chunk in version.split("."):
        digits = re.match(r"\d+", chunk)
        parts.append(int(digits.group(0)) if digits else 0)
    return tuple(parts)


def match(banner):
    """CVE strings the banner is below the fix of, as "CVE-id (product version)"."""
    found = BANNER_RE.match(str(banner or "").strip())
    if not found:
        return []
    product = found.group("product").lower()
    version = found.group("version")
    numbers = _numbers(version)
    out = []
    for entry in _table():
        if str(entry.get("product", "")).lower() != product:
            continue
        if numbers < _numbers(str(entry.get("below", "0"))):
            out.append(f"{entry.get("cve")} ({product} {version})")
    return list(dict.fromkeys(out))
