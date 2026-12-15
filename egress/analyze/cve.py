"""Offline version to known-CVE match (SPEC 8; OWASP A06)."""
import json
import re
from functools import lru_cache
from importlib.resources import files

# Anchored on a concrete subpackage: a namespace package would hand back a
# MultiplexedPath, which joins directories but not files.
DATA = files("egress.analyze").parent / "data" / "cves.json"
BANNER_RE = re.compile(
    r"^[a-z0-9-]+:\s*(?P<product>[A-Za-z][A-Za-z0-9._-]*)/(?P<version>[0-9][0-9A-Za-z._-]*)"
)


@lru_cache(maxsize=1)
def _table():
    try:
        raw = json.loads(DATA.read_text(encoding="utf-8")) or {}
    except (FileNotFoundError, OSError, AttributeError):
        return ()
    return tuple(raw.get("entries") or ())


def _numbers(version):
    parts = []
    for chunk in version.split("."):
        digits = re.match(r"\d+", chunk)
        parts.append(int(digits.group(0)) if digits else 0)
    letter = re.search(r"[a-z]+$", version.rsplit(".", 1)[-1].lower())
    return tuple(parts) + ((ord(letter.group(0)[0]) - 96,) if letter else ())


def match(banner):
    """CVE strings the banner is below the fix of, as "CVE-id (product version)"."""
    found = BANNER_RE.match(str(banner or "").strip())
    if not found:
        return []
    product = found.group("product").lower()
    version = found.group("version")
    numbers = _numbers(version)
    out = {}
    for entry in _table():
        if str(entry.get("product", "")).lower() != product:
            continue
        introduced = _numbers(str(entry.get("introduced", "0")))
        fixed = _numbers(str(entry.get("fixed", "0")))
        cve = entry.get("cve")
        if introduced <= numbers < fixed:
            out[cve] = f"{cve} ({product} {version})"
        elif entry.get("introduced") and numbers < introduced:
            out.setdefault(cve, f"{cve} ({product} {version}, possible backport)")
    return list(out.values())
