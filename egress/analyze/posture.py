"""Posture gaps in a page already fetched (SPEC 8; OWASP A02, A05, A07, A08)."""
import re

COOKIE_FLAGS = ("secure", "httponly", "samesite")
VERSION_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator")
SCRIPT_RE = re.compile(r"(?is)<script[^>]*>")
SRC_RE = re.compile(r"(?i)src\s*=\s*[\x22\x27]([^\x22\x27]+)")
INTEGRITY_RE = re.compile(r"(?i)integrity\s*=")
MIXED_RE = re.compile(r"(?i)(?:src|href)\s*=\s*[\x22\x27](http://[^\x22\x27]+)")


def cookie_flags(page):
    """Cookies set without Secure, HttpOnly or SameSite (A07)."""
    out = []
    for cookie in (page.headers or {}).get("Set-Cookie", "").split(","):
        name = cookie.split("=", 1)[0].strip()
        if not name:
            continue
        low = cookie.lower()
        missing = [flag for flag in COOKIE_FLAGS if flag not in low]
        if missing:
            out.append(f"{name} without {(chr(44) + chr(32)).join(missing)}")
    return out

def version_disclosure(page):
    """A banner or framework version sent on every response (A05, A06)."""
    headers = {name.lower(): value for name, value in (page.headers or {}).items()}
    return [
        f"{name}: {headers[name].strip()[:60]}"
        for name in VERSION_HEADERS
        if headers.get(name)
    ]


def scripts_without_sri(page):
    """External scripts with no integrity attribute (A08)."""
    out = []
    for tag in SCRIPT_RE.findall(page.body or ""):
        src = SRC_RE.search(tag)
        if not src or INTEGRITY_RE.search(tag):
            continue
        url = src.group(1)
        if url.startswith("//") or "://" in url:
            out.append(url)
    return list(dict.fromkeys(out))


def mixed_content(page):
    """http:// resources pulled into an https page (A02)."""
    if not page.url.startswith("https://"):
        return []
    return list(dict.fromkeys(MIXED_RE.findall(page.body or "")))
