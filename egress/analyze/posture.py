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
    for cookie in _cookies(page):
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


_SPLIT_COOKIE = re.compile(r",\s*(?=[^;,]+=)")


def _cookies(page):
    """One string per Set-Cookie; a comma inside Expires is not a boundary."""
    headers = page.headers or {}
    if hasattr(headers, "all"):
        raws = headers.all("set-cookie")
    else:
        raws = tuple(v for n, v in headers.items() if n.lower() == "set-cookie")
    for raw in raws:
        yield from (part.strip() for part in _SPLIT_COOKIE.split(raw) if part.strip())

SSRF_MARKER = "egress.invalid"


def https_probe_url(page, requested=""):
    """The requested URL when it is http, else the page's own (A02)."""
    for candidate in (requested, page.url):
        if candidate and candidate.startswith("http://"):
            return candidate
    return ""
    """The page itself when it is served over http, else empty (A02)."""



def ssrf_probe_url(page, callback=""):
    """The page with a parameter that takes a URL (A10)."""
    if not page.url.startswith("http"):
        return ""
    base, _, query = page.url.partition("?")
    joiner = "&" if query else "?"
    target = callback or f"https://{SSRF_MARKER}/x"
    return f"{base}{joiner}next={target}"


def redirected_to_https(response):
    """A 3xx whose Location is https (A02)."""
    if response.status not in (301, 302, 307, 308):
        return False
    headers = {name.lower(): value for name, value in (response.headers or {}).items()}
    return headers.get("location", "").lower().startswith("https://")


def fetched_the_marker(response):
    """The server pulled the URL we handed it (A10)."""
    return SSRF_MARKER in (response.body or "")

def ssrf_holds(response, baseline=b""):
    """The parameter reached out: our marker came back and the body moved."""
    body = response.body or ""
    if SSRF_MARKER not in body:
        return False
    return body != (baseline or "")


DEFAULT_PAGE = (
    "welcome to nginx",
    "apache2 ubuntu default page",
    "it works!",
    "tomcat has been installed",
    "whitelabel error page",
    "iis windows server",
    "test page for the apache",
)
VERBOSE_ERROR = (
    "traceback (most recent call last)",
    "exception in thread",
    "sqlexception",
    "sqlstate",
    "ora-0",
    "warning: mysql",
    "system.nullreferenceexception",
    "org.springframework",
    "debug = true",
)


def default_page(page):
    """The server is still showing its shipped page (A05)."""
    low = (page.body or "").lower()
    return [marker for marker in DEFAULT_PAGE if marker in low]


def verbose_error(page):
    """The page leaks a stack trace or a database error (A05, A09)."""
    low = (page.body or "").lower()
    return [marker for marker in VERBOSE_ERROR if marker in low]


def auth_challenge(page):
    """The scheme the edge asks for, when it asks (A07)."""
    value = (page.headers or {}).get("WWW-Authenticate", "").strip()
    if not value:
        return []
    return [value.split(" ", 1)[0][:20]]
