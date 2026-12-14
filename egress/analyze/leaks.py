"""Passive leaks in headers and markup already fetched (SPEC 8). No network."""
import re
from urllib.parse import urljoin, urlsplit

from egress.analyze.extract import LIBRARY_PARTS, NOISE_PARTS

CSP_DIRECTIVES = (
    "connect-src", "frame-src", "report-uri", "default-src", "child-src", "form-action",
)
PROXY_HEADERS = (
    "x-backend-server", "x-served-by", "x-real-server", "x-forwarded-server", "x-host",
    "x-origin-server", "server-timing",
)
SECURITY_HEADERS = (
    "strict-transport-security", "content-security-policy", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
)
IGNORED_CSP = ("self", "unsafe-inline", "unsafe-eval", "data:", "blob:", "filesystem:")
COOKIE_DOMAIN_RE = re.compile(r"(?i)\bdomain=\.?([a-z0-9.-]+)")
LINK_RE = re.compile(r"(?is)<link[^>]+>")
REL_RE = re.compile(r"(?i)rel\s*=\s*[\x22\x27]?([a-z0-9 -]+)")
HREF_RE = re.compile(r"(?i)href\s*=\s*[\x22\x27]([^\x22\x27]+)[\x22\x27]")
FORM_RE = re.compile(r"(?is)<form[^>]+action\s*=\s*[\x22\x27]([^\x22\x27]+)[\x22\x27]")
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


def _host(value, base):
    """The host of a URL-ish token, or empty when local, noise or a library."""
    value = value.strip().strip(chr(34) + chr(39))
    if not value or value.startswith(("#", "mailto:", "tel:", "javascript:")):
        return ""
    if value.startswith("//"):
        value = "http:" + value
    url = value if "://" in value else urljoin(base, value)
    host = urlsplit(url).hostname or ""
    if not host or "." not in host:
        return ""
    if host == (urlsplit(base).hostname or ""):
        return ""
    low = host.lower()
    if any(part in low for part in NOISE_PARTS + LIBRARY_PARTS):
        return ""
    return low


def _directive_hosts(value, base):
    """Hosts named by the CSP directives that point at other origins."""
    out = []
    for clause in value.split(";"):
        parts = clause.split()
        if not parts or parts[0].lower() not in CSP_DIRECTIVES:
            continue
        for token in parts[1:]:
            if token.lower() in IGNORED_CSP or token.lower().startswith(chr(39) + "nonce-"):
                continue
            host = _host(token, base)
            if host:
                out.append(host)
    return out


def leaks(page):
    """(kind, value) pairs found in one page, deduped, order preserved."""
    headers = {name.lower(): value for name, value in (page.headers or {}).items()}
    base = page.url
    found = []
    for host in _directive_hosts(headers.get("content-security-policy", ""), base):
        found.append(("csp_host", host))
    origin = headers.get("access-control-allow-origin", "").strip()
    if origin:
        credential = headers.get("access-control-allow-credentials", "").lower() == "true"
        host = _host(origin, base)
        if host:
            found.append(("cors_origin", host))
        elif origin == "*" and credential:
            found.append(("cors_origin", "*"))
    for cookie in _cookies(page):
        for domain in COOKIE_DOMAIN_RE.findall(cookie):
            host = _host(domain, base) or domain.lower()
            found.append(("cookie_domain", host))
    for name in PROXY_HEADERS:
        value = headers.get(name)
        if value:
            found.append(("proxy_header", f"{name}: {value.strip()[:80]}"))
    for tag in LINK_RE.findall(page.body or ""):
        rel = REL_RE.search(tag)
        if not rel or not any(word in rel.group(1).lower() for word in ("preconnect", "dns-prefetch")):
            continue
        href = HREF_RE.search(tag)
        host = _host(href.group(1), base) if href else ""
        if host:
            found.append(("preconnect", host))
    for action in FORM_RE.findall(page.body or ""):
        host = _host(action, base)
        if host:
            found.append(("form_action", host))
    return list(dict.fromkeys(found))


def missing_security_headers(page):
    """Header names the page does not send (SPEC 8, OWASP A02/A05)."""
    present = {name.lower() for name in (page.headers or {})}
    return [name for name in SECURITY_HEADERS if name not in present]
