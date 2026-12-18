"""RECON_EXT as a visitor, zero packets (SPEC 7; ticket 10)."""
import hashlib
import secrets
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from egress.collect import transport as transport_mod
from egress.collect.scope_local import is_local_host
from egress.analyze.extract import RELATIVE_EXT, SRC_RE

VISITOR_MAX = 4
PASSIVE_WINDOW = (0.02, 0.15)
STATIC_PATHS = (
    "/robots.txt",
    "/sitemap.xml",
    "/security.txt",
    "/humans.txt",
    "/.well-known/security.txt",
    "/favicon.ico",
)
def baseline_path():
    """A fresh path per run: a constant path is a signature.

    A random top-level path looks like a broken link; /.well-known/ with a
    random name is a scanner signature.
    """
    return "/" + secrets.token_hex(8)

VOLATILE_HEADERS = frozenset({
    "date", "set-cookie", "expires", "age", "x-cache", "cf-ray", "via",
    "server-timing", "last-modified", "etag",
})
DISALLOW_RE = re.compile(r"(?im)^\s*Disallow:\s*(\S+)")
SITEMAPINDEX_RE = re.compile(r"(?is)<sitemapindex\b")
LOC_ONE_RE = re.compile(r"(?is)<loc>\s*([^<\s]+)")
TITLE_RE = re.compile(r"(?is)<title>(.*?)</title>")
NAME_HINTS = (
    ("jump", 25),
    ("admin", 20),
    ("internal", 20),
    ("vpn", 20),
    ("proxy", 20),
    ("dev", 15),
    ("staging", 15),
    ("db", 15),
    ("test", 10),
    ("mail", 10),
)


@dataclass
class Page:
    url: str
    status: int
    headers: dict
    body: str
    raw: bytes = b""
    favicon: str = ""


@dataclass
class ReconResult:
    pages: list = field(default_factory=list)
    out_of_scope: list = field(default_factory=list)
    failed: list = field(default_factory=list)
    nested_sitemaps: list = field(default_factory=list)
    favicon_hash: str = ""
    not_found: list = field(default_factory=list)
    redirects: list = field(default_factory=list)
    internal_redirects: list = field(default_factory=list)
    cert_sans: tuple = ()
    requests: int = 0

    @property
    def disallow(self):
        """Disallow routes across the fetched robots.txt (SPEC 7)."""
        out = []
        for page in self.pages:
            if (urlsplit(page.url).path or "").endswith("/robots.txt"):
                out.extend(DISALLOW_RE.findall(page.body))
        return out


def _host(url):
    """Scope is the domain, never the port (SPEC 7)."""
    return urlsplit(url).hostname or ""


def _fetch(transport, url, base_host, result):
    result.requests += 1
    try:
        response = transport(url)
    except transport_mod.TransportError as exc:
        result.failed.append(f"{url}: {exc}")
        return None
    if getattr(response, "tls", ()):
        result.cert_sans = tuple(sorted(set(result.cert_sans) | set(response.tls)))
    final = response.url or url
    landed = _host(final)
    if landed and landed != base_host:
        if is_local_host(landed):
            result.internal_redirects.append(final)
            result.redirects.append(final)
        else:
            result.out_of_scope.append(final)
            result.redirects.append(final)
            return None
    page = Page(final, response.status, response.headers, response.body, response.raw)
    result.pages.append(page)
    return page


def _absorb(requested, page, result):
    """Read the special statics; the final URL decides, not the requested one."""
    path = urlsplit(page.url).path or requested
    if path.endswith("/favicon.ico") and page.status == 200:
        result.favicon_hash = hashlib.sha256(page.raw).hexdigest()[:16]
        for other in result.pages:
            other.favicon = result.favicon_hash
    elif path.endswith("/sitemap.xml") and SITEMAPINDEX_RE.search(page.body):
        match = LOC_ONE_RE.search(page.body)
        if match is not None:
            nested = urlsplit(urljoin(page.url, match.group(1))).path
            if nested and nested not in result.nested_sitemaps:
                result.nested_sitemaps.append(nested)


DECLARED_RE = re.compile(r"""(?:src|href)\s*=\s*["']([^"'<>]+)["']""")


def _declared(html, base_url, base_host, limit):
    """Same-host resources the page itself loads, in document order (SPEC 7)."""
    out = []
    for match in DECLARED_RE.finditer(html):
        url = urljoin(base_url, match.group(1))
        if _host(url) != base_host:
            continue
        path = urlsplit(url).path
        if not path or path in out:
            continue
        if path.rsplit(".", 1)[-1] not in RELATIVE_EXT:
            continue
        out.append(path)
        if len(out) >= limit:
            break
    return out


def visitor(transport, base_url, max_pages=VISITOR_MAX, pace=None):
    """The target itself plus at most max_pages static assets (SPEC 7).

    `pace` runs between fetches and never before the first: a browser loads the
    document and then asks for what it needs, it does not wait first.
    """
    base_host = _host(base_url)
    result = ReconResult()
    root = _fetch(transport, base_url, base_host, result)
    seen = set()
    queued = []
    if root is not None:
        _absorb("/", root, result)
        seen.add(urlsplit(root.url).path)
        queued = _declared(root.body, root.url, base_host, max_pages)
    fetched = 0
    paths = queued + list(STATIC_PATHS)
    for index, path in enumerate(paths):
        if fetched >= max_pages:
            break
        if path in seen:
            continue
        if pace is not None:
            pace()
        fetched += 1
        page = _fetch(transport, urljoin(base_url, path), base_host, result)
        if page is not None:
            _absorb(path, page, result)
            seen.add(path)
            for nested in result.nested_sitemaps:
                if nested not in seen and nested not in paths:
                    paths.insert(index + 1, nested)
    if pace is not None:
        pace()
    baseline = _fetch(transport, urljoin(base_url, baseline_path()), base_host, result)
    if baseline is not None:
        result.pages[:] = [page for page in result.pages if page is not baseline]
        result.not_found.append(baseline)
    return result


def fingerprint(page):
    """Favicon, title and a stable header signature (SPEC 7)."""
    match = TITLE_RE.search(page.body)
    title = match.group(1).strip() if match else ""
    stable = ",".join(
        f"{name}={value}"
        for name, value in sorted(page.headers.items())
        if name.lower() not in VOLATILE_HEADERS
    )
    return (title, stable, page.favicon)


def cluster(pages):
    groups = {}
    for page in pages:
        groups.setdefault(fingerprint(page), []).append(page)
    return {key: len(value) for key, value in groups.items()}


def representatives(pages):
    groups = {}
    for page in pages:
        groups.setdefault(fingerprint(page), []).append(page)
    return [value[0] for value in groups.values()]


def score_name(host):
    """Every label counts, and a hint must be a whole segment of it."""
    labels = host.lower().split(".")[:-1]
    score = 0
    for label in labels:
        segments = [part for part in re.split(r"[-_0-9]+", label) if part]
        score += sum(weight for hint, weight in NAME_HINTS if hint in segments)
    return score + max(0, 10 - 2 * host.count("."))


def rank_subdomains(hosts, limit=20):
    ordered = sorted(
        {host.lower() for host in hosts}, key=lambda host: (-score_name(host), host)
    )
    return ordered[:limit], ordered[limit:]
