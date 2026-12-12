"""RECON_EXT as a visitor, zero packets (SPEC §7; ticket 10)."""
import hashlib

from egress.collect import transport as transport_mod
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

VISITOR_MAX = 2
STATIC_PATHS = (
    "/robots.txt",
    "/sitemap.xml",
    "/security.txt",
    "/humans.txt",
    "/.well-known/security.txt",
    "/favicon.ico",
)
DISALLOW_RE = re.compile(r"(?im)^\s*Disallow:\s*(\S+)")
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


@dataclass(frozen=True)
class Page:
    url: str
    status: int
    headers: dict
    body: str


@dataclass
class ReconResult:
    pages: list = field(default_factory=list)
    out_of_scope: list = field(default_factory=list)
    failed: list = field(default_factory=list)
    disallow: list = field(default_factory=list)
    favicon_hash: str = ""


def _host(url):
    return urlsplit(url).netloc.lower()


def _fetch(transport, url, base_host, result):
    try:
        response = transport(url)
    except transport_mod.TransportError as exc:
        result.failed.append(f"{url}: {exc}")
        return None
    final = response.url or url
    if _host(final) and _host(final) != base_host:
        result.out_of_scope.append(final)
        return None
    page = Page(final, response.status, dict(response.headers), response.body)
    result.pages.append(page)
    return page


def visitor(transport, base_url, max_pages=VISITOR_MAX):
    base_host = _host(base_url)
    result = ReconResult()
    _fetch(transport, base_url, base_host, result)
    fetched = 0
    for path in STATIC_PATHS:
        if fetched >= max_pages:
            break
        target = urljoin(base_url, path)
        if target in {page.url for page in result.pages}:
            continue
        page = _fetch(transport, target, base_host, result)
        if page is None:
            continue
        fetched += 1
        if path == "/robots.txt":
            result.disallow.extend(DISALLOW_RE.findall(page.body))
        elif path == "/favicon.ico":
            result.favicon_hash = hashlib.sha256(
                page.body.encode("utf-8", "surrogateescape")
            ).hexdigest()[:16]
    return result


def fingerprint(page):
    match = TITLE_RE.search(page.body)
    title = match.group(1).strip() if match else ""
    return (title, ",".join(f"{name}={value}" for name, value in sorted(page.headers.items())))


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
    label = host.split(".")[0].lower()
    score = sum(weight for hint, weight in NAME_HINTS if hint in label)
    return score + max(0, 10 - 2 * host.count("."))


def rank_subdomains(hosts, limit=20):
    ordered = sorted(set(hosts), key=lambda host: (-score_name(host), host))
    return ordered[:limit], ordered[limit:]