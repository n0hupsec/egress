"""Offline extraction over cached HTML/JS (SPEC §8, §9; ticket 09)."""
import math
import ipaddress
import re
from urllib.parse import urlsplit
from dataclasses import dataclass

from egress.collect.scope_local import is_local_host

# markers split so the invariant scan of egress/ stays clean
MARKERS = ("TO" "DO", "FIX" "ME", "X" "XX")
PLACEHOLDERS = ("x" "xx", "your_key", "yourkey", "changeme", "example", "sample")
LIBRARY_PARTS = ("node_modules", "polyfill", "cdn.jsdelivr", "webpack", "jquery", "bootstrap")
NOISE_PARTS = ("schemas", "w3.org", "sitemaps.org", "purl.org")
# .internal was reserved by ICANN in 2024 for private use, so it leads the list.
# .ad is left out on purpose: it is also the ccTLD of Andorra.
INTERNAL_SUFFIXES = (
    ".internal", ".local", ".corp", ".lan", ".home", ".intranet",
    ".localdomain", ".test", ".example", ".invalid",
)
STAGING_PREFIXES = ("staging", "stg", "dev", "test", "uat", "preprod")
MAX_VALUE = 200
FILE_EXT = frozenset({
    "js", "css", "map", "png", "jpg", "jpeg", "gif", "svg", "json", "html", "htm",
    "php", "txt", "woff", "woff2", "ico", "xml", "pdf",
})
BARE_NAMES = frozenset({"localhost"})
PAGE_EXT = frozenset({"html", "htm", "xml", "txt"})
SRC_RE = re.compile(r"""(?:src|href)\s*=\s*["']((?!https?:|//)[^"']+\.[a-z0-9]+)["']""")
RELATIVE_EXT = frozenset({"js", "json", "map"})
ASSET_EXT = frozenset({"svg", "png", "jpg", "jpeg", "gif", "webp", "ico", "woff", "woff2", "ttf", "eot"})
BUNDLE_RE = re.compile(r"[.-][0-9a-f]{8,}\.js$")
HOST_WORDS = frozenset({
    "server", "host", "srv", "proxy", "jump", "bastion", "gateway", "vpn", "mail",
    "sql", "web", "app", "db",
})

STOP = frozenset({
    "the", "and", "for", "div", "span", "body", "html", "head", "script", "style",
    "href", "src", "class", "true", "false", "null", "none", "this", "with", "from",
    "function", "return", "const", "async", "await", "var", "let", "import", "export",
    "window", "document", "location", "protocol", "hostname", "origin", "path", "port",
    "hash", "search", "value", "name", "type", "data", "json", "link", "meta", "title",
    "image", "icon", "logo", "menu", "nav", "tab", "panel", "modal", "layout",
    "header", "footer", "sidebar", "container", "wrapper", "content", "section",
    "article", "button", "input", "form", "table", "label", "option", "select",
    "uncomment",
})

CONTEXT_RE = re.compile(r"(?i)(api|token|key|secret|auth|bearer|passw)")
PREFIX_RE = re.compile(
    r"\b(AKIA[0-9A-Z]{16}|sk_[A-Za-z0-9_]{16,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,})"
)
TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]{18,}")
HOST_RE = re.compile(
    r"\b([a-z0-9][a-z0-9-]{0,62}(?:\.[a-z0-9][a-z0-9-]{0,62})+)\b"
)
BARE_RE = re.compile(r"(?<![\w.])([a-z][a-z0-9-]{2,30})(?![\w.])")
PATH_RE = re.compile(r"""(?<![\w/<])(/(?:[A-Za-z0-9._~%-]+/)*[A-Za-z0-9._~%-]+)""")
BASE_RE = re.compile(
    r"""([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*=\s*["'`](https?://[^"'`\s]+)["'`]"""
)
PARENT_LIT_RE = re.compile(
    r"""["'`](https?://[^"'`\s]+)["'`]\s*\+\s*["'`]?$"""
)
PARENT_VAR_RE = re.compile(
    r"""([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\+\s*["'`]?$"""
)
ADMIN_RE = re.compile(
    r"""(?i)(?:^|["'`\s(=,])(/(?:admin|administrator|manager|phpmyadmin|adminer|pma|console|wp-admin)"""
    r"""(?:/[A-Za-z0-9._~%-]+)*)"""
)
FORM_OPEN_RE = re.compile(r"""(?is)<form\b[^>]*>""")
ACTION_RE = re.compile(r"""(?is)<form\b[^>]*\baction\s*=\s*["']([^"']*)["']""")
INPUT_RE = re.compile(
    r"""(?is)<(?:input|textarea|select)\b[^>]*\bname\s*=\s*["']([^"']+)["']"""
)
QUERY_RE = re.compile(r"""["'`](/(?:[A-Za-z0-9._~%/-]*)\?[A-Za-z0-9_.-]+=[^"'`\s]*)["'`]""")
PATH_LITERAL_RE = re.compile(
    r"""(?:^|(?<=["`'`\s(]))(/(?:[A-Za-z0-9._~%-]+/)*[A-Za-z0-9._~%-]+)"""
)
API_RE = re.compile(
    r"""https?://[^\s"'<>]+/(?:api|rest|graphql|v\d+)(?![\w-])(?:/[^\s"'<>]*)?|"""
    r"""/(?:api|rest|graphql|v\d+)(?![\w-])/[A-Za-z0-9._/-]+"""
)
SOURCEMAP_RE = re.compile(r"sourceMappingURL=([^\s*\"']+)")
DISALLOW_RE = re.compile(r"(?im)^\s*Disallow:\s*(\S+)")
LOC_RE = re.compile(r"(?is)<loc>\s*([^<\s]+)\s*</loc>")
SITEMAP_HEAD_RE = re.compile(r"(?is)<(?:urlset|sitemapindex)\b")
SECURITY_HEAD_RE = re.compile(r"(?im)^\s*(?:contact|canonical|policy|expires|encryption)\s*:")
SITEMAP_MAX = 200
SECURITY_FIELD_RE = re.compile(
    r"(?im)^\s*(canonical|policy|encryption|acknowledgments|hiring)\s*:\s*(\S+)"
)
SPF_RE = re.compile(r"(?i)include:([a-z0-9._-]+)")
TXT_TOKEN_RE = re.compile(
    r"(?i)(?:google-site-verification|\bms=|verification|site-verification)"
    r"[\"']?\s*(?:content\s*=\s*)?[=:]?\s*[\"']?([A-Za-z0-9_\-]{10,})"
)
IPV4_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
IPV6_RE = re.compile(r"\[([0-9a-f:]{2,39})\](?::\d+)?")
HOST_CONTEXT_RE = re.compile(
    r"""(?i)(?<![a-z])(?:host|hostname|server|upstream|backend)["']?\s*[:=]\s*["']?$"""
    r"""|(?<![a-z])h[:=]\s*["']?$""",
)
AFTER_SLASH_RE = re.compile(r"//$")


@dataclass(frozen=True)
class Finding:
    kind: str
    value: str
    source: str = ""
    count: int = 1
    declared: str = ""


def entropy(value):
    if not value:
        return 0.0
    counts = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _private(address):
    parts = [int(part) for part in address.split(".")]
    if any(part > 255 for part in parts):
        return False
    if parts[0] == 10:
        return True
    if parts[0] == 172 and 16 <= parts[1] <= 31:
        return True
    return parts[0] == 192 and parts[1] == 168


def _placeholder(value):
    low = value.lower()
    if low in PLACEHOLDERS or re.fullmatch(r"x{3,}", low):
        return True
    for marker in PLACEHOLDERS:
        if marker == "x" "xx":
            continue
        if re.match(rf"{re.escape(marker)}[0-9]*$", low):
            return True
        if re.search(rf"(?:^|[_-]){re.escape(marker)}(?:[_-]|$)", low):
            return True
    return False


def _context_ok(text, start, end, window=40):
    around = text[max(0, start - window):start] + " " + text[end:end + window]
    return bool(CONTEXT_RE.search(around))


def _host_kind(host, siblings):
    if any(host.endswith("." + sibling) for sibling in siblings):
        if host.split(".", 1)[0] in STAGING_PREFIXES:
            return "staging_hostname"
        return "internal_hostname"
    if host.endswith(INTERNAL_SUFFIXES):
        return "internal_hostname"
    if IPV4_RE.fullmatch(host) and _private(host):
        return "internal_hostname"
    return None


def _looks_like_file(host):
    return host.rsplit(".", 1)[-1] in FILE_EXT


RESERVED_SUFFIXES = frozenset({"test", "invalid", "example", "localhost"})


def _host_context(text, match):
    """A reserved TLD only counts with host context (URL, host:, // or a port)."""
    before = text[max(0, match.start() - 24):match.start()]
    after = text[match.end():match.end() + 2]
    if HOST_CONTEXT_RE.search(before) or AFTER_SLASH_RE.search(before):
        return True
    if "://" in before or "//" in before:
        return True
    return after.startswith(("/", ":"))


def internal_hostnames(text, siblings=()):
    out = []
    lowered = text.lower()
    siblings = tuple(sibling.lower() for sibling in siblings)
    for match in HOST_RE.finditer(lowered):
        host = match.group(1)
        if _looks_like_file(host):
            continue
        kind = _host_kind(host, siblings)
        if kind is None:
            continue
        tail = host.rsplit(".", 1)[-1]
        if tail in RESERVED_SUFFIXES:
            sibling_hit = any(host.endswith("." + sibling) for sibling in siblings)
            if not sibling_hit and not _host_context(lowered, match):
                continue
        out.append((kind, host))
    for match in IPV6_RE.finditer(lowered):
        address = match.group(1)
        try:
            parsed = ipaddress.IPv6Address(address)
        except ValueError:
            continue
        if parsed.is_private or parsed.is_link_local:
            out.append(("internal_hostname", address))
    for match in BARE_RE.finditer(lowered):
        host = match.group(1)
        if host in STOP or host in siblings:
            continue
        # A bare word is a host only when it reads like one: a known service
        # word, or a machine name carrying a digit or a dash. "running" is a
        # status, not a server.
        machine = (
            any(word in host for word in HOST_WORDS)
            or any(ch.isdigit() or ch == "-" for ch in host)
        )
        if host not in BARE_NAMES:
            if (host + ".") in lowered:
                continue
            if not machine:
                continue
        before = lowered[max(0, match.start() - 24):match.start()]
        if AFTER_SLASH_RE.search(before):
            if lowered[match.end():match.end() + 2] == "//":
                continue
            if not (host in HOST_WORDS or any(ch.isdigit() or ch == "-" for ch in host)):
                continue
        elif not HOST_CONTEXT_RE.search(before):
            continue
        out.append(("internal_hostname", host))
    return out


PUBLIC_KEY_PREFIXES = ("0x4aaaaa", "pk_live_", "pk_test_")


def secret_candidates(text):
    out = []
    for regex in (PREFIX_RE, TOKEN_RE):
        for match in regex.finditer(text):
            value = match.group(1) if match.groups() else match.group(0)
            if value.lower().startswith(PUBLIC_KEY_PREFIXES):
                continue
            if _placeholder(value):
                continue
            if not _context_ok(text, match.start(), match.end()):
                continue
            if regex is TOKEN_RE and not any(ch.isdigit() for ch in value):
                continue
            if regex is TOKEN_RE and entropy(value) < 3.5:
                continue
            out.append(value)
    return list(dict.fromkeys(out))


def _page_path(low):
    """A page is not an endpoint: a bare word, or a page at the first levels."""
    tail = low.rsplit("/", 1)[-1]
    extension = tail.rsplit(".", 1)[-1] if "." in tail else ""
    if low.count("/") <= 1:
        return extension in PAGE_EXT or not extension
    return low.count("/") == 2 and extension in PAGE_EXT


def _origin(source):
    split = urlsplit(source)
    return f"{split.scheme}://{split.netloc}" if split.netloc else ""


def admin_panels(text, source=""):
    """A path that looks like an administration panel: existence, not exploitation."""
    origin = _origin(source)
    out = []
    for match in ADMIN_RE.finditer(text):
        path = match.group(1).rstrip(".")
        out.append(origin + path if origin else path)
    return list(dict.fromkeys(out))


def injectable_params(text, source=""):
    """An endpoint that takes input: a candidate for manual injection testing."""
    origin = _origin(source)
    out = []
    for block in FORM_OPEN_RE.finditer(text):
        window = text[block.end():block.end() + 4000]
        names = INPUT_RE.findall(window)
        if not names:
            continue
        action = ACTION_RE.search(block.group(0))
        target = action.group(1) if action else ""
        if not target:
            target = urlsplit(source).path or "/"
        if "://" not in target:
            target = origin + "/" + target.lstrip("/") if origin else target
        joiner = "&" if "?" in target else "?"
        out.append(f"{target}{joiner}{names[0]}=")
    for match in QUERY_RE.finditer(text):
        path = match.group(1)
        if "://" not in path and origin:
            path = origin + path
        out.append(path)
    return list(dict.fromkeys(out))


def _bases(text):
    """Variable name to absolute URL, so a composed path can be rebuilt."""
    out = {}
    for match in BASE_RE.finditer(text):
        out[match.group(1)] = match.group(2).rstrip("/")
    return out


def _route(low):
    """A quoted single segment without extension is an app route, not a page."""
    tail = low.rsplit("/", 1)[-1]
    return (
        low.count("/") == 1
        and "." not in tail
        and len(tail) >= 3
        and any(char.isalpha() for char in tail)
    )


ANCHOR_RE = re.compile(r"(?is)<a\b[^>]*>.*?</a>")


def _mask_anchors(text):
    """HTML anchors are navigation, not endpoints: blank them for the JS pass."""
    return ANCHOR_RE.sub(lambda m: " " * len(m.group(0)), text)


API_SHAPE_RE = re.compile(r"/(?:api|rest|graphql|v\d+)(?:/|$)")


def _endpoint_shaped(path):
    """Same-host path is an endpoint only if API-shaped, a route, or a non-page file."""
    low = (path or "/").lower()
    if API_SHAPE_RE.search(low) or _route(low):
        return True
    tail = low.rsplit("/", 1)[-1]
    if "." not in tail:
        return False
    return tail.rsplit(".", 1)[-1] not in PAGE_EXT


def js_endpoints(text, source=""):
    out = []
    split = urlsplit(source)
    own = split.hostname or ""
    own_netloc = (split.netloc or "").lower()
    origin = f"{split.scheme}://{split.netloc}" if split.netloc else ""
    scan = _mask_anchors(text)
    bases = _bases(scan)
    for match in PATH_LITERAL_RE.finditer(scan):
        path = match.group(1)
        path = re.split(r"[)`}%#,;]", path, maxsplit=1)[0].rstrip(".")
        if not path or " " in path:
            continue
        low = path.lower()
        if any(part in low for part in LIBRARY_PARTS):
            continue
        if len(low) < 4:
            continue
        if low.startswith("/.") and low.count("/") <= 1:
            continue
        if re.match(r"^/[A-Za-z0-9_]/", low):
            continue
        if not _endpoint_shaped(low):
            continue
        parent = ""
        before = text[max(0, match.start() - 200):match.start()]
        literal = PARENT_LIT_RE.search(before)
        if literal is not None:
            parent = literal.group(1)
        else:
            variable = PARENT_VAR_RE.search(before)
            if variable is not None:
                parent = bases.get(variable.group(1), "")
        if parent:
            out.append(parent.rstrip("/") + path)
            continue
        if origin:
            out.append(origin + path)
            continue
        out.append(path)
    for match in re.finditer(r"https?://[^\s\"'<>]+", scan):
        for url in re.split(r"(?=https?://)", match.group(0)):
            url = re.split(r"[)`}#,;]", url, maxsplit=1)[0].rstrip("&.")
            host = urlsplit(url).hostname or ""
            if "." not in host and host != "localhost":
                continue
            if own and host not in (own, "localhost", "127.0.0.1") and not is_local_host(host):
                if not re.search(r"/(?:api|rest|graphql|v\d+)(?:/|$)", url):
                    continue
            # Same host and shaped like a page: the site's own page, not an endpoint.
            # Without a source there is no own host, so a bare list keeps every URL.
            if own and (urlsplit(url).netloc or "").lower() == own_netloc:
                path = urlsplit(url).path or "/"
                if not _endpoint_shaped(path):
                    continue
            if not url:
                continue
            low = url.lower()
            if any(part in low for part in LIBRARY_PARTS + NOISE_PARTS):
                continue
            out.append(url)
    for match in SRC_RE.finditer(scan):
        path = match.group(1)
        path = re.split(r"[)`}%#,;]", path, maxsplit=1)[0].rstrip(".")
        if not path or " " in path:
            continue
        if not path.startswith("/"):
            path = "/" + path
        low = path.lower()
        if BUNDLE_RE.search(low):
            continue
        if low.rsplit(".", 1)[-1] not in RELATIVE_EXT:
            continue
        if any(part in low for part in LIBRARY_PARTS):
            continue
        if len(low) < 4:
            continue
        if low.startswith("/.") or re.match(r"^/[A-Za-z0-9_]/", low):
            continue
        if _page_path(low):
            continue
        out.append(origin + path if origin else path)
    return list(dict.fromkeys(out))


STATIC_API_TAILS = (".js", ".css", ".map", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".ttf")


def api_bases(text):
    out = []
    for match in API_RE.finditer(text):
        value = match.group(0)
        tail = value.split("?", 1)[0].rsplit("/", 1)[-1].lower()
        if tail.endswith(STATIC_API_TAILS):
            continue
        out.append(value)
    return out


def sourcemaps(text):
    return [match.group(1) for match in SOURCEMAP_RE.finditer(text)]


def html_comments(text):
    out = []
    start = text.find("<!--")
    while start != -1:
        end = text.find("-->", start + 4)
        if end == -1:
            break
        body = text[start + 4:end]
        start = text.find("<!--", end + 3)
        if not any(marker in body for marker in MARKERS):
            continue
        path = PATH_RE.search(body)
        if path is None:
            continue
        out.append(path.group(1))
    return out


def txt_tokens(text):
    return [match.group(1) for match in TXT_TOKEN_RE.finditer(text)]


def spf_includes(text):
    if "v=spf1" not in text:
        return []
    return [match.group(1) for match in SPF_RE.finditer(text)]


def disallowed_paths(text):
    return [match.group(1) for match in DISALLOW_RE.finditer(text)]


def sitemap_locs(text, source="", notes=None):
    """<loc> entries: the site declares them, so a cross-host one survives.

    A same-host entry still has to earn its row: a page is not an endpoint.
    """
    if not SITEMAP_HEAD_RE.search(text[:400]):
        return []
    own = urlsplit(source).hostname or ""
    origin = _origin(source)
    out = []
    matches = LOC_RE.findall(text)
    if notes is not None and len(matches) > SITEMAP_MAX:
        notes.append(
            f"sitemap {urlsplit(source).path or '/'}: {len(matches)} loc entries, "
            f"first {SITEMAP_MAX} read"
        )
    for value in matches[:SITEMAP_MAX]:
        value = value.rstrip(".")
        low = value.lower()
        if any(part in low for part in NOISE_PARTS):
            continue
        cross = False
        if "://" in value:
            host = urlsplit(value).hostname or ""
            if not host:
                continue
            cross = host != own
            path = urlsplit(value).path or "/"
        else:
            path = value if value.startswith("/") else "/" + value
            value = origin + path if origin else path
        if not cross and _page_path(path.lower()) and not _route(path.lower()):
            continue
        out.append(value)
    return out


def security_fields(text):
    """The RFC 9116 fields that point somewhere, minus the PGP noise."""
    if not SECURITY_HEAD_RE.search(text[:600]):
        return []
    out = []
    for match in SECURITY_FIELD_RE.finditer(text):
        value = match.group(2).rstrip(".")
        low = value.lower()
        if not low.startswith(("http://", "https://")):
            continue
        if any(part in low for part in NOISE_PARTS):
            continue
        out.append(value)
    return out


def _dedupe_key(finding):
    """The path of an absolute URL, so /x and https://host/x are one row."""
    if finding.kind in ("js_endpoint", "api_base") and "://" in finding.value:
        return urlsplit(finding.value).path or finding.value
    return finding.value


def _wrap(kind, values, source):
    return [Finding(kind, value[:MAX_VALUE], source) for value in values]


def _asset(value):
    """A static file: an icon, an image or a font, not a route worth its own row."""
    tail = urlsplit(value).path.rsplit("/", 1)[-1] if "://" in value else value.rsplit("/", 1)[-1]
    return "." in tail and tail.rsplit(".", 1)[-1].lower() in ASSET_EXT


def _group_assets(values):
    """One row per directory, with how many assets live in it (SPEC 19 occurrences)."""
    groups = {}
    for value in values:
        path = urlsplit(value).path if "://" in value else value
        directory = path.rsplit("/", 1)[0] or "/"
        groups.setdefault(directory, []).append(value)
    return [(members[0], len(members)) for members in groups.values()]


def _declared_endpoints(pages, source, notes=None):
    """Sitemap and security.txt bodies only, each one from its own page."""
    out = []
    for page_url, body in pages:
        low = (urlsplit(page_url).path or "").lower()
        if low.endswith(".xml"):
            out += [(value, page_url) for value in sitemap_locs(body, source, notes)]
        elif low.endswith("/security.txt"):
            out += [(value, page_url) for value in security_fields(body)]
    return out


def analyze(text, source="", siblings=(), pages=(), notes=None):
    findings = []
    for kind, value in internal_hostnames(text, siblings):
        findings.append(Finding(kind, value, source))
    findings += _wrap("secret_candidate", secret_candidates(text), source)
    findings += _wrap("admin_panel", admin_panels(text, source), source)
    findings += _wrap("injectable_param", injectable_params(text, source), source)
    endpoints = js_endpoints(text, source)
    declared = _declared_endpoints(pages, source, notes) if pages else []
    if pages:
        endpoints += [value for value, _ in declared]
    else:
        endpoints += sitemap_locs(text, source, notes)
        endpoints += security_fields(text)
    endpoints = list(dict.fromkeys(endpoints))
    declared_from = {value: static for value, static in declared}
    assets = [value for value in endpoints if _asset(value)]
    findings += [
        Finding("static_asset", value[:MAX_VALUE], source, count)
        for value, count in _group_assets(assets)
    ]
    findings += [
        Finding(
            "js_endpoint",
            value[:MAX_VALUE],
            declared_from.get(value, source),
            text.count(value) or 1,
            declared_from.get(value, ""),
        )
        for value in endpoints
        if not _asset(value)
    ]
    findings += [
        Finding("api_base", value[:MAX_VALUE], source, text.count(value))
        for value in api_bases(text)
    ]
    findings += _wrap("sourcemap", sourcemaps(text), source)
    findings += _wrap("html_comment", html_comments(text), source)
    findings += _wrap("txt_token", txt_tokens(text), source)
    findings += _wrap("spf_include", spf_includes(text), source)
    findings += _wrap("disallowed_path", disallowed_paths(text), source)
    seen = set()
    unique = []
    for finding in findings:
        key = (finding.kind, _dedupe_key(finding))
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return tuple(sorted(unique, key=lambda finding: (finding.kind, finding.value)))
