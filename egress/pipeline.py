"""Stage orchestration from real sources (SPEC §6, §7, §8, §10; ticket 13)."""
from egress.plan import commands
import re
import socket
from dataclasses import dataclass

from egress.analyze import Finding, analyze
from egress.analyze import cve, posture
from egress.analyze.leaks import leaks, missing_security_headers
from egress.analyze.xss import detect
from egress.collect.dns import resolve_host
from egress.collect.scope_local import is_local_host as _is_local_host
from urllib.parse import urlsplit

from egress.collect import sources
from egress.collect.recon import visitor
from egress.infer.cdn import is_cdn
from egress.infer.resolve import resolve

KIND_MAP = {
    "internal_hostname": ("A", "internal hostname reachable from the DMZ"),
    "staging_hostname": ("A", "staging hostname pointing inside"),
    "js_endpoint": ("B", "endpoint may reach the internal network"),
    "admin_panel": ("B", "administration panel may be exposed"),
    "injectable_param": ("B", "parameter takes input into a query"),
    "static_asset": ("B", "static asset served under the edge"),
    "api_base": ("B", "api base may front an internal service"),
    "secret_candidate": ("B", "candidate secret may unlock a crossing"),
    "sourcemap": ("B", "source map may leak internal paths"),
    "disallowed_path": ("B", "disallowed path may be unprotected"),
    "html_comment": ("B", "comment mentions an internal path"),
    "txt_token": ("B", "verification token confirms domain control"),
    "spf_include": ("B", "spf include reveals a mail provider"),
    "xss_indicated": ("B", "reflected input may cross the login panel"),
    "csp_host": ("B", "CSP names an origin it trusts"),
    "cors_origin": ("B", "CORS trusts another origin"),
    "cookie_domain": ("B", "a cookie is scoped to a parent domain"),
    "proxy_header": ("B", "a proxy header names its backend"),
    "preconnect": ("B", "the page preconnects to another origin"),
    "form_action": ("B", "a form posts to another origin"),
    "redirect_target": ("B", "the edge redirects to another origin"),
    "security_header_absent": ("B", "a security header is missing"),
    "cookie_flag_absent": ("B", "a cookie is set without a flag"),
    "version_disclosure": ("B", "the response discloses a version"),
    "sri_absent": ("B", "an external script has no integrity"),
    "mixed_content": ("B", "an https page pulls http resources"),
    "https_redirect_absent": ("B", "the edge does not force https"),
    "ssrf_param": ("B", "a parameter takes a URL"),
    "known_cve": ("B", "the version is below a known fix"),
    "default_page": ("B", "the server still shows its shipped page"),
    "verbose_error": ("B", "the page leaks a stack trace"),
    "auth_challenge": ("B", "the edge asks for a credential scheme")
}

BASE_BY_KIND = {
    "internal_hostname": 30,
    "staging_hostname": 25,
    "disallowed_path": 18,
    "api_base": 30,
    "secret_candidate": 30,
    "js_endpoint": 20,
    "admin_panel": 30,
    "injectable_param": 20,
    "static_asset": 8,
    "sourcemap": 15,
    "html_comment": 15,
    "txt_token": 10,
    "spf_include": 10,
    "xss_indicated": 35,
    "redirect_target": 30,
    "cors_origin": 30,
    "csp_host": 25,
    "proxy_header": 25,
    "form_action": 25,
    "cookie_domain": 20,
    "preconnect": 20,
    "security_header_absent": 12,
    "mixed_content": 12,
    "version_disclosure": 10,
    "cookie_flag_absent": 20,
    "sri_absent": 15,
    "ssrf_param": 30,
    "known_cve": 30,
    "verbose_error": 15,
    "default_page": 18,
    "auth_challenge": 20,
    "https_redirect_absent": 25,
}
NAME_HINTS = (
    "admin", "jump", "proxy", "vpn", "db", "internal", "staging", "dev", "test",
    "mail", "backup", "git", "env", "api", "sso", "jenkins", "gitlab",
)
PIVOT_HINTS = ("vpn", "jump", "proxy")

KIND_FOR = {
    "internal_hostname": "dns_record",
    "staging_hostname": "dns_record",
    "xss_indicated": "html_comment",
}

@dataclass(frozen=True)
class Stages:
    ip: str
    recon: object
    findings: tuple
    resolution: object
    b_signals: tuple = ()
    degraded: tuple = ()
    source_hosts: tuple = ()
    source_requests: int = 0

def _has_aaaa(host):
    """True when the host has an AAAA record; a passive DNS lookup."""
    if not host:
        return False
    try:
        return bool(socket.getaddrinfo(host, None, socket.AF_INET6))
    except (OSError, socket.gaierror):
        return False


DATACENTER_PTR = (
    "amazonaws.com", "googleusercontent.com", "cloudapp.azure", "cloudapp.net",
    "hetzner.com", "your-server.de", "ovh.net", "digitalocean.com",
    "linodeusercontent.com", "vultr.com", "scw.cloud", "oraclecloud.com",
    "contabo.com", "leaseweb.com",
)

CDN_PTR = (
    "cdn-", "cdn.", "cloudfront.net", "akamai", "edgekey", "edgesuite",
    "fastly", "cloudflare", "incapdns", "azureedge", "azurefd", "b-cdn", "cdn77",
)


def _ptr_of(ip):
    """Reverse DNS of the resolved address; a datacenter PTR is an origin signal."""
    if not ip:
        return ""
    try:
        return socket.gethostbyaddr(ip)[0].lower()
    except (OSError, socket.gaierror):
        return ""


def signals(recon, ip, open_ports=(), has_aaaa=False, pointer=""):
    out = []
    for page in recon.pages:
        lowered = {key.lower(): value for key, value in page.headers.items()}
        if "cf-ray" in lowered or "x-akamai-request-id" in lowered or "x-cache" in lowered:
            out.append("cf_ray_header")
    if ip in getattr(recon, "cert_sans", ()):
        out.append("cert_san_on_ip")
    if is_cdn(ip):
        out.append("cdn_asn")
    elif pointer and any(token in pointer for token in DATACENTER_PTR):
        out.append("a_direct_datacenter")
    if pointer and any(token in pointer for token in CDN_PTR):
        out.append("cdn_ptr")
    if has_aaaa and "cf_ray_header" in out:
        out.append("aaaa_unproxied")
    if any(port not in (80, 443, 8080, 8443) for port in open_ports):
        out.append("non_cdn_ports")
    return list(dict.fromkeys(out))

def _target(finding):
    """The URL a command must hit: the value when it is a path, else the source."""
    value = finding.value
    if value.startswith("/"):
        parts = urlsplit(finding.source or "")
        if parts.netloc:
            return f"{parts.scheme}://{parts.netloc}{value}"
        return value
    if value.startswith("http"):
        return value
    return finding.source or value

VALUE_PRIORITY = {
    "internal_hostname": 0,
    "staging_hostname": 0,
    "api_base": 1,
    "static_asset": 10,
    "disallowed_path": 2,
    "html_comment": 3,
    "sourcemap": 4,
    "secret_candidate": 5,
    "js_endpoint": 6,
    "admin_panel": 5,
    "injectable_param": 7,
    "txt_token": 7,
    "spf_include": 8,
    "xss_indicated": 9,
    "redirect_target": 11,
    "cors_origin": 12,
    "csp_host": 13,
    "proxy_header": 14,
    "form_action": 15,
    "cookie_domain": 16,
    "preconnect": 17,
    "security_header_absent": 18,
    "mixed_content": 19,
    "version_disclosure": 20,
    "cookie_flag_absent": 21,
    "sri_absent": 22,
    "https_redirect_absent": 23,
    "ssrf_param": 24,
    "known_cve": 25,
    "verbose_error": 26,
    "default_page": 27,
    "auth_challenge": 28,
}

CHANGE_BY_KIND = {
    "internal_hostname": {
        "downgrade": "the name does not resolve from the lab",
        "upgrade": "the name resolves to a private address from the lab",
    },
    "staging_hostname": {
        "downgrade": "the name does not resolve from the lab",
        "upgrade": "the name resolves to a private address from the lab",
    },
    "txt_token": {
        "downgrade": "the TXT record is absent",
        "upgrade": "the TXT record is served and matches",
    },
    "spf_include": {
        "downgrade": "the TXT record is absent",
        "upgrade": "the TXT record lists the include",
    },
    "secret_candidate": {
        "downgrade": "the value does not appear in the served tree",
        "upgrade": "the value appears in the served tree",
    },
    "html_comment": {
        "downgrade": "the body lacks the comment",
        "upgrade": "the body carries the same comment",
    },
    "sourcemap": {
        "downgrade": "the map is not served",
        "upgrade": "the map is served",
    },
    "js_endpoint": {
        "downgrade": "the path answers 404 from the lab",
        "upgrade": "the path answers 200 from the lab",
    },
    "admin_panel": {
        "downgrade": "the panel answers 404 from the lab",
        "upgrade": "the panel answers 200 or 401 from the lab",
    },
    "injectable_param": {
        "downgrade": "the parameter is static and never leaves the page",
        "upgrade": "the parameter reaches a query: test it by hand",
    },
    "static_asset": {
        "downgrade": "the asset answers 404 from the lab",
        "upgrade": "the asset is served from the lab",
    },
    "csp_host": {
        "downgrade": "the name does not resolve from the lab",
        "upgrade": "the name resolves to a private address from the lab",
    },
    "cors_origin": {
        "downgrade": "the origin no longer answers CORS from the lab",
        "upgrade": "the origin answers CORS from the lab",
    },
    "cookie_domain": {
        "downgrade": "the cookie is host only",
        "upgrade": "the cookie still carries the domain",
    },
    "proxy_header": {
        "downgrade": "the header is absent on a second fetch",
        "upgrade": "the header repeats on a second fetch",
    },
    "preconnect": {
        "downgrade": "the hint is gone from the page",
        "upgrade": "the hint repeats on a second fetch",
    },
    "form_action": {
        "downgrade": "the action is relative again",
        "upgrade": "the action still points at the origin",
    },
    "redirect_target": {
        "downgrade": "the edge stops redirecting",
        "upgrade": "the edge still redirects there",
    },
    "security_header_absent": {
        "downgrade": "the header appears on a second fetch",
        "upgrade": "the header stays absent on a second fetch",
    },
    "cookie_flag_absent": {
        "downgrade": "the cookie now carries the flag",
        "upgrade": "the flag is still missing on a second fetch",
    },
    "version_disclosure": {
        "downgrade": "the banner is stripped on a second fetch",
        "upgrade": "the banner repeats on a second fetch",
    },
    "sri_absent": {
        "downgrade": "the script gains an integrity attribute",
        "upgrade": "the script is still unhashed",
    },
    "mixed_content": {
        "downgrade": "the resource is now https",
        "upgrade": "the resource stays http",
    },
    "https_redirect_absent": {
        "downgrade": "the http URL now redirects to https",
        "upgrade": "the http URL still answers without a redirect",
    },
    "ssrf_param": {
        "downgrade": "the parameter no longer reflects the URL",
        "upgrade": "the server still fetches the URL we hand it",
    },
    "known_cve": {
        "downgrade": "the version moves above the fix",
        "upgrade": "the same version keeps being served",
    },
    "default_page": {
        "downgrade": "the page is replaced by the real one",
        "upgrade": "the shipped page is still there",
    },
    "verbose_error": {
        "downgrade": "the trace is replaced by a generic error",
        "upgrade": "the trace repeats on a second fetch",
    },
    "auth_challenge": {
        "downgrade": "the challenge disappears",
        "upgrade": "the same scheme is asked again",
    },
    "api_base": {
        "downgrade": "the path answers 404 from the lab",
        "upgrade": "the path answers 200 from the lab",
    },
    "disallowed_path": {
        "downgrade": "the path answers 404 from the lab",
        "upgrade": "the path answers 200 from the lab",
    },
    "xss_indicated": {
        "downgrade": "the reflected input is escaped",
        "upgrade": "the reflected input survives unescaped",
    },
}

def _change(kind):
    """The check that would move this kind, not a generic 404/200 (SPEC §17)."""
    return CHANGE_BY_KIND.get(kind) or {}

def raw_hypotheses(findings, ip, platform=None):
    raws = []
    seen = set()
    ordered = sorted(findings, key=lambda item: VALUE_PRIORITY.get(item.kind, 99))
    for index, finding in enumerate(ordered):
        key = urlsplit(finding.value).path if "://" in finding.value else finding.value
        if key in seen:
            continue
        seen.add(key)
        entry = KIND_MAP.get(finding.kind)
        if entry is None:
            continue
        klass, text = entry
        external = _is_external(finding.value, finding.source or "")
        raws.append({
            "id": f"h-{finding.kind}-{index}",
            "class": klass,
            "target": ip,
            "value": finding.value,
            "kind": KIND_FOR.get(finding.kind, finding.kind),
            "weight": "supporting",
            "ruled_out": False,
            "executed": False,
            "source_strength": "weak",
            "basis": "inference",
            "has_direct_observation": False,
            "heuristic_only": True,
            "source": finding.source or "analyze",
            "declared": getattr(finding, "declared", "") or "",
            "hypothesis": f"{text}: {finding.value}",
            "label": finding.kind,
            "observation": f"{finding.kind} = {finding.value}" + (" [external, not behind the DMZ]" if external else ""),
            "url": _target(finding),
            "occurrences": int(getattr(finding, "count", 1) or 1),
            "what_would_change_it": _change(finding.kind),
            "command": commands.for_kind(
                finding.kind,
                value=finding.value,
                url=_target(finding),
                host=ip,
                platform=platform,
            ),
            "p": {"via": 0.3, "service": 0.3, "cred": 0.2},
            **_interest_inputs(finding.kind, finding.value, finding.count, finding.declared, external),
        })
    return raws

def _dedupe(findings):
    """One finding per (kind, value); the same path on two pages is one row."""
    seen = set()
    out = []
    for finding in findings:
        key = (finding.kind, finding.value)
        if key in seen:
            continue
        seen.add(key)
        out.append(finding)
    return out

def collect(url, transport, resolver=None, sources_transport=None, executor=None, pace=None):
    ip = resolve_host(url, resolver)
    findings = []
    harvest = None
    if sources_transport is not None:
        domain = urlsplit(url).hostname
        harvest = sources.run(sources_transport, domain, executor)
        for found in sources.internal(harvest, (domain,)):
            findings.append(Finding("internal_hostname", found, "sources"))
    recon = visitor(transport, url, pace=pace)
    base_host = urlsplit(url).hostname or ""
    own = [page for page in recon.pages if (urlsplit(page.url).hostname or "") == base_host]
    other = [page for page in recon.pages if (urlsplit(page.url).hostname or "") != base_host]
    text = "\n".join(page.body for page in own)
    headers = own[0].headers if own else {}
    notes = []
    findings.extend(
        analyze(
            text,
            source=url,
            siblings=(base_host,),
            pages=[(page.url, page.body) for page in own],
            notes=notes,
        )
    )
    for page in other:
        findings.extend(
            analyze(
                page.body,
                source=page.url,
                siblings=(base_host,),
                pages=[(page.url, page.body)],
                notes=notes,
            )
        )
    for page in recon.pages:
        for kind, value in leaks(page):
            findings.append(Finding(kind, value, page.url))
        missing = sorted(missing_security_headers(page))
        if missing:
            findings.append(
                Finding("security_header_absent", ", ".join(missing), page.url, len(missing))
            )
        for value in posture.cookie_flags(page):
            findings.append(Finding("cookie_flag_absent", value, page.url))
        for value in posture.version_disclosure(page):
            findings.append(Finding("version_disclosure", value, page.url))
            for cve_id in cve.match(value):
                findings.append(Finding("known_cve", cve_id, page.url))
        for value in posture.scripts_without_sri(page):
            findings.append(Finding("sri_absent", value, page.url))
        for value in posture.mixed_content(page):
            findings.append(Finding("mixed_content", value, page.url))
        for value in posture.default_page(page):
            findings.append(Finding("default_page", value, page.url))
        for value in posture.verbose_error(page):
            findings.append(Finding("verbose_error", value, page.url))
        for value in posture.auth_challenge(page):
            findings.append(Finding("auth_challenge", value, page.url))
    for target in recon.redirects:
        findings.append(Finding("redirect_target", target, url))
    for page in recon.pages[:1]:
        https_url = posture.https_probe_url(page, url)
        if https_url:
            findings.append(Finding("https_redirect_absent", https_url, https_url))
        ssrf_url = posture.ssrf_probe_url(page)
        if ssrf_url:
            findings.append(Finding("ssrf_param", "next", ssrf_url))
    if detect(text, headers).level == "login_panel_xss_indicated":
        findings.append(Finding("xss_indicated", url, url))
    findings = _dedupe(findings)
    resolution = resolve(
        signals(
            recon,
            ip,
            has_aaaa=_has_aaaa(urlsplit(url).hostname or ""),
            pointer=_ptr_of(ip),
        )
    )
    b_signals = tuple(
        finding.value for finding in findings
        if KIND_MAP.get(finding.kind, ("B",))[0] == "B"
    )
    return Stages(
        ip, recon, tuple(findings), resolution, b_signals, tuple(notes),
        source_hosts=tuple(sorted(harvest.contacted)) if harvest else (),
        source_requests=len(harvest.contacted) if harvest else 0,
    )
# Bugcrowd VRT: an exposed admin portal and a secret on a public asset are P1;
# a banner or a public robots.txt is P5. A robots entry is a hint, not a route.
# Auth paths and api documents are what actually gets exploited next.
DECLARED_BASE_FACTOR = 0.6
AUTH_BOOST = 10
API_DOC_BOOST = 12
BASE_CEILING = 40
AUTH_RE = re.compile(
    r"/(?:login|signin|sign-in|auth|oauth|sso|token|refresh|session|password|"
    r"reset|forgot|register|openid-configuration)(?:/|$|\?)"
)
API_DOC_RE = re.compile(r"/(?:swagger|api-docs|openapi|redoc|graphql)(?:/|$|\.)")

# An external origin is not behind the DMZ: dog.ceo answering 200 says nothing
# about the target's interior, so it must not outrank a same-host or private path.
EXTERNAL_FACTOR = 0.55

def _value_host(value):
    """The host of an absolute value; a bare path or name has none."""
    return (urlsplit(value).hostname or "") if "://" in value else ""

def _is_external(value, source=""):
    """True when the value points at an origin that is not the target itself.

    Without a known target nothing can be called external, so the caller's own
    path keeps its weight instead of being discounted on a guess.
    """
    host = _value_host(value)
    if _is_local_host(host):
        return False
    target = urlsplit(source).hostname if "://" in (source or "") else ""
    if not target:
        return False
    return host != target

def _interest_inputs(kind, value, occurrences=1, declared="", external=False):
    """SPEC §19 inputs derived from the finding itself.

    A row the site merely declares in a static weighs less than a route its own
    code calls: a sitemap goes stale and a Policy is a document. The api hint
    still applies, so a declared api is not buried by the discount.
    """
    low = value.lower()
    hints = [hint for hint in NAME_HINTS if hint in low]
    path = urlsplit(value).path if "://" in value else value
    base = BASE_BY_KIND.get(kind, 10)
    if AUTH_RE.search(path):
        base += AUTH_BOOST
    if API_DOC_RE.search(path):
        base += API_DOC_BOOST
    base = min(base, BASE_CEILING)
    if declared:
        base = max(8, int(base * DECLARED_BASE_FACTOR))
    if external:
        base = max(6, int(base * EXTERNAL_FACTOR))
    return {
        "base": base,
        "path_depth": path.count("/"),
        "role": "vpn" if hints and any(h in PIVOT_HINTS for h in hints) else "web",
        "name_hints": len(hints),
        "signal": "preauth" if kind in ("disallowed_path", "api_base", "admin_panel", "auth_challenge") and not external else None,
        "pivot": bool(hints) and any(h in PIVOT_HINTS for h in hints),
        "criticality": kind == "internal_hostname" and bool(hints),
        "occurrences": int(occurrences or 1),
    }
