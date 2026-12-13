"""Stage orchestration from real sources (SPEC §6, §7, §8, §10; ticket 13)."""
import shlex
from dataclasses import dataclass

from egress.analyze import Finding, analyze
from egress.analyze.xss import detect
from egress.collect.dns import resolve_host
from urllib.parse import urlsplit

from egress.collect import sources
from egress.collect.recon import visitor
from egress.infer.resolve import resolve
from egress.infer.topology import classify_topology

KIND_MAP = {
    "internal_hostname": ("A", "internal hostname reachable from the DMZ", "getent hosts {value}"),
    "staging_hostname": ("A", "staging hostname pointing inside", "getent hosts {value}"),
    "js_endpoint": ("B", "endpoint may reach the internal network", "curl -s -o /dev/null -w '%{{http_code}}' {url}"),
    "api_base": ("B", "api base may front an internal service", "curl -s -o /dev/null -w '%{{http_code}}' {url}"),
    "secret_candidate": ("B", "candidate secret may unlock a crossing", "grep -ro '{value}' ."),
    "sourcemap": ("B", "source map may leak internal paths", "curl -s {url}"),
    "disallowed_path": ("B", "disallowed path may be unprotected", "curl -s -o /dev/null -w '%{{http_code}}' {url}"),
    "html_comment": ("B", "comment mentions an internal path", "curl -s {url}"),
    "txt_token": ("B", "verification token confirms domain control", "dig +short TXT {host}"),
    "spf_include": ("B", "spf include reveals a mail provider", "dig +short TXT {host}"),
    "xss_indicated": ("B", "reflected input may cross the login panel", "curl -s {url}"),
}

BASE_BY_KIND = {
    "internal_hostname": 30,
    "staging_hostname": 25,
    "disallowed_path": 30,
    "api_base": 25,
    "secret_candidate": 25,
    "js_endpoint": 20,
    "sourcemap": 20,
    "html_comment": 15,
    "txt_token": 10,
    "spf_include": 10,
    "xss_indicated": 35,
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
    topology: object
    b_signals: tuple = ()


def signals(recon, ip):
    out = []
    for page in recon.pages:
        lowered = {key.lower(): value for key, value in page.headers.items()}
        if "cf-ray" in lowered or "x-akamai-request-id" in lowered:
            out.append("cf_ray_header")
        if "x-cache" in lowered or "via" in lowered:
            out.append("cdn_asn")
    if ip in getattr(recon, "cert_sans", ()):
        out.append("cert_san_on_ip")
    if recon.out_of_scope:
        out.append("cname_to_cdn")
    if recon.favicon_hash and len(recon.pages) > 1:
        out.append("same_app_by_ip")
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
    "disallowed_path": 2,
    "html_comment": 3,
    "sourcemap": 4,
    "secret_candidate": 5,
    "js_endpoint": 6,
    "txt_token": 7,
    "spf_include": 8,
    "xss_indicated": 9,
}


def raw_hypotheses(findings, ip):
    raws = []
    seen = set()
    ordered = sorted(findings, key=lambda item: VALUE_PRIORITY.get(item.kind, 99))
    for index, finding in enumerate(ordered):
        if finding.value in seen:
            continue
        seen.add(finding.value)
        entry = KIND_MAP.get(finding.kind)
        if entry is None:
            continue
        klass, text, command = entry
        raws.append({
            "id": f"h-{finding.kind}-{index}",
            "class": klass,
            "target": ip,
            "kind": KIND_FOR.get(finding.kind, finding.kind),
            "weight": "supporting",
            "ruled_out": False,
            "executed": False,
            "source_strength": "weak",
            "basis": "inference",
            "has_direct_observation": False,
            "heuristic_only": True,
            "source": finding.source or "analyze",
            "hypothesis": f"{text}: {finding.value}",
            "label": finding.kind,
            "observation": f"{finding.kind} = {finding.value}",
            "command": command.format(
                value=shlex.quote(finding.value),
                url=shlex.quote(_target(finding)),
                host=shlex.quote(ip),
            ),
            "p": {"via": 0.3, "service": 0.3, "cred": 0.2},
            **_interest_inputs(finding.kind, finding.value),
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


def collect(url, transport, resolver=None, sources_transport=None, executor=None):
    ip = resolve_host(url, resolver)
    findings = []
    if sources_transport is not None:
        domain = urlsplit(url).hostname
        harvest = sources.run(sources_transport, domain, executor)
        for found in sources.internal(harvest, (domain,)):
            findings.append(Finding("internal_hostname", found, "sources"))
    recon = visitor(transport, url)
    text = "\n".join(page.body for page in recon.pages)
    headers = recon.pages[0].headers if recon.pages else {}
    findings.extend(analyze(text, source=url))
    if detect(text, headers).level == "login_panel_xss_indicated":
        findings.append(Finding("xss_indicated", url, url))
    findings = _dedupe(findings)
    resolution = resolve(signals(recon, ip))
    b_signals = tuple(
        finding.value for finding in findings
        if KIND_MAP.get(finding.kind, ("B",))[0] == "B"
    )
    return Stages(
        ip, recon, tuple(findings), resolution, classify_topology([], b_signals), b_signals
    )
def _interest_inputs(kind, value):
    """SPEC §19 inputs derived from the finding itself."""
    low = value.lower()
    hints = [hint for hint in NAME_HINTS if hint in low]
    return {
        "base": BASE_BY_KIND.get(kind, 10),
        "role": "vpn" if hints and any(h in PIVOT_HINTS for h in hints) else "web",
        "name_hints": len(hints),
        "signal": "preauth" if kind in ("disallowed_path", "api_base") else None,
        "pivot": bool(hints) and any(h in PIVOT_HINTS for h in hints),
        "criticality": kind == "internal_hostname" and bool(hints),
    }
