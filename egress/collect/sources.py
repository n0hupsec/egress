"""Passive external sources: crt.sh, Wayback, GitHub and the two CLI tools."""
import json
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from egress.analyze.extract import _host_kind
from egress.collect import transport as transport_mod

CRT_URL = "https://crt.sh/?q=%25.{domain}&output=json"
CDX_URL = (
    "https://web.archive.org/cdx/search/cdx?url=*.{domain}"
    "&output=json&fl=original&collapse=urlkey"
)
GITHUB_URL = "https://api.github.com/search/code?q={domain}"


@dataclass
class Harvest:
    _urls: set = field(default_factory=set)
    notes: list = field(default_factory=list)
    contacted: set = field(default_factory=set)

    def add(self, value):
        pair = _normalise(value)
        if pair:
            self._urls.add(pair)

    @property
    def hosts(self):
        return tuple(sorted({host for host, _ in self._urls}))

    @property
    def paths(self):
        return tuple(sorted({path for _, path in self._urls}))


def _normalise(value):
    value = str(value).strip()
    if not value:
        return None
    if "://" not in value:
        value = "//" + value
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    host = parts.netloc.lower()
    if not host:
        return None
    return host, parts.path or "/"


def _json(transport, url, label, harvest):
    host = urlsplit(url).hostname or ""
    if host:
        harvest.contacted.add(host)
    try:
        response = transport(url)
        if response.truncated:
            harvest.notes.append(f"{label}: body truncated, partial")
        return json.loads(response.body)
    except (OSError, ValueError, transport_mod.TransportError) as exc:
        harvest.notes.append(f"{label}: {exc}")
        return None


def crt_sh(transport, domain, harvest):
    rows = _json(transport, CRT_URL.format(domain=domain), "crt.sh", harvest)
    if rows is None:
        return
    if isinstance(rows, dict):
        rows = [rows]
    for row in rows:
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            if name == domain or name.endswith("." + domain):
                harvest.add(name)


def wayback(transport, domain, harvest):
    rows = _json(transport, CDX_URL.format(domain=domain), "wayback", harvest)
    if rows is None:
        return
    for row in rows:
        if isinstance(row, list) and row and row[0] != "original":
            harvest.add(row[0])


def github(transport, domain, harvest):
    data = _json(transport, GITHUB_URL.format(domain=domain), "github", harvest)
    if data is None:
        return
    for item in data.get("items", []):
        harvest.add(item.get("html_url", ""))


def _tool(executor, name, domain, harvest):
    if executor is None:
        harvest.notes.append(f"{name}: no executor")
        return
    try:
        output = executor(name, domain)
    except OSError as exc:
        harvest.notes.append(f"{name}: {exc}")
        return
    for line in output.splitlines():
        harvest.add(line)


def gau(executor, domain, harvest):
    _tool(executor, "gau", domain, harvest)


def waybackurls(executor, domain, harvest):
    _tool(executor, "waybackurls", domain, harvest)


def run(transport, domain, executor=None):
    harvest = Harvest()
    for source in (crt_sh, wayback, github):
        source(transport, domain, harvest)
    for name in ("gau", "waybackurls"):
        _tool(executor, name, domain, harvest)
    return harvest


def internal(harvest, siblings=()):
    return tuple(host for host in harvest.hosts if _host_kind(host, siblings))
