import sys
from pathlib import Path

ROOT = Path(r"C:\Users\mario\Videos\clips\Proyecto")


def replace_once(path, old, new, label):
    text = path.read_text(encoding="utf-8")
    if new in text:
        print(f"skip {label}: already patched")
        return
    if old not in text:
        print(f"FAIL {label}: anchor not found")
        sys.exit(1)
    path.write_text(text.replace(old, new, 1), encoding="utf-8", newline="")
    print(f"ok {label}")


# 1. New module: what counts as a local host.
scope_local = ROOT / "egress" / "collect" / "scope_local.py"
if not scope_local.exists():
    scope_local.write_text('''"""What counts as a local host: private, unqualified or a private suffix."""
import ipaddress

PRIVATE_SUFFIXES = (".local", ".test", ".internal", ".lan", ".home", ".corp", ".localhost")


def is_local_host(host):
    """Local, private or unqualified: something the DMZ could actually answer."""
    if not host:
        return True
    if host == "localhost" or host.endswith(PRIVATE_SUFFIXES):
        return True
    if "." not in host:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local
''', encoding="utf-8", newline="")
    print("ok scope_local.py")
else:
    print("skip scope_local.py: already exists")

# 2. recon: follow an internal redirect, record it.
p = ROOT / "egress" / "collect" / "recon.py"

replace_once(
    p,
    "from egress.collect import transport as transport_mod",
    "from egress.collect import transport as transport_mod\nfrom egress.collect.scope_local import is_local_host",
    "recon.import",
)

replace_once(
    p,
    '''    not_found: list = field(default_factory=list)
    redirects: list = field(default_factory=list)''',
    '''    not_found: list = field(default_factory=list)
    redirects: list = field(default_factory=list)
    internal_redirects: list = field(default_factory=list)''',
    "recon.ReconResult",
)

replace_once(
    p,
    '''    final = response.url or url
    if _host(final) and _host(final) != base_host:
        result.out_of_scope.append(final)
        result.redirects.append(final)
        return None''',
    '''    final = response.url or url
    landed = _host(final)
    if landed and landed != base_host:
        if is_local_host(landed):
            result.internal_redirects.append(final)
            result.redirects.append(final)
        else:
            result.out_of_scope.append(final)
            result.redirects.append(final)
            return None''',
    "recon._fetch",
)

# 3. pipeline: use the shared local-host check, analyze per host.
p = ROOT / "egress" / "pipeline.py"

replace_once(
    p,
    "from egress.collect.dns import resolve_host",
    "from egress.collect.dns import resolve_host\nfrom egress.collect.scope_local import is_local_host as _is_local_host",
    "pipeline.import",
)

replace_once(
    p,
    '''EXTERNAL_FACTOR = 0.55
PRIVATE_SUFFIXES = (".local", ".test", ".internal", ".lan", ".home", ".corp", ".localhost")

def _value_host(value):
    """The host of an absolute value; a bare path or name has none."""
    return (urlsplit(value).hostname or "") if "://" in value else ""

def _is_local_host(host):
    """Local, private or unqualified: something the DMZ could actually answer."""
    if not host:
        return True
    if host == "localhost" or host.endswith(PRIVATE_SUFFIXES):
        return True
    if "." not in host:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local''',
    '''EXTERNAL_FACTOR = 0.55

def _value_host(value):
    """The host of an absolute value; a bare path or name has none."""
    return (urlsplit(value).hostname or "") if "://" in value else ""''',
    "pipeline.local_host",
)

replace_once(
    p,
    '''    recon = visitor(transport, url, pace=pace)
    text = "\\n".join(page.body for page in recon.pages)
    headers = recon.pages[0].headers if recon.pages else {}
    notes = []
    findings.extend(
        analyze(
            text,
            source=url,
            pages=[(page.url, page.body) for page in recon.pages],
            notes=notes,
        )
    )''',
    '''    recon = visitor(transport, url, pace=pace)
    base_host = urlsplit(url).hostname or ""
    own = [page for page in recon.pages if (urlsplit(page.url).hostname or "") == base_host]
    other = [page for page in recon.pages if (urlsplit(page.url).hostname or "") != base_host]
    text = "\\n".join(page.body for page in own)
    headers = own[0].headers if own else {}
    notes = []
    findings.extend(
        analyze(
            text,
            source=url,
            pages=[(page.url, page.body) for page in own],
            notes=notes,
        )
    )
    for page in other:
        findings.extend(
            analyze(
                page.body,
                source=page.url,
                pages=[(page.url, page.body)],
                notes=notes,
            )
        )''',
    "pipeline.collect.analyze",
)

# 4. state: scope_passive survives panic.
p = ROOT / "egress" / "state.py"

replace_once(
    p,
    '''_SURVIVES_PANIC = frozenset({
    "spent", "admitted", "packets", "requests_passive", "requests_directed",
    "hosts", "open_ports",
})''',
    '''_SURVIVES_PANIC = frozenset({
    "spent", "admitted", "packets", "requests_passive", "requests_directed",
    "hosts", "open_ports", "scope_passive",
})''',
    "state.SURVIVES_PANIC",
)

replace_once(
    p,
    '''        self.hosts = set()
        self.state = "INIT"''',
    '''        self.hosts = set()
        self.scope_passive = ()
        self.state = "INIT"''',
    "state.scope_passive",
)

# 5. app: populate scope_passive and name it in the out-of-scope message.
p = ROOT / "egress" / "app.py"

replace_once(
    p,
    '''        for host in getattr(stages, "source_hosts", ()):
            if not hasattr(machine, "hosts"):
                machine.hosts = set()
            machine.hosts.add(host)''',
    '''        for host in getattr(stages, "source_hosts", ()):
            if not hasattr(machine, "hosts"):
                machine.hosts = set()
            machine.hosts.add(host)
        passive = set()
        for target in getattr(stages.recon, "internal_redirects", ()):
            host = urlsplit(target).hostname
            if host:
                passive.add(host)
        for finding in getattr(stages, "findings", ()):
            if finding.kind in ("internal_hostname", "staging_hostname"):
                passive.add(finding.value)
        machine.scope_passive = tuple(sorted(passive))''',
    "app.run.scope_passive",
)

replace_once(
    p,
    '''        if not covers(url, getattr(machine, "scope", ())):
            degraded.append(f"{hypothesis['id']}: out of scope")
            continue
        admitted, _ = _admit(budget, machine.clock(), role)''',
    '''        if not covers(url, getattr(machine, "scope", ())):
            host = urlsplit(url).hostname or ""
            if host and host in getattr(machine, "scope_passive", ()):
                degraded.append(f"{hypothesis['id']}: out of scope (read passively)")
            else:
                degraded.append(f"{hypothesis['id']}: out of scope")
            continue
        admitted, _ = _admit(budget, machine.clock(), role)''',
    "app._routes.scope_passive",
)

# 6. guards test: name the new attribute.
p = ROOT / "tests" / "test_guards.py"

replace_once(
    p,
    '''    "_snapshot", "closed", "panicked", "timeline", "requests_passive", "port_packets",
    "requests_directed", "hosts",
}''',
    '''    "_snapshot", "closed", "panicked", "timeline", "requests_passive", "port_packets",
    "requests_directed", "hosts", "scope_passive",
}''',
    "test_guards.attrs",
)

print("done")
