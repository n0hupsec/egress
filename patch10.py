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


# 1. state: two new attributes, both survive panic.
p = ROOT / "egress" / "state.py"

replace_once(
    p,
    '''_SURVIVES_PANIC = frozenset({
    "spent", "admitted", "packets", "requests_passive", "requests_directed",
    "hosts", "open_ports", "scope_passive",
})''',
    '''_SURVIVES_PANIC = frozenset({
    "spent", "admitted", "packets", "requests_passive", "requests_directed",
    "hosts", "open_ports", "scope_passive", "rejections", "blocked",
})''',
    "state.SURVIVES_PANIC",
)

replace_once(
    p,
    '''        self.hosts = set()
        self.scope_passive = ()
        self.state = "INIT"''',
    '''        self.hosts = set()
        self.scope_passive = ()
        self.rejections = 0
        self.blocked = False
        self.state = "INIT"''',
    "state.rejections",
)

# 2. app: brake in _routes, _posture, _gambles; skip phases when blocked.
p = ROOT / "egress" / "app.py"

replace_once(
    p,
    '''def _routes(hypotheses, machine, budget, transport, observations, honeypot, degraded, recon=None):
    """Execute the path hypotheses: a 200 unlike the baseline confirms (SPEC 14)."""
    if transport is None:
        return 0''',
    '''def _routes(hypotheses, machine, budget, transport, observations, honeypot, degraded, recon=None):
    """Execute the path hypotheses: a 200 unlike the baseline confirms (SPEC 14)."""
    if transport is None:
        return 0
    if getattr(machine, "blocked", False):
        degraded.append("routes: skipped, target is blocking")
        return 0''',
    "app._routes.blocked",
)

replace_once(
    p,
    '''        if response.status == 403:
            degraded.append(
                f"{hypothesis['id']}: status 403, may be a WAF or an ACL"
            )
            continue
        if response.status >= 500 or not response.body:''',
    '''        if response.status in (403, 429, 503):
            machine.rejections = getattr(machine, "rejections", 0) + 1
            degraded.append(
                f"{hypothesis['id']}: status {response.status}, may be a WAF or an ACL"
            )
            if machine.rejections >= 2:
                machine.blocked = True
                degraded.append(f"blocked: {machine.rejections} consecutive rejections")
                break
            continue
        machine.rejections = 0
        if response.status >= 500 or not response.body:''',
    "app._routes.brake",
)

replace_once(
    p,
    '''def _posture(hypotheses, machine, budget, transport, observations, honeypot, degraded):
    """The directed posture checks: one request each, only where it applies."""
    hits = 0''',
    '''def _posture(hypotheses, machine, budget, transport, observations, honeypot, degraded):
    """The directed posture checks: one request each, only where it applies."""
    if getattr(machine, "blocked", False):
        degraded.append("posture: skipped, target is blocking")
        return 0
    hits = 0''',
    "app._posture.blocked",
)

replace_once(
    p,
    '''        _note_host(machine, url)
        if kind == "https_redirect_absent":
            held = not posture.redirected_to_https(response)''',
    '''        _note_host(machine, url)
        if response.status in (403, 429, 503):
            machine.rejections = getattr(machine, "rejections", 0) + 1
            degraded.append(
                f"{hypothesis['id']}: status {response.status}, may be a WAF or an ACL"
            )
            if machine.rejections >= 2:
                machine.blocked = True
                degraded.append(f"blocked: {machine.rejections} consecutive rejections")
                break
            continue
        machine.rejections = 0
        if kind == "https_redirect_absent":
            held = not posture.redirected_to_https(response)''',
    "app._posture.brake",
)

replace_once(
    p,
    '''def _gambles(actions, machine, url, transport, hypotheses, observations, honeypot, degraded, recon=None, budget=None):
    """The SPEC 14 betting set: paths that cost no budget and answer a lot."""
    if not covers(url, getattr(machine, "scope", ())):
        degraded.append("gambles: out of scope")
        return 0''',
    '''def _gambles(actions, machine, url, transport, hypotheses, observations, honeypot, degraded, recon=None, budget=None):
    """The SPEC 14 betting set: paths that cost no budget and answer a lot."""
    if getattr(machine, "blocked", False):
        degraded.append("gambles: skipped, target is blocking")
        return 0
    if not covers(url, getattr(machine, "scope", ())):
        degraded.append("gambles: out of scope")
        return 0''',
    "app._gambles.blocked",
)

replace_once(
    p,
    '''        if response.status != 200 or not response.body:
            degraded.append(f"{action['path']}: status {response.status}")
            continue''',
    '''        if response.status in (403, 429, 503):
            machine.rejections = getattr(machine, "rejections", 0) + 1
            degraded.append(
                f"{action['path']}: status {response.status}, may be a WAF or an ACL"
            )
            if machine.rejections >= 2:
                machine.blocked = True
                degraded.append(f"blocked: {machine.rejections} consecutive rejections")
                break
            continue
        machine.rejections = 0
        if response.status != 200 or not response.body:
            degraded.append(f"{action['path']}: status {response.status}")
            continue''',
    "app._gambles.brake",
)

replace_once(
    p,
    '''    _posture(
        hypotheses, machine, budget, transport, observations, honeypot, degraded
    )
    _routes(
        hypotheses, machine, budget, transport, observations, honeypot, degraded, recon
    )
    results, _ = probe_connect.scan(
        entries, ip, budget, clock=machine.clock, confirm=machine.confirm, role=role
    )
    _gambles(actions, machine, url, transport, hypotheses, observations, honeypot, degraded, recon, budget=budget)''',
    '''    _posture(
        hypotheses, machine, budget, transport, observations, honeypot, degraded
    )
    if not getattr(machine, "blocked", False):
        _routes(
            hypotheses, machine, budget, transport, observations, honeypot, degraded, recon
        )
    results = ()
    if not getattr(machine, "blocked", False):
        results, _ = probe_connect.scan(
            entries, ip, budget, clock=machine.clock, confirm=machine.confirm, role=role
        )
    if not getattr(machine, "blocked", False):
        _gambles(actions, machine, url, transport, hypotheses, observations, honeypot, degraded, recon, budget=budget)''',
    "app._probe.blocked",
)

replace_once(
    p,
    '''def _scan_ports(machine, ip, degraded, honeypot, budget=None):
    """The explicit surface sweep: the dmz list, inside the run's budget."""
    role_ports = ports.load_roles(_data("ports_by_role.yaml")).get("dmz", ())''',
    '''def _scan_ports(machine, ip, degraded, honeypot, budget=None):
    """The explicit surface sweep: the dmz list, inside the run's budget."""
    if getattr(machine, "blocked", False):
        degraded.append("scanports: skipped, target is blocking")
        return
    role_ports = ports.load_roles(_data("ports_by_role.yaml")).get("dmz", ())''',
    "app._scan_ports.blocked",
)

# 3. guards test: name the two new attributes.
p = ROOT / "tests" / "test_guards.py"

replace_once(
    p,
    '''    "_snapshot", "closed", "panicked", "timeline", "requests_passive", "port_packets",
    "requests_directed", "hosts", "scope_passive",
}''',
    '''    "_snapshot", "closed", "panicked", "timeline", "requests_passive", "port_packets",
    "requests_directed", "hosts", "scope_passive", "rejections", "blocked",
}''',
    "test_guards.attrs",
)

print("done")
