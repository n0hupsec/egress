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


p = ROOT / "egress" / "plan" / "budget.py"

replace_once(
    p,
    "        self.hard_cap = profile.budget * 4 if hard_cap is None else hard_cap",
    "        self.hard_cap = hard_cap",
    "budget.__init__.hard_cap",
)

replace_once(
    p,
    '''        else:
            base = self.profile.budget
        return min(base, self.hard_cap)''',
    '''        else:
            base = self.profile.budget
        if self.hard_cap is None:
            return base
        return min(base, self.hard_cap)''',
    "budget.total",
)

replace_once(
    p,
    '''    def admit(self, now, role="unknown"):
        if self.used >= self.limit(role):
            return False, "budget exhausted"
        self._prune(now)
        if self._burst and self._burst_at is not None:
            if now - self._burst_at >= self.profile.burst_gap_s:
                self._burst = 0
        if 0 < self.profile.burst <= self._burst:
            return False, "burst full, wait between bursts"
        if 0 < self.profile.negatives <= len(self._negatives):
            return False, "too many negatives in the window"
        if self._burst == 0:
            self._burst_at = now
        self._burst += 1
        self.used += 1
        return True, ""''',
    '''    def admit(self, now, role="unknown", *, burst=True):
        if self.used >= self.limit(role):
            return False, "budget exhausted"
        self._prune(now)
        if burst:
            if self._burst and self._burst_at is not None:
                if now - self._burst_at >= self.profile.burst_gap_s:
                    self._burst = 0
            if 0 < self.profile.burst <= self._burst:
                return False, "burst full, wait between bursts"
        if 0 < self.profile.negatives <= len(self._negatives):
            return False, "too many negatives in the window"
        if burst:
            if self._burst == 0:
                self._burst_at = now
            self._burst += 1
        self.used += 1
        return True, ""''',
    "budget.admit",
)

replace_once(
    p,
    "class Budget:",
    '''def declared_total(profile, *, confirm=False, hard_cap=None, honeypot="unknown", role="unknown"):
    """The ceiling the header publishes, without spending anything."""
    role = str(role or "unknown").lower()
    if role == "unknown":
        base = UNKNOWN_ROLE_TOTAL
    elif confirm:
        base = CONFIRM_TOTAL
    else:
        base = profile.budget
    total = base if hard_cap is None else min(base, hard_cap)
    if str(honeypot or "unknown").lower() == "high":
        return max(1, math.floor(total * HONEYPOT_FACTOR))
    return total


class Budget:''',
    "budget.declared_total",
)

p = ROOT / "egress" / "app.py"

replace_once(
    p,
    "from egress.plan.budget import Budget, load_profile",
    "from egress.plan.budget import Budget, declared_total, load_profile",
    "app.import",
)

replace_once(
    p,
    '''def _probe(actions, machine, ip, hypotheses, honeypot, url="", transport=None, observations=(), degraded=None, recon=None):
    """Run the confirmed ports through the budget and mark what opened."""
    if getattr(machine, "scope", ()) and degraded is not None:
        degraded.append("scope: " + ",".join(machine.scope))
    skipped = [a for a in actions if "port" in a and not a.get("affects")]
    entries = [
        ports.PortEntry(
            port=action["port"],
            cost=int(action.get("cost", 1)),
            klass=str(action.get("klass", "web")),
            proto=action["proto"],
        )
        for action in actions
        if "port" in action and action.get("affects")
    ]
    budget = Budget(
        load_profile(_data("opsec.yaml"), getattr(machine, "profile", "cloud")),
        confirm=machine.confirm,
        hard_cap=_hard_cap(machine),
        honeypot=getattr(honeypot, "level", "unknown"),
    )
    role = _role(hypotheses)
    if degraded is not None:
        degraded.extend(f"{a['id']}: no hypothesis it can change" for a in skipped)
    posture_cap = _hard_cap(machine)
    posture_budget = Budget(
        load_profile(_data("opsec.yaml"), getattr(machine, "profile", "cloud")),
        confirm=machine.confirm,
        hard_cap=POSTURE_BUDGET if posture_cap is None else min(POSTURE_BUDGET, posture_cap),
        honeypot=getattr(honeypot, "level", "unknown"),
    )
    _posture(
        hypotheses, machine, posture_budget, transport, observations, honeypot, degraded
    )
    machine.spent += posture_budget.used
    profile = load_profile(_data("opsec.yaml"), getattr(machine, "profile", "cloud"))
    route_budget = Budget(
        replace(profile, burst=0, negatives=0),
        confirm=machine.confirm,
        hard_cap=_hard_cap(machine),
        honeypot=getattr(honeypot, "level", "unknown"),
    )
    _routes(
        hypotheses, machine, route_budget, transport, observations, honeypot, degraded, recon
    )
    machine.spent += route_budget.used
    budget = Budget(
        profile,
        confirm=machine.confirm,
        hard_cap=_hard_cap(machine),
        honeypot=getattr(honeypot, "level", "unknown"),
    )
    results, _ = probe_connect.scan(
        entries, ip, budget, clock=machine.clock, confirm=machine.confirm, role=role
    )
    machine.spent += budget.used
    machine.admitted = route_budget.used + budget.used + posture_budget.used
    _gambles(actions, machine, url, transport, hypotheses, observations, honeypot, degraded, recon)
    executed = [result for result in results if result.status != "skipped"]
    machine.port_packets = len(executed)
    opened = {result.port for result in results if result.status == "open"}
    if opened:
        machine.open_ports = tuple(sorted(set(machine.open_ports) | opened))
    for action in actions:
        if action.get("port") in opened:
            _confirm(action, machine, hypotheses, observations, honeypot)''',
    '''def _probe(actions, machine, ip, hypotheses, honeypot, url="", transport=None, observations=(), degraded=None, recon=None):
    """Run the confirmed ports through one budget and mark what opened."""
    if getattr(machine, "scope", ()) and degraded is not None:
        degraded.append("scope: " + ",".join(machine.scope))
    skipped = [a for a in actions if "port" in a and not a.get("affects")]
    entries = [
        ports.PortEntry(
            port=action["port"],
            cost=int(action.get("cost", 1)),
            klass=str(action.get("klass", "web")),
            proto=action["proto"],
        )
        for action in actions
        if "port" in action and action.get("affects")
    ]
    profile = load_profile(_data("opsec.yaml"), getattr(machine, "profile", "cloud"))
    budget = Budget(
        profile,
        confirm=machine.confirm,
        hard_cap=_hard_cap(machine),
        honeypot=getattr(honeypot, "level", "unknown"),
    )
    role = _role(hypotheses)
    machine.budget_total = budget.limit(role)
    if degraded is not None:
        degraded.extend(f"{a['id']}: no hypothesis it can change" for a in skipped)
    _posture(
        hypotheses, machine, budget, transport, observations, honeypot, degraded
    )
    _routes(
        hypotheses, machine, budget, transport, observations, honeypot, degraded, recon
    )
    results, _ = probe_connect.scan(
        entries, ip, budget, clock=machine.clock, confirm=machine.confirm, role=role
    )
    _gambles(actions, machine, url, transport, hypotheses, observations, honeypot, degraded, recon, budget=budget)
    machine.spent = budget.used
    machine.admitted = budget.used
    executed = [result for result in results if result.status != "skipped"]
    machine.port_packets = len(executed)
    opened = {result.port for result in results if result.status == "open"}
    if opened:
        machine.open_ports = tuple(sorted(set(machine.open_ports) | opened))
    for action in actions:
        if action.get("port") in opened:
            _confirm(action, machine, hypotheses, observations, honeypot)
    return budget''',
    "app._probe",
)

text = p.read_text(encoding="utf-8")
old = "budget.admit(machine.clock(), role)"
new = "budget.admit(machine.clock(), role, burst=False)"
if old in text:
    text = text.replace(old, new)
    p.write_text(text, encoding="utf-8", newline="")
    print("ok app.admit burst=False")
else:
    print("skip app.admit burst=False: already patched")

replace_once(
    p,
    '''def _gambles(actions, machine, url, transport, hypotheses, observations, honeypot, degraded, recon=None):
    """The SPEC 14 betting set: paths that cost no budget and answer a lot."""
    if not covers(url, getattr(machine, "scope", ())):
        degraded.append("gambles: out of scope")
        return 0
    if transport is None or not url:
        return 0
    degraded = [] if degraded is None else degraded
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    ceiling = None
    if getattr(machine, "budget_given", False):
        ceiling = int(getattr(machine, "budget", 0) or 0)
    hits = 0
    baseline = ""
    if recon is not None and getattr(recon, "not_found", None):
        baseline = _digest(recon.not_found[0].body)
    for action in actions:
        if "path" not in action:
            continue
        if ceiling is not None and getattr(machine, "spent", 0) >= ceiling:
            degraded.append("gambles: budget exhausted")
            break
        try:
            pace.wait(getattr(machine, "jitter", 0))
            response = transport(urljoin(origin, action["path"]))
            machine.requests_directed = getattr(machine, "requests_directed", 0) + 1
            machine.spent = getattr(machine, "spent", 0) + 1
            if not hasattr(machine, "hosts"):
                machine.hosts = set()
            _note_host(machine, urljoin(origin, action["path"]))
            if _offscope(urljoin(origin, action["path"]), response, action["path"], degraded):
                continue
        except Exception as exc:  # noqa: BLE001 - a dead gamble is not a run failure
            degraded.append(f"{action['path']}: {type(exc).__name__}")
            continue
        if response.status != 200 or not response.body:
            degraded.append(f"{action['path']}: status {response.status}")
            continue
        if baseline and _digest(response.body) == baseline:
            degraded.append(f"{action['path']}: catch-all 200, same body as the baseline")
            continue
        hits += 1
        _confirm(action, machine, hypotheses, observations, honeypot)
    return hits''',
    '''def _gambles(actions, machine, url, transport, hypotheses, observations, honeypot, degraded, recon=None, budget=None):
    """The SPEC 14 betting set: paths that cost no budget and answer a lot."""
    if not covers(url, getattr(machine, "scope", ())):
        degraded.append("gambles: out of scope")
        return 0
    if transport is None or not url:
        return 0
    degraded = [] if degraded is None else degraded
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    role = _role(hypotheses)
    hits = 0
    baseline = ""
    if recon is not None and getattr(recon, "not_found", None):
        baseline = _digest(recon.not_found[0].body)
    for action in actions:
        if "path" not in action:
            continue
        if budget is not None:
            admitted, _ = budget.admit(machine.clock(), role, burst=False)
            if not admitted:
                degraded.append("gambles: budget exhausted")
                break
        else:
            ceiling = None
            if getattr(machine, "budget_given", False):
                ceiling = int(getattr(machine, "budget", 0) or 0)
            if ceiling is not None and getattr(machine, "spent", 0) >= ceiling:
                degraded.append("gambles: budget exhausted")
                break
        try:
            pace.wait(getattr(machine, "jitter", 0))
            response = transport(urljoin(origin, action["path"]))
            machine.requests_directed = getattr(machine, "requests_directed", 0) + 1
            if budget is None:
                machine.spent = getattr(machine, "spent", 0) + 1
            if not hasattr(machine, "hosts"):
                machine.hosts = set()
            _note_host(machine, urljoin(origin, action["path"]))
            if _offscope(urljoin(origin, action["path"]), response, action["path"], degraded):
                continue
        except Exception as exc:  # noqa: BLE001 - a dead gamble is not a run failure
            degraded.append(f"{action['path']}: {type(exc).__name__}")
            continue
        if response.status != 200 or not response.body:
            degraded.append(f"{action['path']}: status {response.status}")
            continue
        if baseline and _digest(response.body) == baseline:
            degraded.append(f"{action['path']}: catch-all 200, same body as the baseline")
            continue
        hits += 1
        _confirm(action, machine, hypotheses, observations, honeypot)
    return hits''',
    "app._gambles",
)

replace_once(
    p,
    '''    machine.budget_total = Budget(
        load_profile(_data("opsec.yaml"), getattr(machine, "profile", "cloud")),
        confirm=machine.confirm,
        hard_cap=_hard_cap(machine),
        honeypot=getattr(honeypot, "level", "unknown"),
    ).total(_role(ordered))''',
    '''    machine.budget_total = declared_total(
        load_profile(_data("opsec.yaml"), getattr(machine, "profile", "cloud")),
        confirm=machine.confirm,
        hard_cap=_hard_cap(machine),
        honeypot=getattr(honeypot, "level", "unknown"),
        role=_role(ordered),
    )''',
    "app.run.budget_total",
)

p = ROOT / "tests" / "test_budget.py"

replace_once(
    p,
    '''def test_default_hard_cap_is_four_times_the_budget():
    assert _budget().hard_cap == 40''',
    '''def test_default_hard_cap_is_none():
    assert _budget().hard_cap is None''',
    "test_budget.hard_cap",
)

p = ROOT / "tests" / "test_budget_total.py"
text = p.read_text(encoding="utf-8")
if "test_declared_total_matches_the_budget_total" not in text:
    text += '''

def test_declared_total_matches_the_budget_total():
    from egress.plan.budget import declared_total
    assert declared_total(PROFILE, confirm=True) == Budget(PROFILE, confirm=True).total("web")
    assert declared_total(PROFILE, confirm=True, role="unknown") == Budget(PROFILE, confirm=True).total("unknown")
    assert declared_total(PROFILE, hard_cap=4) == Budget(PROFILE, hard_cap=4).total("web")
    assert declared_total(PROFILE, honeypot="high") == Budget(PROFILE, honeypot="high").limit("web")
'''
    p.write_text(text, encoding="utf-8", newline="")
    print("ok test_budget_total.declared_total")

print("done")
