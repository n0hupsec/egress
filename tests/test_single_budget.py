"""F3.2/F3.3: one Budget per probe, and admitted is what was spent."""
from types import SimpleNamespace

from egress import app
from egress.collect.probes.connect import ProbeResult
from egress.plan import budget as budget_mod
from egress.state import Machine

_HP = SimpleNamespace(level="low")


def _machine(budget=10, given=True):
    m = Machine(confirm=True, budget=budget)
    m.profile = "onprem_ngfw"
    m.budget_given = given
    return m


def _actions(n):
    return [
        {"id": f"probe-{p}", "affects": ["h1"], "port": p, "proto": "tcp", "cost": 1, "klass": "web"}
        for p in (22, 25, 80, 443, 445, 3306, 3389, 5432, 6379, 8080)[:n]
    ]


def _scan(status="closed"):
    def scan(entries, host, budget, clock=None, confirm=False, role=None):
        results = []
        for entry in entries:
            admitted, _ = budget.admit(clock(), "unknown")
            if not admitted:
                results.append(ProbeResult(entry.port, entry.proto, "skipped", 0, False))
                continue
            results.append(ProbeResult(entry.port, entry.proto, status, entry.cost, status == "open"))
        return tuple(results), ()
    return scan


def test_one_budget_per_probe(monkeypatch):
    count = {"n": 0}
    real_init = budget_mod.Budget.__init__

    def counting(self, *a, **k):
        count["n"] += 1
        return real_init(self, *a, **k)

    monkeypatch.setattr(budget_mod.Budget, "__init__", counting)
    monkeypatch.setattr(app.probe_connect, "scan", _scan("closed"))
    app._probe(_actions(5), _machine(), "10.0.0.1", [], _HP)
    assert count["n"] == 1


def test_budget_one_admits_one(monkeypatch):
    monkeypatch.setattr(app.probe_connect, "scan", _scan("closed"))
    m = _machine(budget=1)
    app._probe(_actions(5), m, "10.0.0.1", [], _HP)
    assert m.spent == 1
    assert m.admitted == 1


def test_admitted_is_the_budget_used(monkeypatch):
    monkeypatch.setattr(app.probe_connect, "scan", _scan("closed"))
    m = _machine(budget=10)
    app._probe(_actions(3), m, "10.0.0.1", [], _HP)
    assert m.admitted == m.spent
    assert m.admitted == 3


def test_no_budget_given_uses_the_profile_total(monkeypatch):
    monkeypatch.setattr(app.probe_connect, "scan", _scan("closed"))
    m = _machine(budget=10, given=False)
    app._probe(_actions(5), m, "10.0.0.1", [], _HP)
    assert m.spent == 3
    assert m.admitted == 3
