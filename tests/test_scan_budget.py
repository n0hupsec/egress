"""F3.7: --scanports is double opt-in and spends from the run's budget."""
from types import SimpleNamespace

import pytest

from egress import app, cli
from egress.collect.probes.connect import ProbeResult
from egress.plan.budget import Budget, Profile
from egress.state import Machine

_HP = SimpleNamespace(level="low")
PROFILE = Profile("onprem_ngfw", 10, 3, 20, 8, 60)


def _machine(budget=10, given=True):
    m = Machine(confirm=True, budget=budget)
    m.profile = "onprem_ngfw"
    m.budget_given = given
    m.scanports = True
    m.scan_timeout = 0.1
    m.scan_rate = 1000.0
    m.jitter = (0.0, 0.0)
    return m


def test_scanports_without_confirm_is_a_usage_error():
    with pytest.raises(SystemExit) as exc:
        cli.main(["https://dmz.example/", "--scanports"])
    assert exc.value.code == 2


def test_scanports_spends_from_the_shared_budget(monkeypatch):
    seen = {}

    def fake_scan(entries, host, budget, **kwargs):
        seen["burst"] = kwargs.get("burst")
        results = []
        for entry in entries[:2]:
            admitted, _ = budget.admit(0.0, "dmz", burst=False)
            if admitted:
                results.append(ProbeResult(entry.port, entry.proto, "closed", 1, False))
        return tuple(results), ()

    monkeypatch.setattr(app.probe_connect, "scan", fake_scan)
    m = _machine(budget=10)
    budget = Budget(PROFILE, confirm=True, hard_cap=10)
    budget.used = 8
    degraded = []
    app._scan_ports(m, "10.0.0.1", degraded, _HP, budget=budget)
    assert seen["burst"] is False
    assert budget.used == 10
    assert m.spent == 10
    assert m.admitted == 10
    assert any("scanports:" in item for item in degraded)


def test_scanports_reports_what_the_budget_left_unprobed(monkeypatch):
    def fake_scan(entries, host, budget, **kwargs):
        results = []
        for entry in entries:
            admitted, _ = budget.admit(0.0, "dmz", burst=False)
            if not admitted:
                results.append(ProbeResult(entry.port, entry.proto, "skipped", 0, False))
                continue
            results.append(ProbeResult(entry.port, entry.proto, "closed", 1, False))
        return tuple(results), ()

    monkeypatch.setattr(app.probe_connect, "scan", fake_scan)
    m = _machine(budget=2)
    budget = Budget(PROFILE, confirm=True, hard_cap=2)
    degraded = []
    app._scan_ports(m, "10.0.0.1", degraded, _HP, budget=budget)
    assert budget.used == 2
    assert any("skipped" in item for item in degraded)
