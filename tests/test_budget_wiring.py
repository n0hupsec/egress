"""Budget wiring: the honeypot level must reach the Budget that caps the list."""
from types import SimpleNamespace

from egress import app
from egress.report.header import build_header
from egress.state import Machine


def _machine():
    machine = Machine(
        confirm=True, budget=10, iface="eth0")
    machine.profile = "onprem_ngfw"
    return machine


def _actions():
    return [
        {"id": f"probe-{port}", "affects": ["h1"], "port": port, "proto": "tcp"}
        for port in (22, 25, 80, 443, 445, 3306, 3389, 5432, 6379, 8080)
    ]


def _capture(monkeypatch, seen):
    def fake_scan(entries, ip, budget, **kwargs):
        seen["limit"] = budget.limit()
        seen["honeypot"] = budget.honeypot
        return (), ()

    monkeypatch.setattr(app.probe_connect, "scan", fake_scan)


def test_high_honeypot_reaches_the_budget(monkeypatch):
    seen = {}
    _capture(monkeypatch, seen)
    app._probe(_actions(), _machine(), "10.0.0.1", [], SimpleNamespace(level="high"))
    assert seen["honeypot"] == "high"
    assert seen["limit"] == 3  # unknown role: 6 packets, high honeypot x0.6


def test_low_honeypot_keeps_the_full_budget(monkeypatch):
    seen = {}
    _capture(monkeypatch, seen)
    app._probe(_actions(), _machine(), "10.0.0.1", [], SimpleNamespace(level="low"))
    assert seen["honeypot"] == "low"
    assert seen["limit"] == 6  # unknown role: 6 packets
def test_the_hard_cap_is_none_when_the_budget_was_not_given():
    from types import SimpleNamespace

    from egress import app

    assert app._hard_cap(SimpleNamespace(budget=10, budget_given=False)) is None
    assert app._hard_cap(SimpleNamespace(budget=4, budget_given=True)) == 4
