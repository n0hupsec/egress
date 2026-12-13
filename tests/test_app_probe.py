"""Ticket 15 - confirmed probing, budget consumption and evidence marking."""
from types import SimpleNamespace

import pytest

from egress import app, pipeline
from egress.collect.probes.connect import ProbeResult
from egress.collect.transport import Response
from egress.state import Machine

_HP = SimpleNamespace(level="low")

BASE = "https://dmz.example"


def _machine(budget=10, confirm=True):
    machine = Machine()
    machine.is_root = True
    machine.iface = "eth0"
    machine.has_route = True
    machine.confirm = confirm
    machine.budget = budget
    return machine


def _hypothesis(identifier):
    return {"id": identifier, "evidence": [{"executed": False}]}


def _action(port, affects):
    return {"id": f"probe-{port}", "affects": affects, "port": port, "proto": "tcp"}


def _scan(status="open"):
    def scan(entries, host, budget, clock=None, confirm=False, role=None):
        results = []
        for entry in entries:
            admitted, _ = budget.admit(clock(), "unknown")
            if not admitted:
                results.append(ProbeResult(entry.port, entry.proto, "skipped", 0, False))
                continue
            results.append(
                ProbeResult(entry.port, entry.proto, status, entry.cost, status == "open")
            )
        return tuple(results), ()

    return scan


def _fast_transport():
    pages = {
        BASE + "/robots.txt": Response("", 200, {}, ""),
        BASE + "/sitemap.xml": Response("", 200, {}, '<a href="/api/v1/users">x</a>'),
    }
    return lambda url: pages.get(url, Response(url, 404, {}, ""))


# --- acceptance 1: report-only never probes --------------------------------
def test_without_confirm_the_scan_is_not_called(monkeypatch):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, resolver=None: "203.0.113.10")
    calls = []
    monkeypatch.setattr(
        app.probe_connect, "scan", lambda *a, **k: calls.append(1) or ((), ())
    )
    app.run(BASE, machine=_machine(confirm=False), transport=_fast_transport(), fmt="json", color=False)
    assert calls == []


# --- acceptance 2: budget only drops by what was emitted -------------------
def test_confirm_probes_and_spends_the_budget(monkeypatch):
    monkeypatch.setattr(app.probe_connect, "scan", _scan("closed"))
    machine = _machine(budget=10)
    app._probe([_action(80, ["h1"]), _action(443, ["h1"])], machine, "ip", [_hypothesis("h1")], _HP)
    assert machine.budget == 10
    assert machine.spent == 2


# --- acceptance 3, 4 and 5: evidence marking -------------------------------
def test_open_marks_the_affected_evidence(monkeypatch):
    monkeypatch.setattr(app.probe_connect, "scan", _scan("open"))
    hypothesis = _hypothesis("h1")
    app._probe([_action(80, ["h1"])], _machine(), "ip", [hypothesis], _HP)
    assert hypothesis["evidence"][0]["executed"] is True


def test_closed_leaves_the_evidence_false(monkeypatch):
    monkeypatch.setattr(app.probe_connect, "scan", _scan("closed"))
    hypothesis = _hypothesis("h1")
    app._probe([_action(80, ["h1"])], _machine(), "ip", [hypothesis], _HP)
    assert hypothesis["evidence"][0]["executed"] is False


def test_unaffected_hypothesis_is_untouched(monkeypatch):
    monkeypatch.setattr(app.probe_connect, "scan", _scan("open"))
    touched = _hypothesis("h1")
    other = _hypothesis("h2")
    app._probe([_action(80, ["h1"])], _machine(), "ip", [touched, other], _HP)
    assert other["evidence"][0]["executed"] is False


# --- acceptance 6: the balance never goes negative -------------------------
def test_budget_never_goes_negative(monkeypatch):
    monkeypatch.setattr(app.probe_connect, "scan", _scan("closed"))
    machine = _machine(budget=2)
    actions = [_action(port, ["h1"]) for port in (80, 443, 8080, 8443, 8000)]
    app._probe(actions, machine, "ip", [_hypothesis("h1")], _HP)
    assert machine.budget == 2
    assert machine.spent == 2


def test_probe_entries_use_the_action_ports(monkeypatch):
    seen = {}

    def scan(entries, host, budget, clock=None, confirm=False, role=None):
        seen["ports"] = [entry.port for entry in entries]
        return (), ()

    monkeypatch.setattr(app.probe_connect, "scan", scan)
    app._probe([_action(80, ["h1"])], _machine(), "ip", [_hypothesis("h1")], _HP)
    assert seen["ports"] == [80]


def test_every_admitted_packet_is_counted(monkeypatch):
    monkeypatch.setattr(app.probe_connect, "scan", _scan("closed"))
    machine = _machine(budget=5)
    actions = [_action(port, ["h1"]) for port in (80, 443, 8080, 8443, 8000)]
    app._probe(actions, machine, "ip", [_hypothesis("h1")], _HP)
    assert machine.packets == machine.spent
    assert machine.spent == 3  # burst of three at one instant
