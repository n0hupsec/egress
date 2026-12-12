"""Hardening: probabilities, ids and the interest snapshot."""
from types import SimpleNamespace

from egress import app
from egress.model.observation import Observation
from egress.state import Machine


class _Honeypot:
    level = "high"
    p_multiplier = 1.0


class _Topology:
    klass = "sweep"
    branches = ()


def _obs(ident="o1"):
    return Observation(
        id=ident, kind="port_state", weight="supporting", ruled_out=False,
        executed=False, source="x", source_strength="weak", basis="inference",
        signal=None,
    )


def _stub(_url):
    return SimpleNamespace(status=404, body="", headers={})


def test_probabilities_are_clamped():
    raw = {"p": {"via": 1.5, "service": 0.5, "cred": -0.2}}
    hypothesis = app._hypothesis(raw, _obs(), "10.0.0.1", 0, "s", _Honeypot())
    assert 0.0 <= hypothesis["p"]["via"] <= 1.0
    assert 0.0 <= hypothesis["p"]["cred"] <= 1.0


def test_interest_snapshot_carries_the_honeypot_it_scored_with():
    hypothesis = app._hypothesis({"p": {}}, _obs(), "10.0.0.1", 0, "s", _Honeypot())
    assert hypothesis["interest_inputs"]["honeypot"] == "high"


def test_duplicate_ids_are_made_unique_and_a_confirmation_reorders(monkeypatch):
    raws = [
        {"id": "same", "role": "web", "p": {}},
        {"id": "same", "role": "db", "p": {}},
    ]
    stages = SimpleNamespace(ip="10.0.0.1", topology=_Topology(), findings=(), recon=SimpleNamespace(pages=()))
    monkeypatch.setattr(app.pipeline, "collect", lambda *a, **k: stages)
    monkeypatch.setattr(app.pipeline, "raw_hypotheses", lambda findings, ip: raws)
    monkeypatch.setattr(
        app, "_affects", lambda action, hypotheses, ids: [ids[1]] if "port" in action else []
    )
    monkeypatch.setattr(
        app.probe_connect, "scan",
        lambda entries, *a, **k: ([SimpleNamespace(port=entries[0].port, status="open")], None),
    )
    machine = Machine(
        confirm=True, budget=30, is_root=True, iface="eth0", has_route=True
    )
    result = app.run(
        "https://dmz.example/", machine=machine, transport=_stub, fmt="json", color=False
    )
    items = result.data["main"] + result.data["candidates"]
    assert len({item["id"] for item in items}) == 2
    assert items[0]["id"] == "same-2"