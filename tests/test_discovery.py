"""A confirmed route body is analyzed offline and its findings join CANDIDATES."""
from types import SimpleNamespace

from egress import app
from egress.model.observation import Observation
from egress.state import Machine

HONEY = SimpleNamespace(level="low")
TARGET = "https://dmz.example/"


def _machine():
    machine = Machine(confirm=True, budget=10)
    machine.profile = "onprem_ngfw"
    return machine


def _route(ident="h1", url=TARGET + "api/v2/search.json"):
    return {
        "id": ident, "kind": "api_base", "url": url,
        "evidence": [{"executed": False}],
        "interest_inputs": {"base": 30, "has_direct_observation": False},
        "interest": 30, "has_direct_observation": False, "heuristic_only": True,
        "alternatives_unresolved": 0, "veracity": "V1", "tier": "candidate",
    }


def _obs(ident="h1"):
    return Observation(
        id=ident, kind="api_base", weight="supporting", ruled_out=False,
        executed=False, source="s", source_strength="weak", basis="observed",
    )


def _probe(monkeypatch, hypothesis, body, status=200):
    monkeypatch.setattr(app.probe_connect, "scan", lambda *a, **k: ((), ()))
    machine = _machine()
    hypotheses = [hypothesis]

    def transport(url):
        return SimpleNamespace(status=status, body=body)

    app._probe(
        [], machine, "203.0.113.9", hypotheses, HONEY, TARGET, transport,
        [_obs(hypothesis["id"])], degraded=[],
    )
    return machine, hypotheses


def test_a_confirmed_body_yields_a_candidate(monkeypatch):
    hypothesis = _route()
    machine, hypotheses = _probe(
        monkeypatch, hypothesis, '{"upstream": "https://search.corp.local:9200"}'
    )
    values = [item.get("value") for item in hypotheses]
    assert "search.corp.local" in values
    new = next(item for item in hypotheses if item.get("value") == "search.corp.local")
    assert new["tier"] == "candidate"
    assert new["why_unverified"]
    assert new["promote_if"]
    assert new["source"] == TARGET + "api/v2/search.json"


def test_a_401_body_is_analyzed_too(monkeypatch):
    hypothesis = _route()
    machine, hypotheses = _probe(monkeypatch, hypothesis, "upstream host: db01", status=401)
    assert any(item.get("value") == "db01" for item in hypotheses)


def test_discovery_costs_no_packet(monkeypatch):
    hypothesis = _route()
    machine, hypotheses = _probe(
        monkeypatch, hypothesis, '{"upstream": "https://search.corp.local:9200"}'
    )
    assert machine.requests_directed == 1
    assert machine.spent == 1


def test_a_known_value_is_not_discovered_again():
    hypotheses = [
        {"id": "h1", "kind": "dns_record", "value": "search.corp.local", "tier": "candidate"},
        {"id": "h2", "kind": "js_endpoint", "value": "https://search.corp.local:9200", "tier": "candidate"},
    ]
    before = {(h.get("kind"), h.get("value")) for h in hypotheses}
    found = app._append_discovered(
        hypotheses, '{"upstream": "https://search.corp.local:9200"}',
        TARGET + "api/v2/search.json", "203.0.113.9", HONEY, "", TARGET,
    )
    after = {(h.get("kind"), h.get("value")) for h in hypotheses}
    assert found == 0
    assert before == after
