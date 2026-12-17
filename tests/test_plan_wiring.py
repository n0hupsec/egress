"""Plan wiring: class and cost survive, gambles run, packets and grades follow."""
from types import SimpleNamespace

from egress import app
from egress.collect.probes.connect import ProbeResult
from egress.collect.transport import Response
from egress.model.observation import Observation
from egress.state import Machine

HONEY = SimpleNamespace(level="low")


def _machine(**overrides):
    machine = Machine(
        confirm=True, budget=10, iface="eth0")
    machine.profile = "onprem_ngfw"
    machine.gambles = True
    for key, value in overrides.items():
        setattr(machine, key, value)
    return machine


def _hyp(identifier, role="unknown"):
    return {
        "id": identifier,
        "role": role,
        "evidence": [{"id": f"ev-{identifier}", "executed": False}],
        "interest": 10,
        "veracity": "unknown",
        "interest_inputs": {"base": 10, "role": role},
        "has_direct_observation": False,
        "heuristic_only": True,
        "alternatives_unresolved": 0,
        "tier": "candidate",
        "why_unverified": "nothing ran",
    }


def _obs(identifier):
    return Observation(
        id=identifier, kind="port_state", weight="supporting", ruled_out=False,
        executed=False, source="a", source_strength="weak", basis="inference",
    )


def _action(port, klass="web", cost=1):
    return {
        "id": f"probe-{port}", "affects": ["h1"], "port": port, "proto": "tcp",
        "klass": klass, "cost": cost,
    }


def test_open_gate_is_free_and_kept_as_a_gate():
    machine = _machine(open_ports=(22,))
    actions = app._actions([_hyp("h1", "mgmt")], machine)
    entry = next(action for action in actions if action.get("port") == 22)
    assert entry["klass"] == "gate"
    assert entry["cost"] == 0


def test_gambles_are_actually_requested(monkeypatch):
    seen = []
    monkeypatch.setattr(app.probe_connect, "scan", lambda *a, **k: ((), ()))
    actions = app._actions([_hyp("h1")], _machine())
    app._probe(
        actions, _machine(), "10.0.0.1", [_hyp("h1")], HONEY,
        "https://dmz.example/",
        lambda url: seen.append(url) or Response(url, 404, {}, ""),
        [_obs("h1")],
    )
    assert len([action for action in actions if "path" in action]) == 5
    assert len(seen) == 5


def test_role_comes_from_a_known_hypothesis():
    actions = app._actions([_hyp("h1", "unknown"), _hyp("h2", "db")], _machine())
    assert any(action.get("port") == 5432 for action in actions)


def test_packets_count_probes_not_observations(monkeypatch):
    machine = _machine()
    monkeypatch.setattr(
        app.probe_connect, "scan",
        lambda entries, ip, budget, **k: (
            tuple(
                ProbeResult(entry.port, entry.proto, "open", entry.cost, True)
                for entry in entries
            ),
            (),
        ),
    )
    app._probe(
        [_action(80), _action(443)], machine, "10.0.0.1", [_hyp("h1")], HONEY,
        "https://dmz.example/", lambda url: Response(url, 404, {}, ""), [_obs("h1")],
    )
    assert machine.port_packets == 2


def test_open_port_regrades_the_hypothesis(monkeypatch):
    hypothesis = _hyp("h1")
    monkeypatch.setattr(
        app.probe_connect, "scan",
        lambda entries, ip, budget, **k: (
            (ProbeResult(80, "tcp", "open", 1, True),), ()
        ),
    )
    app._probe(
        [_action(80)], _machine(), "10.0.0.1", [hypothesis], HONEY,
        "https://dmz.example/", lambda url: Response(url, 404, {}, ""), [_obs("h1")],
    )
    assert hypothesis["veracity"] != "unknown"
    assert hypothesis["evidence"][0]["executed"] is True
    assert hypothesis["tier"] == "main"
    assert "why_unverified" not in hypothesis
def test_affects_follows_the_port_role():
    hypotheses = [{"id": "a", "role": "web"}, {"id": "b", "role": "db"}]
    assert app._affects({"port": 5432}, hypotheses, ["a", "b"]) == ["b"]


def test_affects_without_a_match_is_empty():
    assert app._affects({"port": 5432}, [{"id": "a", "role": "web"}], ["a"]) == []


def test_a_port_still_moves_a_host_row():
    hypotheses = [{"id": "a", "role": "web", "kind": "dns_record"}]
    assert app._affects({"port": 22}, hypotheses, ["a"]) == ["a"]
