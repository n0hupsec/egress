"""F3.4: two consecutive rejections stop the directed phase."""
from types import SimpleNamespace

import pytest

from egress import app
from egress.model.observation import Observation
from egress.plan.budget import Budget, Profile
from egress.state import Machine

_HP = SimpleNamespace(level="low")
PROFILE = Profile("onprem_ngfw", 10, 3, 20, 8, 60)


def _budget():
    return Budget(PROFILE, confirm=True, hard_cap=10)


def _hypothesis(ident, url, kind="api_base"):
    return {
        "id": ident, "kind": kind, "url": url,
        "evidence": [{"executed": False}],
        "interest_inputs": {"base": 30, "has_direct_observation": False},
        "interest": 30, "has_direct_observation": False, "heuristic_only": True,
        "alternatives_unresolved": 0, "veracity": "V1", "tier": "candidate",
    }


def _observation(ident):
    return Observation(
        id=ident, kind="api_base", weight="supporting", ruled_out=False,
        executed=False, source="s", source_strength="weak", basis="observed",
    )


def _machine():
    m = Machine(confirm=True, budget=10)
    m.scope = ()
    return m


def _routes(hypotheses, transport, machine=None):
    machine = machine or _machine()
    degraded = []
    hits = app._routes(
        hypotheses, machine, _budget(), transport,
        [_observation(h["id"]) for h in hypotheses],
        _HP, degraded, None,
    )
    return hits, degraded, machine


def test_two_consecutive_403s_block_the_phase():
    calls = []

    def transport(url):
        calls.append(url)
        return SimpleNamespace(status=403, body="no")

    hypotheses = [_hypothesis(f"h{i}", f"https://dmz.example/{i}") for i in range(3)]
    hits, degraded, machine = _routes(hypotheses, transport)
    assert hits == 0
    assert machine.blocked is True
    assert len(calls) == 2
    assert any("blocked" in item for item in degraded)


def test_a_200_between_rejections_resets_the_counter():
    statuses = iter([403, 200, 403])

    def transport(url):
        return SimpleNamespace(status=next(statuses), body="x")

    hypotheses = [_hypothesis(f"h{i}", f"https://dmz.example/{i}") for i in range(3)]
    hits, degraded, machine = _routes(hypotheses, transport)
    assert machine.blocked is False
    assert machine.rejections == 1


@pytest.mark.parametrize("status", [403, 429, 503])
def test_each_rejection_status_counts(status):
    def transport(url):
        return SimpleNamespace(status=status, body="no")

    hypotheses = [_hypothesis(f"h{i}", f"https://dmz.example/{i}") for i in range(2)]
    hits, degraded, machine = _routes(hypotheses, transport)
    assert machine.blocked is True


def test_posture_also_brakes():
    calls = []

    def transport(url, *a, **k):
        calls.append(url)
        return SimpleNamespace(status=403, body="no")

    hypotheses = [
        _hypothesis(f"h{i}", "https://dmz.example/", kind="https_redirect_absent")
        for i in range(3)
    ]
    machine = _machine()
    degraded = []
    hits = app._posture(
        hypotheses, machine, _budget(), transport,
        [_observation(h["id"]) for h in hypotheses],
        _HP, degraded,
    )
    assert hits == 0
    assert machine.blocked is True
    assert len(calls) == 2


def test_a_blocked_machine_skips_the_rest():
    machine = _machine()
    machine.blocked = True
    calls = []

    def transport(url):
        calls.append(url)
        return SimpleNamespace(status=200, body="x")

    hypotheses = [_hypothesis("h1", "https://dmz.example/a")]
    hits, degraded, _ = _routes(hypotheses, transport, machine)
    assert hits == 0
    assert calls == []
