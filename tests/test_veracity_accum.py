"""F6.3: confirmations accumulate, and V3 is reachable."""
from types import SimpleNamespace

from egress import app
from egress.model.observation import Observation

_HP = SimpleNamespace(level="low")


def _hypothesis():
    return {
        "id": "h1",
        "evidence": [
            {
                "id": "ev-h1",
                "kind": "api_base",
                "weight": "supporting",
                "ruled_out": False,
                "executed": False,
                "source": "s",
                "source_strength": "weak",
                "basis": "inference",
                "signal": None,
            }
        ],
        "interest_inputs": {"base": 30, "has_direct_observation": False},
        "interest": 30,
        "has_direct_observation": False,
        "heuristic_only": True,
        "alternatives_unresolved": 0,
        "veracity": "V1",
        "tier": "candidate",
    }


def _observation():
    return Observation(
        id="h1", kind="api_base", weight="supporting", ruled_out=False,
        executed=False, source="s", source_strength="weak", basis="inference",
    )


def test_one_confirmation_gives_v2():
    h = _hypothesis()
    app._regrade(h, _observation(), _HP)
    assert h["veracity"] == "V2"


def test_two_confirmations_give_v3():
    h = _hypothesis()
    app._regrade(h, _observation(), _HP)
    app._regrade(h, _observation(), _HP)
    assert h["veracity"] == "V3"


def test_a_refuted_confirmation_gives_v0_and_stays_candidate():
    h = _hypothesis()
    app._regrade(h, _observation(), _HP, refuted=True)
    assert h["veracity"] == "V0"
    assert h["tier"] == "candidate"
