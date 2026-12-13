"""Route execution: a live path confirms, a 404 does not (issue #50)."""
from types import SimpleNamespace

from egress import app
from egress.model.observation import Observation
from egress.plan.budget import Budget, Profile


def _hypothesis(ident="h1", kind="api_base", url="http://x/api"):
    return {
        "id": ident,
        "kind": kind,
        "url": url,
        "evidence": [{"executed": False}],
        "interest_inputs": {"base": 30, "has_direct_observation": False},
        "interest": 30,
        "has_direct_observation": False,
        "heuristic_only": True,
        "alternatives_unresolved": 0,
        "veracity": "V1",
        "tier": "candidate",
    }


def _observation(ident="h1"):
    return Observation(
        id=ident, kind="api_base", weight="supporting", ruled_out=False,
        executed=False, source="s", source_strength="weak", basis="observed",
    )


def _budget():
    return Budget(Profile("t", 10, 3, 20, 8, 60), confirm=True, hard_cap=10)


def _machine():
    return SimpleNamespace(clock=lambda: 0.0)


def _call(hypotheses, transport, degraded, recon=None):
    return app._routes(
        hypotheses, _machine(), _budget(), transport, [_observation(h["id"]) for h in hypotheses],
        SimpleNamespace(level="low"), degraded, recon,
    )


def test_a_401_confirms_the_route():
    hypotheses = [_hypothesis()]
    degraded = []
    hits = _call(hypotheses, lambda url: SimpleNamespace(status=401, body="{}"), degraded)
    assert hits == 1
    assert hypotheses[0]["has_direct_observation"] is True
    assert hypotheses[0]["tier"] == "main"


def test_a_404_does_not_confirm():
    hypotheses = [_hypothesis()]
    degraded = []
    hits = _call(hypotheses, lambda url: SimpleNamespace(status=404, body="x"), degraded)
    assert hits == 0
    assert hypotheses[0]["has_direct_observation"] is False
    assert any("status 404" in item for item in degraded)


def test_the_catch_all_body_does_not_confirm():
    hypotheses = [_hypothesis()]
    degraded = []
    recon = SimpleNamespace(not_found=[SimpleNamespace(body="same")])
    hits = _call(hypotheses, lambda url: SimpleNamespace(status=200, body="same"), degraded, recon)
    assert hits == 0
    assert any("catch-all" in item for item in degraded)


def test_a_dead_route_does_not_stop_the_next():
    hypotheses = [_hypothesis("h1"), _hypothesis("h2")]
    degraded = []

    def transport(url):
        if "h1" in url:
            raise OSError("down")
        return SimpleNamespace(status=200, body="fresh")

    hypotheses[0]["url"] = "http://x/h1"
    hypotheses[1]["url"] = "http://x/h2"
    assert _call(hypotheses, transport, degraded) == 1