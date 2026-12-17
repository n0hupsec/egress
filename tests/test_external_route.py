"""An external host is never probed in the directed phase."""
from types import SimpleNamespace

from egress import app
from egress.model.observation import Observation
from egress.plan.budget import Budget, Profile

TARGET = "http://localhost:4200/"


def _hypothesis(ident="h1", kind="api_base", url="https://dog.ceo/api/breeds/image/random"):
    return {
        "id": ident, "kind": kind, "url": url,
        "evidence": [{"executed": False}],
        "interest_inputs": {"base": 30, "has_direct_observation": False},
        "interest": 30, "has_direct_observation": False, "heuristic_only": True,
        "alternatives_unresolved": 0, "veracity": "V1", "tier": "candidate",
    }


def _observation(ident="h1"):
    return Observation(
        id=ident, kind="api_base", weight="supporting", ruled_out=False,
        executed=False, source="s", source_strength="weak", basis="observed",
    )


def _budget():
    return Budget(Profile("t", 10, 3, 20, 8, 60), confirm=True, hard_cap=10)


def _machine():
    return SimpleNamespace(clock=lambda: 0.0, scope=())


def test_an_external_route_is_not_probed():
    hypothesis = _hypothesis()
    degraded = []
    def never(url):
        raise AssertionError("probed")
    hits = app._routes(
        [hypothesis], _machine(), _budget(), never, [_observation()],
        SimpleNamespace(level="low"), degraded, None, target=TARGET,
    )
    assert hits == 0
    assert any("external" in item for item in degraded)


def test_a_local_route_is_still_probed():
    hypothesis = _hypothesis(url="http://localhost:8080/api/ofertas")
    degraded = []
    hits = app._routes(
        [hypothesis], _machine(), _budget(),
        lambda url: SimpleNamespace(status=200, body="fresh"),
        [_observation()], SimpleNamespace(level="low"), degraded, None, target=TARGET,
    )
    assert hits == 1


def test_posture_does_not_probe_an_external_host():
    hypothesis = _hypothesis(kind="ssrf_param", url="https://dog.ceo/?next=https://egress.invalid/x")
    degraded = []
    def never(url, *a, **k):
        raise AssertionError("probed")
    hits = app._posture(
        [hypothesis], _machine(), _budget(), never, [_observation()],
        SimpleNamespace(level="low"), degraded, target=TARGET,
    )
    assert hits == 0
    assert any("external" in item for item in degraded)
