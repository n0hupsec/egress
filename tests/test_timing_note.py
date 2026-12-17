"""NDR tell: the timing note uses a private dead address and the injected clock."""
from types import SimpleNamespace

from egress import app
from egress.model.observation import Observation
from egress.plan.budget import Budget, Profile


def _hypothesis():
    return {
        "id": "h1", "kind": "ssrf_param",
        "url": "https://dmz.example/?next=https://egress.invalid/x",
        "evidence": [{"executed": False}],
        "interest_inputs": {"base": 30, "has_direct_observation": False},
        "interest": 30, "has_direct_observation": False, "heuristic_only": True,
        "alternatives_unresolved": 0, "veracity": "V1", "tier": "candidate",
    }


def _observation():
    return Observation(
        id="h1", kind="ssrf_param", weight="supporting", ruled_out=False,
        executed=False, source="s", source_strength="weak", basis="observed",
    )


def _budget():
    return Budget(Profile("t", 10, 3, 20, 8, 60), confirm=True, hard_cap=10)


class _Listener:
    def __init__(self):
        self.seen = []

    def url(self, token):
        return f"http://10.0.0.9:9000/{token}"


def test_the_dead_address_is_private_not_documentation():
    seen = []
    listener = _Listener()
    machine = SimpleNamespace(clock=lambda: 0.0, listener=listener, internal="10.0.0.20:8080")

    def transport(url, *a, **k):
        seen.append(url)
        last = url.rsplit("/", 1)[-1]
        if last and last != "x":
            listener.seen.append("/" + last)
        return SimpleNamespace(status=200, body="")

    degraded = []
    app._posture(
        [_hypothesis()], machine, _budget(), transport, [_observation()],
        SimpleNamespace(level="low"), degraded,
    )
    assert not any("192.0.2.1" in url for url in seen)
    assert any("10.255.255.1" in url for url in seen)


def test_the_timing_note_uses_the_injected_clock():
    ticks = iter([0.0, 0.0, 1.0, 1.5, 2.0, 2.25])
    listener = _Listener()
    machine = SimpleNamespace(
        clock=lambda: next(ticks), listener=listener, internal="10.0.0.20:8080"
    )

    def transport(url, *a, **k):
        last = url.rsplit("/", 1)[-1]
        if last and last != "x":
            listener.seen.append("/" + last)
        return SimpleNamespace(status=200, body="")

    degraded = []
    app._posture(
        [_hypothesis()], machine, _budget(), transport, [_observation()],
        SimpleNamespace(level="low"), degraded,
    )
    note = next(item for item in degraded if item.startswith("timing:"))
    assert "500 ms" in note
    assert "250 ms" in note
