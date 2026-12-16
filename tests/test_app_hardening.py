"""Hardening: a dead gamble is a visible degradation, not a silent skip."""
from egress.report import header


def test_a_dead_gamble_lands_in_the_render_not_in_the_header():
    out = header.build_header(
        _machine(), "https://dmz.example/", "10.0.0.1", "sweep", "on", "e-1",
        main=["a"], candidates=[],
    )
    assert out["warnings"] == []

    from egress.report import render as render_mod

    result = render_mod.render([], [], fmt="json", degraded=["/.env: TransportError"])
    assert "/.env: TransportError" in result.data["degraded"]
class _Machine:
    profile = "cloud"
    budget = 10
    packets = 0

    def clock(self):
        return 1_700_000_000.0


def _machine():
    return _Machine()
