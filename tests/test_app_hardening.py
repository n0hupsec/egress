"""Hardening: a dead gamble is a visible degradation, not a silent skip."""
from egress.report import header


def test_a_dead_gamble_lands_in_the_header_warnings():
    out = header.build_header(
        _machine(), "https://dmz.example/", "10.0.0.1", "sweep", "on", "e-1",
        main=["a"], candidates=[], degraded=["/.env: TransportError"],
    )
    assert "degraded: /.env: TransportError" in out["warnings"]


class _Machine:
    profile = "cloud"
    budget = 10
    packets = 0

    def clock(self):
        return 1_700_000_000.0


def _machine():
    return _Machine()
