"""_cap_veracity reads the honeypot's cross_cap instead of hardcoding V2."""
from types import SimpleNamespace

from egress import app


def test_cross_cap_v2_caps_v3():
    hp = SimpleNamespace(level="high", cross_cap="V2")
    assert app._cap_veracity("V3", hp) == "V2"


def test_a_low_honeypot_leaves_the_grade():
    hp = SimpleNamespace(level="low", cross_cap=None)
    assert app._cap_veracity("V3", hp) == "V3"


def test_cross_cap_does_not_raise_a_lower_grade():
    hp = SimpleNamespace(level="high", cross_cap="V2")
    assert app._cap_veracity("V1", hp) == "V1"


def test_a_high_honeypot_without_cross_cap_still_caps():
    hp = SimpleNamespace(level="high")
    assert app._cap_veracity("V3", hp) == "V2"
