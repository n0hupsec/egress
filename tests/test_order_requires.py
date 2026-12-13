"""Order follows SPEC 20: requires, veracity, interest, p, then high blast."""
from types import SimpleNamespace

from egress.app import _hypothesis
from egress.model.observation import Observation
from egress.plan.order import order_hypotheses


def _row(ident, **extra):
    base = {"id": ident, "veracity": "V2", "interest": 50, "p": {}, "class": "B"}
    base.update(extra)
    return base


def _obs():
    return Observation(
        "o", "dns_record", "supporting", False, False, "s", "weak", "inference", None
    )


def test_an_unsatisfied_requirement_sorts_last():
    rows = [_row("b", requires=["x"]), _row("a")]
    assert [row["id"] for row in order_hypotheses(rows)] == ["a", "b"]


def test_interest_outranks_a_high_blast():
    rows = [_row("blast", interest=90, blast_radius="high"), _row("plain", interest=89)]
    assert [row["id"] for row in order_hypotheses(rows)] == ["blast", "plain"]


def test_high_blast_goes_last_at_equal_interest():
    rows = [_row("blast", blast_radius="high"), _row("plain")]
    assert [row["id"] for row in order_hypotheses(rows)] == ["plain", "blast"]


def test_a_row_with_requires_is_not_satisfied_at_build():
    low = SimpleNamespace(level="low")
    assert _hypothesis({"requires": ["x"]}, _obs(), "1.1.1.1", 0, "t", low)["requires_satisfied"] is False
    assert _hypothesis({}, _obs(), "1.1.1.1", 0, "t", low)["requires_satisfied"] is True
