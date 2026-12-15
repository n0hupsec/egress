"""Ticket 08 - affects is mandatory and duplicates resolve by cost."""
import itertools
import pathlib

from egress.plan.budget import Budget, load_profile
from egress.plan.probe import Action, plan

OPSEC = pathlib.Path(__file__).resolve().parents[1] / "egress" / "data" / "opsec.yaml"


def _budget(**overrides):
    return Budget(load_profile(OPSEC, "cloud"), **overrides)


def _ticker(step=20):
    counter = itertools.count(0, step)
    return lambda: next(counter)


def test_action_without_affects_is_refused():
    result = plan([Action("a", (), 1)], _budget(), _ticker(), "web")
    assert result.admitted == ()
    assert result.refused[0][1] == "no affects"


def test_cheapest_duplicate_is_kept():
    result = plan([Action("a1", ("x",), 5), Action("a2", ("x",), 2)], _budget(), _ticker(), "web")
    assert [action.id for action in result.admitted] == ["a2"]


def test_equal_cost_duplicate_keeps_the_first_by_id():
    result = plan([Action("b", ("x",), 3), Action("a", ("x",), 3)], _budget(), _ticker(), "web")
    assert [action.id for action in result.admitted] == ["a"]


def test_budget_exhaustion_is_reported_per_action():
    actions = [Action(f"a{index}", (f"x{index}",), 1) for index in range(12)]
    result = plan(actions, _budget(), _ticker(), "web")
    assert len(result.admitted) == 10
    assert all(reason == "budget exhausted" for _, reason in result.refused)


def test_burst_refusal_is_reported():
    actions = [Action(f"a{index}", (f"x{index}",), 1) for index in range(4)]
    result = plan(actions, _budget(), lambda: 100, "web")
    assert len(result.admitted) == 3
    assert "burst" in result.refused[0][1]


def test_high_honeypot_shortens_the_plan():
    actions = [Action(f"a{index}", (f"x{index}",), 1) for index in range(10)]
    result = plan(actions, _budget(honeypot="high"), _ticker(), "web")
    assert len(result.admitted) == 6
