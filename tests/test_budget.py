"""Ticket 08 - budget totals, burst pacing and the negative window."""
import pathlib

import pytest

from egress.plan.budget import Budget, load_profile

OPSEC = pathlib.Path(__file__).resolve().parents[1] / "egress" / "data" / "opsec.yaml"


def _profile(name="cloud"):
    return load_profile(OPSEC, name)


def _budget(**overrides):
    return Budget(_profile(), **overrides)


# --- acceptance 1: totals per profile and role -------------------------------
def test_both_profiles_default_to_ten():
    assert _budget().total("web") == 10
    assert Budget(_profile("onprem_ngfw")).total("web") == 10


def test_confirm_raises_the_total_to_thirty():
    assert _budget(confirm=True).total("web") == 30


def test_unknown_role_is_six_without_confirm():
    assert _budget().total("unknown") == 6
    assert _budget(confirm=True).total("unknown") == 6


def test_hard_cap_wins_over_confirm():
    assert _budget(confirm=True, hard_cap=12).total("web") == 12


# --- acceptance 7: honeypot high caps the budget -----------------------------
def test_high_honeypot_leaves_six_of_ten():
    assert _budget(honeypot="high").limit("web") == 6


def test_high_honeypot_never_reaches_zero():
    assert Budget(_profile(), honeypot="high", hard_cap=1).limit("web") == 1


# --- acceptance 2 and 3: bursts ---------------------------------------------
def test_fourth_action_of_a_burst_waits():
    budget = _budget()
    for index in range(3):
        assert budget.admit(100 + index, "web")[0]
    ok, reason = budget.admit(103, "web")
    assert not ok and "burst" in reason


def test_twenty_seconds_open_a_new_burst():
    budget = _budget()
    for _ in range(3):
        budget.admit(100, "web")
    assert budget.admit(119, "web")[0] is False
    assert budget.admit(120, "web")[0] is True


# --- acceptance 4: negative window ------------------------------------------
def test_ninth_negative_in_the_window_refuses():
    budget = _budget()
    for _ in range(8):
        budget.record_negative(0)
    ok, reason = budget.admit(1, "web")
    assert not ok and "negatives" in reason


def test_negatives_expire_after_the_window():
    budget = _budget()
    for _ in range(8):
        budget.record_negative(0)
    assert budget.admit(61, "web")[0] is True


# --- acceptance 8: exhaustion -----------------------------------------------
def test_exhausted_budget_refuses():
    budget = _budget()
    for step in range(10):
        assert budget.admit(step * 20, "web")[0]
    ok, reason = budget.admit(400, "web")
    assert not ok and "exhausted" in reason
    assert budget.used == 10


def test_profile_without_budget_field_is_an_error():
    with pytest.raises(ValueError):
        load_profile(OPSEC, "nope")


def test_default_hard_cap_is_four_times_the_budget():
    assert _budget().hard_cap == 40
