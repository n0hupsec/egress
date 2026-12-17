"""--budget is a cap, the profile and the role decide the total (SPEC 15)."""
from egress.plan.budget import Budget, Profile

PROFILE = Profile("onprem_ngfw", 10, 3, 20, 8, 60)


def test_confirm_reaches_thirty_without_a_cap():
    assert Budget(PROFILE, confirm=True).total("web") == 30


def test_an_unknown_role_stays_at_six_even_with_confirm():
    assert Budget(PROFILE, confirm=True).total("unknown") == 6


def test_the_cap_wins_over_the_profile():
    assert Budget(PROFILE, confirm=True, hard_cap=4).total("web") == 4


def test_report_only_stays_on_the_profile():
    assert Budget(PROFILE).total("web") == 10


def test_declared_total_matches_the_budget_total():
    from egress.plan.budget import declared_total
    assert declared_total(PROFILE, confirm=True, role="web") == Budget(PROFILE, confirm=True).total("web")
    assert declared_total(PROFILE, confirm=True, role="unknown") == Budget(PROFILE, confirm=True).total("unknown")
    assert declared_total(PROFILE, hard_cap=4, role="web") == Budget(PROFILE, hard_cap=4).total("web")
    assert declared_total(PROFILE, honeypot="high", role="web") == Budget(PROFILE, honeypot="high").limit("web")
