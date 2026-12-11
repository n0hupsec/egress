"""Budget hardening: confirm ceiling, negative window, profile errors."""
import pytest

from egress.collect.probes.connect import scan
from egress.plan.budget import Budget, Profile, load_profile
from egress.plan.ports import PortEntry


def _profile(**overrides):
    base = dict(
        name="p", budget=10, burst=100, burst_gap_s=20,
        negatives=1000, negatives_window_s=60,
    )
    base.update(overrides)
    return Profile(**base)


def test_confirm_raises_unknown_total_to_thirty():
    budget = Budget(_profile(), confirm=True)
    assert budget.total("unknown") == 30
    for _ in range(30):
        assert budget.admit(0.0)[0]
    assert budget.admit(0.0)[0] is False


def test_confirm_still_honours_the_hard_cap():
    budget = Budget(_profile(), confirm=True, hard_cap=12)
    assert budget.total("unknown") == 12


def test_negatives_throttle_after_eight():
    budget = Budget(_profile(negatives=8))
    for index in range(8):
        assert budget.admit(float(index), "db")[0]
        budget.record_negative(float(index))
    admitted, why = budget.admit(8.0, "db")
    assert admitted is False
    assert "negatives" in why


def test_burst_refusal_still_prunes_stale_negatives():
    budget = Budget(_profile(burst=1, negatives_window_s=10))
    assert budget.admit(0.0)[0]
    budget.record_negative(0.0)
    budget._negatives.append(-500.0)
    assert budget.admit(1.0)[0] is False
    assert budget._negatives == [0.0]


def test_honeypot_caps_the_limit():
    assert Budget(_profile(budget=10), honeypot="high").limit("db") == 6


def test_missing_budget_is_a_value_error(tmp_path):
    path = tmp_path / "opsec.yaml"
    path.write_text("profiles:\n  bare:\n    burst: 3\n", encoding="utf-8")
    with pytest.raises(ValueError, match="bare"):
        load_profile(path, "bare")


def test_closed_ports_record_negatives():
    budget = Budget(_profile())

    def refuse(host, port, timeout):
        raise OSError("refused")

    entries = [PortEntry(port=9, proto="tcp", cost=1, klass="gate")] * 3
    scan(entries, "h", budget, clock=lambda: 0.0, connect=refuse)
    assert len(budget._negatives) == 3


def test_scan_passes_the_role_to_admit():
    seen = []

    class _Recorder:
        def admit(self, now, role="unknown"):
            seen.append(role)
            return True, ""

        def record_negative(self, now):
            pass

    entries = [PortEntry(port=9, proto="tcp", cost=1, klass="gate")]
    scan(entries, "h", _Recorder(), clock=lambda: 0.0, connect=lambda *a: None, role="db")
    assert seen == ["db"]