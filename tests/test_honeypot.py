"""Ticket 03 — honeypot (SPEC §21). Run: python -m pytest

Contract:
  egress.model.honeypot.compute_honeypot(signals, *, is_target=True) -> Honeypot
  Honeypot: .level in {"unknown","none","low","medium","high"}, .score (int),
            .cross_cap ("V2" when high else None), .p_multiplier (0.6 when high else 1.0),
            .budget_capped (bool), .suppress (always False)
Only the resolved DMZ target host; never subdomains (is_target=False raises).
"""
import json
from pathlib import Path

import pytest

from egress.model.observation import Observation
from egress.model.honeypot import compute_honeypot

FIX = Path(__file__).parent / "fixtures"
BANDS = json.loads((FIX / "honeypot_bands.json").read_text(encoding="utf-8"))["cases"]


def _sig(case):
    return [Observation(**s) for s in case["signals"]]


# AC: aritmética 3/1/5 y umbrales 1-2/3-5/>=6; high exige >=1 decisiva;
# no executed decisive => unknown, never none; decisive ruled_out:false does not add
@pytest.mark.parametrize("case", BANDS, ids=[c["name"] for c in BANDS])
def test_honeypot_bands(case):
    hp = compute_honeypot(_sig(case))
    assert hp.score == case["expected_score"]
    assert hp.level == case["expected_level"]


# AC: no executed decisive => unknown, never none
def test_honeypot_zero_without_decisive_executed_is_unknown_never_none():
    only_supporting = [
        Observation(id="s1", kind="no_etag", weight="supporting", ruled_out=False,
                    executed=True, source="probe", source_strength="strong",
                    basis="observed", signal=None)
    ]
    assert compute_honeypot(only_supporting).level == "unknown"


# AC: high exige >=1 decisiva
def test_high_requires_a_decisive_signal():
    many_supporting = [
        Observation(id=f"s{i}", kind="no_etag", weight="supporting", ruled_out=True,
                    executed=True, source="probe", source_strength="strong",
                    basis="observed", signal=None)
        for i in range(8)
    ]
    hp = compute_honeypot(many_supporting)
    assert hp.score == 8
    assert hp.level == "medium"
    assert hp.cross_cap is None


# AC: high topa cruce a V2 y aplica p x0.6
def test_high_caps_cross_to_V2_and_scales_p():
    sig = [
        Observation(id="s1", kind="ssh_host_key_known", weight="decisive", ruled_out=True,
                    executed=True, source="probe", source_strength="strong",
                    basis="observed", signal=None),
        Observation(id="s2", kind="catch_all_200", weight="decisive", ruled_out=True,
                    executed=True, source="probe", source_strength="strong",
                    basis="observed", signal=None),
    ]
    hp = compute_honeypot(sig)
    assert hp.level == "high"
    assert hp.cross_cap == "V2"
    assert hp.p_multiplier == 0.6
    assert hp.budget_capped is True


# AC: never suppresses
def test_honeypot_never_suppresses():
    sig = [
        Observation(id="s1", kind="ssh_host_key_known", weight="decisive", ruled_out=True,
                    executed=True, source="probe", source_strength="strong",
                    basis="observed", signal=None),
        Observation(id="s2", kind="catch_all_200", weight="decisive", ruled_out=True,
                    executed=True, source="probe", source_strength="strong",
                    basis="observed", signal=None),
    ]
    assert compute_honeypot(sig).suppress is False
    assert compute_honeypot([]).suppress is False


# AC: only applies to the target host, not to subdomains
def test_honeypot_rejects_non_target():
    with pytest.raises(ValueError):
        compute_honeypot([], is_target=False)


def test_non_high_has_no_cap_and_neutral_multiplier():
    sig = [
        Observation(id="s1", kind="ssh_host_key_known", weight="decisive", ruled_out=True,
                    executed=True, source="probe", source_strength="strong",
                    basis="observed", signal=None)
    ]
    hp = compute_honeypot(sig)
    assert hp.level == "medium"
    assert hp.cross_cap is None
    assert hp.p_multiplier == 1.0
    assert hp.budget_capped is False


def test_a_router_fallback_is_supporting_not_decisive():
    from types import SimpleNamespace

    from egress.infer import honeypot_signals as hs

    root = SimpleNamespace(url="http://x/", body="shell", status=200)
    missing = SimpleNamespace(url="http://x/zzz", body="shell", status=200)
    signal = hs.catch_all([root], [missing])
    assert signal.weight == "supporting"
    assert "router fallback" in signal.explanation


def test_a_real_404_with_the_root_body_is_decisive():
    from types import SimpleNamespace

    from egress.infer import honeypot_signals as hs

    root = SimpleNamespace(url="http://x/", body="shell", status=200)
    missing = SimpleNamespace(url="http://x/zzz", body="shell", status=404)
    assert hs.catch_all([root], [missing]).weight == "decisive"


def test_a_bundle_does_not_break_the_comparison():
    from types import SimpleNamespace

    from egress.infer import honeypot_signals as hs

    root = SimpleNamespace(url="http://x/", body="shell", status=200)
    bundle = SimpleNamespace(url="http://x/main.abc12345.js", body="code", status=200)
    missing = SimpleNamespace(url="http://x/zzz", body="shell", status=200)
    assert hs.catch_all([root, bundle], [missing]) is not None


def test_a_single_page_app_stays_low():
    from types import SimpleNamespace

    from egress.infer import honeypot_signals as hs
    from egress.model.honeypot import compute_honeypot

    recon = SimpleNamespace(
        pages=[SimpleNamespace(url="http://x/", body="shell", status=200, headers={"etag": "e"})],
        not_found=[SimpleNamespace(url="http://x/z", body="shell", status=200)],
    )
    assert compute_honeypot(hs.derive(recon)).level == "low"
