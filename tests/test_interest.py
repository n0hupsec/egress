"""Ticket 02 — interest (SPEC §19, read-only derived score). Run: python -m pytest

Contract:
  egress.model.interest.compute_interest(inp: dict) -> int   (0..100)
  inp keys: base, role, name_hints, signal, pivot, criticality, intel,
            blast_radius, honeypot, has_shell, has_direct_observation
"""
import json
from pathlib import Path

import pytest

from egress.model.interest import compute_interest

FIX = Path(__file__).parent / "fixtures"


def _load(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))["cases"]


CLAMP = _load("interest_clamp.json")
GATE = _load("interest_gate.json")


# AC: clamp 0-100
@pytest.mark.parametrize("case", CLAMP, ids=[c["name"] for c in CLAMP])
def test_interest_clamped_0_100(case):
    v = compute_interest(case["input"])
    assert 0 <= v <= 100
    assert v == case["expected"]


# AC: without a direct observation the score is compressed towards the cap
@pytest.mark.parametrize("case", GATE, ids=[c["name"] for c in GATE])
def test_interest_gate_without_direct_observation(case):
    assert compute_interest(case["input"]) == case["expected"]


def test_interest_gate_never_reaches_the_cap():
    for base in (5, 40, 60, 100):
        low = {"base": base, "role": "web", "has_direct_observation": False}
        assert compute_interest(low) < 74


def test_interest_gate_keeps_the_order():
    small = {"base": 20, "role": "web", "has_direct_observation": False}
    big = {"base": 60, "role": "web", "has_direct_observation": False}
    assert compute_interest(small) < compute_interest(big)


def test_scores_below_the_knee_are_untouched():
    assert compute_interest({"base": 5, "role": "web", "has_direct_observation": False}) == 5


@pytest.mark.parametrize("has_obs,expected_max", [(False, 69), (True, 100)])
def test_interest_ceiling_depends_on_direct_observation(has_obs, expected_max):
    strong = {"base": 100, "role": "directory", "name_hints": 5, "signal": "preauth",
              "pivot": True, "criticality": True, "intel": 25, "has_shell": True,
              "has_direct_observation": has_obs}
    assert compute_interest(strong) == expected_max
