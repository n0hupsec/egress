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


# AC: never >60 without a direct observation
@pytest.mark.parametrize("case", GATE, ids=[c["name"] for c in GATE])
def test_interest_gate_without_direct_observation(case):
    assert compute_interest(case["input"]) == case["expected"]


def test_interest_gate_is_a_ceiling_not_a_floor():
    # the gate only lowers; it never raises a low score to 60
    low = {"base": 5, "role": "web", "has_direct_observation": False}
    assert compute_interest(low) <= 60
    assert compute_interest(low) == 5


@pytest.mark.parametrize("has_obs,expected_max", [(False, 60), (True, 100)])
def test_interest_ceiling_depends_on_direct_observation(has_obs, expected_max):
    strong = {"base": 100, "role": "directory", "name_hints": 5, "signal": "preauth",
              "pivot": True, "criticality": True, "intel": 25, "has_shell": True,
              "has_direct_observation": has_obs}
    assert compute_interest(strong) == expected_max
