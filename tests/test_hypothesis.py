"""Fix 1/4 [01a] — Hypothesis TypedDict + Kind. Run: python -m pytest"""
from typing import get_args, get_type_hints

from egress.model.hypothesis import KINDS, Hypothesis, Kind
from egress.model.observation import Observation

# Every SPEC §16 required field (everything except the three conditional ones).
REQUIRED_16 = {
    "id", "class", "source", "target", "proto", "role", "evidence", "hypothesis",
    "assumptions", "refuted_by", "safe_check", "command", "needs_env", "p",
    "confidence", "veracity", "interest", "cost", "blast_radius", "requires",
    "order", "status", "reasoning", "tier",
}
OPTIONAL_16 = {"lab_setup", "why_unverified", "promote_if"}


def test_observation_kind_is_typed_as_Kind():
    assert get_type_hints(Observation)["kind"] is Kind


def test_bad_kind_not_in_Kind_literal():
    args = get_args(get_type_hints(Observation)["kind"])
    assert "port_state" in args
    assert "js_endpoint" in args
    assert "not_a_real_kind" not in args
    assert set(args) == set(KINDS)


def test_kind_count_matches_the_retired_set():
    assert len(KINDS) == 30


def test_hypothesis_is_a_plain_dict_at_runtime():
    h: Hypothesis = {"id": "H-1", "class": "B", "tier": "main"}
    assert h["id"] == "H-1"
    assert isinstance(h, dict)


# Fix 4 [01a]: required §16 fields are required; the three conditional ones optional
def test_hypothesis_required_keys_are_exactly_spec_16():
    assert Hypothesis.__required_keys__ == frozenset(REQUIRED_16)


def test_hypothesis_optional_keys_are_exactly_the_three():
    assert Hypothesis.__optional_keys__ == frozenset(OPTIONAL_16)


def test_hypothesis_required_and_optional_are_disjoint_and_cover_all():
    assert REQUIRED_16.isdisjoint(OPTIONAL_16)
    assert set(get_type_hints(Hypothesis)) == REQUIRED_16 | OPTIONAL_16
