"""Fix 1 [01a] — Hypothesis TypedDict + Kind. Run: python -m pytest"""
from typing import get_args, get_type_hints

from egress.model.hypothesis import KINDS, Hypothesis, Kind
from egress.model.observation import Observation


def test_observation_kind_is_typed_as_Kind():
    hints = get_type_hints(Observation)
    assert hints["kind"] is Kind


def test_bad_kind_not_in_Kind_literal():
    args = get_args(get_type_hints(Observation)["kind"])
    # the eight §8 kinds + observe kinds are present; a bad kind is not
    assert "port_state" in args
    assert "js_endpoint" in args
    assert "not_a_real_kind" not in args
    assert set(args) == set(KINDS)


def test_kind_has_eighteen_members():
    assert len(KINDS) == 18


def test_hypothesis_typeddict_has_spec_16_fields():
    keys = set(get_type_hints(Hypothesis).keys())
    for field in ("class", "tier", "why_unverified", "promote_if", "razonamiento",
                  "evidence", "safe_check", "command", "refuted_by", "p", "veracity"):
        assert field in keys


def test_hypothesis_is_a_plain_dict_at_runtime():
    # TypedDict, not dataclass: existing dict-based code must keep working
    h: Hypothesis = {"id": "H-1", "class": "B", "tier": "main"}
    assert h["id"] == "H-1"
    assert isinstance(h, dict)


# Fix 4 [01a]: required §16 fields are required; only the conditional ones are optional
def test_hypothesis_required_and_optional_split():
    assert Hypothesis.__optional_keys__ == frozenset(
        {"lab_setup", "why_unverified", "promote_if"}
    )
    for required in ("id", "class", "evidence", "command", "safe_check",
                     "refuted_by", "tier", "veracity", "razonamiento"):
        assert required in Hypothesis.__required_keys__
    assert "why_unverified" not in Hypothesis.__required_keys__
