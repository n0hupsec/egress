"""Ticket 05a — MAIN/CANDIDATES partition (SPEC §3, §23). Run: python -m pytest

Contract:
  egress.report.partition.partition(items: list[dict]) -> Partition
  Partition: .main (list), .candidates (list), .thin (bool),
             .notice (str|None), .color_eligible (frozenset[id])
  egress.report.partition.PartitionError
CONFORMANCE: MAIN < 3 with non-empty CANDIDATES => 'main list thin, review candidates'.
"""
import json
from pathlib import Path

import pytest

from egress.errors import EgressError
from egress.report.partition import PartitionError, partition


# Fix 5 [05a]: PartitionError lives in egress.errors as an EgressError with code E_PARTITION
def test_partition_error_is_egress_error_with_code():
    import egress.errors as errors
    assert PartitionError is errors.PartitionError
    assert issubclass(PartitionError, EgressError)
    assert PartitionError.code == "E_PARTITION"

FIX = Path(__file__).parent / "fixtures"


def _load(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


SPLIT = _load("partition_split.json")
THIN = _load("partition_thin.json")


def _ids(items):
    return [i["id"] for i in items]


# AC: MAIN rejects heuristic-only evidence (and no-direct-obs / open-alternative go to candidates)
def test_partition_routes_main_and_candidates():
    p = partition(SPLIT["items"])
    assert _ids(p.main) == SPLIT["expected_main"]
    assert sorted(_ids(p.candidates)) == sorted(SPLIT["expected_candidates"])


def test_heuristic_only_never_in_main():
    p = partition(SPLIT["items"])
    assert "c_heuristic" not in _ids(p.main)
    for it in p.main:
        assert it.get("has_direct_observation") is True
        assert int(it.get("alternatives_unresolved", 0)) == 0


# AC: candidatas llevan why_unverified y promote_if
def test_candidates_carry_why_unverified_and_promote_if():
    p = partition(SPLIT["items"])
    for c in p.candidates:
        assert c.get("why_unverified")
        assert c.get("promote_if")


def test_candidate_missing_promote_if_is_rejected():
    items = [
        {"id": "c", "has_direct_observation": False, "alternatives_unresolved": 0,
         "heuristic_only": True, "why_unverified": "heuristic only"}
    ]
    with pytest.raises(PartitionError):
        partition(items)


def test_candidate_missing_why_unverified_is_rejected():
    items = [
        {"id": "c", "has_direct_observation": False, "alternatives_unresolved": 0,
         "heuristic_only": True, "promote_if": "probe confirms"}
    ]
    with pytest.raises(PartitionError):
        partition(items)


# AC: candidates never coloured
def test_candidates_are_never_color_eligible():
    p = partition(SPLIT["items"])
    for c in p.candidates:
        assert c["id"] not in p.color_eligible
    assert p.color_eligible == frozenset(SPLIT["expected_main"])


# AC / CONFORMANCE: "main list thin" si MAIN < 3 con candidatas
def test_main_list_thin_rule():
    p = partition(THIN["items"])
    assert _ids(p.main) == THIN["expected_main"]
    assert p.thin is True
    assert p.notice == THIN["expected_notice"]


def test_not_thin_when_main_at_least_three():
    p = partition(SPLIT["items"])
    assert p.thin is False
    assert p.notice is None


def test_not_thin_when_no_candidates():
    items = [
        {"id": "m1", "has_direct_observation": True, "alternatives_unresolved": 0, "heuristic_only": False}
    ]
    p = partition(items)
    assert p.thin is False
    assert p.notice is None
