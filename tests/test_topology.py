"""Ticket 04 — topology classification (SPEC §11). Run: python -m pytest

Contract:
  egress.infer.topology.classify_topology(a_signals, b_signals, *, contradiction=False)
      -> Topology
  Topology: .klass in {"A","B","unknown"}, .branches (tuple)
  unknown emits both deliverables as two separate branches ("A","B").
"""
import json
from pathlib import Path

import pytest

from egress.infer.topology import classify_topology

FIX = Path(__file__).parent / "fixtures"
CASES = json.loads((FIX / "topo_cases.json").read_text(encoding="utf-8"))["cases"]


# AC: 1 A signal => A; 5 B and 0 A => B; 2 B => unknown; never B below 4;
#     a later contradiction drops it to unknown
@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_topology_classification(case):
    t = classify_topology(
        case["a_signals"], case["b_signals"], contradiction=case["contradiction"]
    )
    assert t.klass == case["expected_class"]


# AC: never B below 4 signals
@pytest.mark.parametrize("n", [0, 1, 2, 3])
def test_never_B_below_four_signals(n):
    t = classify_topology([], ["b"] * n)
    assert t.klass != "B"


def test_four_B_is_B_boundary():
    assert classify_topology([], ["b"] * 4).klass == "B"


# AC: unknown emits two separate branches, never mixed
def test_unknown_emits_two_separate_branches():
    t = classify_topology([], ["b", "b"])
    assert t.klass == "unknown"
    assert t.branches == ("A", "B")
    assert len(set(t.branches)) == 2


def test_decided_class_emits_single_branch():
    assert classify_topology(["a"], []).branches == ("A",)
    assert classify_topology([], ["b"] * 4).branches == ("B",)


# AC: a later contradiction drops it to unknown (and then emits both branches)
def test_contradiction_drops_to_unknown_and_splits():
    t = classify_topology(["a"], ["b"] * 5, contradiction=True)
    assert t.klass == "unknown"
    assert t.branches == ("A", "B")
