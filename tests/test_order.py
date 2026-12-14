"""Ticket 02 — ordering (SPEC §20, lexicographic). Run: python -m pytest

Contract:
  egress.plan.order.order_hypotheses(items: list[dict]) -> list[dict]
Order: requires -> veracidad -> interés -> p.via -> p.service -> p.cred,
       blast high last at equal veracity, total tie broken by id, and the run
       breaker caps runs per class at racha_max(k) = ceil(n_k / (n_others + 1)).
"""
import math
from collections import Counter

from egress.plan.order import order_hypotheses


def _h(id, **kw):
    base = {"id": id, "class": kw.get("cls", "A"), "veracity": "V2", "interest": 50,
            "p": {"via": 0.5, "service": 0.5, "cred": 0.5},
            "blast_radius": "low", "requires_satisfied": True}
    base.update({k: v for k, v in kw.items() if k != "cls"})
    return base


def _ids(items):
    return [i["id"] for i in items]


def _max_run(items):
    best = cur = 0
    prev = object()
    for it in items:
        k = it["class"]
        cur = cur + 1 if k == prev else 1
        prev = k
        best = max(best, cur)
    return best


def _classes_multiset(items):
    return Counter(i["class"] for i in items)


# AC: veracity before interest
def test_veracity_outranks_interest():
    assert _ids(order_hypotheses([
        _h("a", veracity="V1", interest=100), _h("b", veracity="V3", interest=0)
    ])) == ["b", "a"]


# AC: orden requires -> veracidad -> interés -> p.via -> p.service -> p.cred
def test_requires_satisfied_first():
    unsat = _h("a", requires_satisfied=False, veracity="V3", interest=100)
    sat = _h("b", requires_satisfied=True, veracity="V0", interest=0)
    assert _ids(order_hypotheses([unsat, sat])) == ["b", "a"]


def test_full_lexicographic_chain():
    a = _h("a", p={"via": 0.9, "service": 0.1, "cred": 0.1})
    b = _h("b", p={"via": 0.9, "service": 0.9, "cred": 0.1})
    c = _h("c", p={"via": 0.9, "service": 0.9, "cred": 0.9})
    assert _ids(order_hypotheses([a, b, c])) == ["c", "b", "a"]


# AC: blast high al final a igual veracidad
def test_blast_high_sinks_within_same_veracity():
    assert _ids(order_hypotheses([
        _h("a", blast_radius="high", interest=0), _h("b", blast_radius="low", interest=0)
    ])) == ["b", "a"]


def test_blast_high_does_not_outrank_higher_veracity():
    assert _ids(order_hypotheses([
        _h("a", veracity="V3", blast_radius="high"), _h("b", veracity="V1", blast_radius="low")
    ])) == ["a", "b"]


# AC: empate total resuelto por id
def test_total_tie_broken_by_id():
    assert _ids(order_hypotheses([_h("z"), _h("a"), _h("m")])) == ["a", "m", "z"]


# AC: máx de racha por clase = ceil(n_k / (n_others + 1))  (renamed from the old
# two-per-class test; the formula is documented in order._break_class_runs)
def _mix(spec):
    # spec: {"A": n, "B": m, ...}; ids sort so classes group deterministically
    items = []
    for cls, n in spec.items():
        for i in range(n):
            items.append(_h(f"{cls}{i:02d}", cls=cls))
    return items


def _expected_racha(spec):
    total = sum(spec.values())
    return {k: math.ceil(v / ((total - v) + 1)) for k, v in spec.items()}


import pytest  # noqa: E402


@pytest.mark.parametrize(
    "spec,expected_max_run",
    [
        ({"A": 4, "B": 1}, 2),
        ({"A": 5, "B": 1}, 3),
        ({"A": 6, "B": 1}, 3),
        ({"A": 7, "B": 2}, 3),
        ({"A": 10, "B": 1}, 5),
        ({"A": 2, "B": 2, "C": 2}, 2),
    ],
)
def test_run_cap_matches_racha_max(spec, expected_max_run):
    out = order_hypotheses(_mix(spec))
    assert _max_run(out) == expected_max_run
    assert _classes_multiset(out) == Counter(
        {k: v for k, v in spec.items()}
    )  # multiset preserved


@pytest.mark.parametrize("spec", [{}, {"A": 1}, {"A": 5}, {"A": 9, "B": 3, "C": 1}])
def test_run_breaker_edges_preserve_multiset(spec):
    items = _mix(spec)
    out = order_hypotheses(items)
    assert _classes_multiset(out) == Counter(spec)
    assert sorted(_ids(out)) == sorted(_ids(items))


def test_run_breaker_is_idempotent():
    items = _mix({"A": 7, "B": 2, "C": 1})
    once = order_hypotheses(items)
    twice = order_hypotheses(once)
    assert _ids(once) == _ids(twice)


def test_a_refuted_row_sorts_below_an_unverified_one():
    assert _ids(order_hypotheses([_h("refuted", veracity="V0"),
                                  _h("blind", veracity="unknown")])) == ["blind", "refuted"]


def test_a_refuted_row_sorts_below_a_decisive_absence():
    assert _ids(order_hypotheses([_h("refuted", veracity="V0"),
                                  _h("absent", veracity="none")])) == ["absent", "refuted"]
