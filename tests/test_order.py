"""Ticket 02 — ordering (SPEC §20, lexicographic). Run: python -m pytest

Contract:
  egress.plan.order.order_hypotheses(items: list[dict]) -> list[dict]
  item keys used: id, class, veracity, interest, p{via,service,cred},
                  blast_radius, requires_satisfied
Order: requires -> veracidad -> interés -> p.via -> p.service -> p.cred,
       max two consecutive per class, blast high last at equal veracity,
       total tie broken by id.
"""
from egress.plan.order import order_hypotheses


def _h(id, **kw):
    base = {"id": id, "class": kw.get("cls", "A"), "veracity": "V2", "interest": 50,
            "p": {"via": 0.5, "service": 0.5, "cred": 0.5},
            "blast_radius": "low", "requires_satisfied": True}
    base.update({k: v for k, v in kw.items() if k != "cls"})
    return base


def _ids(items):
    return [i["id"] for i in items]


# AC: veracidad antes que interés
def test_veracity_outranks_interest():
    lo_ver_hi_int = _h("a", veracity="V1", interest=100)
    hi_ver_lo_int = _h("b", veracity="V3", interest=0)
    assert _ids(order_hypotheses([lo_ver_hi_int, hi_ver_lo_int])) == ["b", "a"]


# AC: orden requires -> veracidad -> interés -> p.via -> p.service -> p.cred
def test_requires_satisfied_first():
    unsat = _h("a", requires_satisfied=False, veracity="V3", interest=100)
    sat = _h("b", requires_satisfied=True, veracity="V0", interest=0)
    assert _ids(order_hypotheses([unsat, sat])) == ["b", "a"]


def test_full_lexicographic_chain():
    # all equal except the p-vector, which breaks the tie via -> service -> cred
    a = _h("a", p={"via": 0.9, "service": 0.1, "cred": 0.1})
    b = _h("b", p={"via": 0.9, "service": 0.9, "cred": 0.1})
    c = _h("c", p={"via": 0.9, "service": 0.9, "cred": 0.9})
    assert _ids(order_hypotheses([a, b, c])) == ["c", "b", "a"]


# AC: blast high al final a igual veracidad
def test_blast_high_sinks_within_same_veracity():
    high = _h("a", blast_radius="high", interest=100)
    low = _h("b", blast_radius="low", interest=0)
    assert _ids(order_hypotheses([high, low])) == ["b", "a"]


def test_blast_high_does_not_outrank_higher_veracity():
    hi_ver_high_blast = _h("a", veracity="V3", blast_radius="high")
    lo_ver_low_blast = _h("b", veracity="V1", blast_radius="low")
    assert _ids(order_hypotheses([hi_ver_high_blast, lo_ver_low_blast])) == ["a", "b"]


# AC: empate total resuelto por id
def test_total_tie_broken_by_id():
    z = _h("z")
    a = _h("a")
    m = _h("m")
    assert _ids(order_hypotheses([z, a, m])) == ["a", "m", "z"]


# AC: máx dos consecutivas por clase
def test_no_more_than_two_consecutive_same_class():
    items = [_h(f"a{i}", cls="A", interest=100 - i) for i in range(4)]
    items += [_h("b0", cls="B", interest=10)]
    out = order_hypotheses(items)
    classes = [i["class"] for i in out]
    for k in range(len(classes) - 2):
        assert not (classes[k] == classes[k + 1] == classes[k + 2]), classes
    assert set(_ids(out)) == {"a0", "a1", "a2", "a3", "b0"}


def test_run_breaking_keeps_all_items_once():
    items = [_h(f"a{i}", cls="A") for i in range(5)] + [_h(f"b{i}", cls="B") for i in range(2)]
    out = order_hypotheses(items)
    assert sorted(_ids(out)) == sorted(_ids(items))
    assert len(out) == len(items)
