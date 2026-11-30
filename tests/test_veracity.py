"""Ticket 01 — veracity (SPEC §18). Run from repo root: python -m pytest

Contract fixed by these tests (PHASE B must implement, not change):
  egress.model.observation.Observation   dataclass; Observation(**fixture_dict)
      fields: id, kind ("decisive"|"supporting"|"exact"), ruled_out, executed,
              source, source_strength ("weak"|"strong"), basis ("observed"|"inference"),
              signal
  egress.model.veracity.compute_veracity(observations, *, requires_confirmed=True,
                                         refuted=False) -> Veracity
  Veracity: .grade in {"none","unknown","V0","V1","V2","V3"}, .score (int),
            .caps (list[str]), .inputs (dict: "observations" list[dict],
            "requires_confirmed", "refuted")
"""
import json
from dataclasses import asdict, replace
from pathlib import Path

import pytest

from egress.model.observation import Observation
from egress.model.veracity import compute_veracity

FIX = Path(__file__).parent / "fixtures"
TOOL_GRADES = {"none", "unknown", "V0", "V1", "V2", "V3"}


def _load(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))["cases"]


def _obs(case):
    return [Observation(**o) for o in case["observations"]]


SIGNALS = _load("veracity_signals.json")
CAPS = _load("veracity_caps.json")
UNKNOWN = _load("veracity_unknown.json")


# AC: decisive=3, supporting=1, exact=5, only with ruled_out:true
# AC: 1-2 => V1, 3-5 => V2, >=6 => V3
@pytest.mark.parametrize("case", SIGNALS, ids=[c["name"] for c in SIGNALS])
def test_veracity_signal_weights_and_bands(case):
    v = compute_veracity(_obs(case))
    assert v.score == case["expected_score"]
    assert v.grade == case["expected_grade"]
    assert v.caps == []


@pytest.mark.parametrize(
    "kind,weight", [("decisive", 3), ("supporting", 1), ("exact", 5)]
)
def test_veracity_single_weight(kind, weight):
    o = Observation(id="o1", kind=kind, ruled_out=True, executed=True, source="a",
                    source_strength="strong", basis="observed", signal=None)
    assert compute_veracity([o]).score == weight


@pytest.mark.parametrize("kind", ["decisive", "supporting", "exact"])
def test_veracity_not_ruled_out_scores_zero(kind):
    o = Observation(id="o1", kind=kind, ruled_out=False, executed=True, source="a",
                    source_strength="strong", basis="observed", signal=None)
    assert compute_veracity([o]).score == 0


@pytest.mark.parametrize(
    "n_supporting,grade",
    [(1, "V1"), (2, "V1"), (3, "V2"), (4, "V2"), (5, "V2"), (6, "V3"), (11, "V3")],
)
def test_veracity_band_boundaries(n_supporting, grade):
    obs = [
        Observation(id=f"o{i}", kind="supporting", ruled_out=True, executed=True,
                    source=f"s{i}", source_strength="strong", basis="observed", signal=None)
        for i in range(n_supporting)
    ]
    assert compute_veracity(obs).grade == grade


# AC: 0 + decisive executed => none; 0 + not executed => unknown
@pytest.mark.parametrize("case", UNKNOWN, ids=[c["name"] for c in UNKNOWN])
def test_veracity_zero_none_vs_unknown(case):
    v = compute_veracity(_obs(case))
    assert v.score == case["expected_score"]
    assert v.grade == case["expected_grade"]


# AC: caps — inference only => V2; weak source => V1; requires unconfirmed => V2; refuted => V0
@pytest.mark.parametrize("case", CAPS, ids=[c["name"] for c in CAPS])
def test_veracity_caps(case):
    v = compute_veracity(
        _obs(case), requires_confirmed=case["requires_confirmed"], refuted=case["refuted"]
    )
    assert v.score == case["expected_score"]
    assert v.grade == case["expected_grade"]
    if case["expected_cap"] is None:
        assert v.caps == []
    else:
        assert case["expected_cap"] in v.caps


# SPEC §18: "signal NO influye"
def test_veracity_signal_field_has_no_influence():
    case = next(c for c in SIGNALS if c["name"] == "two_decisive_is_V3")
    base = compute_veracity(_obs(case))
    for sig in (None, "preauth", "auth", "anything"):
        varied = [replace(o, signal=sig) for o in _obs(case)]
        v = compute_veracity(varied)
        assert (v.score, v.grade) == (base.score, base.grade)


# AC: the tool never assigns V4
def test_veracity_never_assigns_V4():
    every = SIGNALS + CAPS + UNKNOWN
    for case in every:
        v = compute_veracity(
            _obs(case),
            requires_confirmed=case.get("requires_confirmed", True),
            refuted=case.get("refuted", False),
        )
        assert v.grade in TOOL_GRADES
    huge = [
        Observation(id=f"o{i}", kind="exact", ruled_out=True, executed=True,
                    source=f"s{i}", source_strength="strong", basis="observed", signal=None)
        for i in range(50)
    ]
    v = compute_veracity(huge)
    assert v.score == 250
    assert v.grade == "V3"


def test_veracity_has_no_V4_override():
    with pytest.raises(TypeError):
        compute_veracity([], grade="V4")  # no grade-override parameter may exist


# AC: inputs are stored, not only the grade
def test_veracity_stores_inputs():
    case = next(c for c in CAPS if c["name"] == "requires_unconfirmed_caps_V2")
    obs = _obs(case)
    v = compute_veracity(obs, requires_confirmed=False, refuted=False)
    assert v.inputs["observations"] == [asdict(o) for o in obs]
    assert v.inputs["requires_confirmed"] is False
    assert v.inputs["refuted"] is False


def test_veracity_inputs_are_a_snapshot():
    case = next(c for c in SIGNALS if c["name"] == "one_decisive_is_V2")
    obs = _obs(case)
    v = compute_veracity(obs)
    obs.append(replace(obs[0], id="late"))
    assert len(v.inputs["observations"]) == 1
