"""Veracity by rule (SPEC §18). Existence only; signal does not influence it.

The tool assigns at most V3; V4 is reserved for the auditor and has no code path here.
"""
from dataclasses import asdict, dataclass, field
from typing import Iterable

from egress.model.observation import Observation

WEIGHTS = {"decisive": 3, "supporting": 1, "exact": 5}
_RANK = {"V0": 0, "V1": 1, "V2": 2, "V3": 3}


@dataclass(frozen=True)
class Veracity:
    grade: str
    score: int
    caps: list = field(default_factory=list)
    inputs: dict = field(default_factory=dict)


def _band(score: int) -> str:
    if score >= 6:
        return "V3"
    if score >= 3:
        return "V2"
    return "V1"


def compute_veracity(
    observations: Iterable[Observation],
    *,
    requires_confirmed: bool = True,
    refuted: bool = False,
) -> Veracity:
    obs = list(observations)
    inputs = {
        "observations": [asdict(o) for o in obs],
        "requires_confirmed": requires_confirmed,
        "refuted": refuted,
    }
    counted = [o for o in obs if o.ruled_out]
    score = sum(WEIGHTS.get(o.weight, WEIGHTS["supporting"]) for o in counted)

    if refuted:
        return Veracity("V0", score, ["refuted"], inputs)

    if score == 0:
        decisive_executed = any(o.weight == "decisive" and o.executed for o in obs)
        return Veracity("none" if decisive_executed else "unknown", 0, [], inputs)

    grade = _band(score)
    ceilings = []
    if all(o.basis == "inference" for o in counted):
        ceilings.append(("inference_only", "V2"))
    if len({o.source for o in counted}) == 1 and all(
        o.source_strength == "weak" for o in counted
    ):
        ceilings.append(("single_weak_source", "V1"))
    if not requires_confirmed:
        ceilings.append(("requires_unconfirmed", "V2"))

    # A cap is recorded only if it actually lowers the band; the lowest ceiling wins.
    binding = [(name, c) for name, c in ceilings if _RANK[c] < _RANK[grade]]
    if binding:
        grade = min((c for _, c in binding), key=_RANK.__getitem__)
    return Veracity(grade, score, [name for name, _ in binding], inputs)
