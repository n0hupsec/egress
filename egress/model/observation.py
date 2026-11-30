"""Observation model (SPEC §16, §18).

kind is semantic (what was seen); weight carries the veracity grade input.
Every signal counts only with ruled_out:true (SPEC §18, §21).
"""
from dataclasses import dataclass
from typing import Literal, Optional

from egress.model.hypothesis import Kind

Weight = Literal["decisive", "supporting", "exact"]
SourceStrength = Literal["weak", "strong"]
Basis = Literal["observed", "inference"]


@dataclass(frozen=True)
class Observation:
    id: str
    kind: Kind  # semantic; see egress.model.hypothesis.Kind
    weight: Weight
    ruled_out: bool
    executed: bool
    source: str
    source_strength: SourceStrength
    basis: Basis
    signal: Optional[str] = None  # SPEC §18: signal does NOT influence veracity
