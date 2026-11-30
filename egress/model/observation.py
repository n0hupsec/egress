"""Observation model (SPEC §18, §21: every signal counts only with ruled_out:true)."""
from dataclasses import dataclass
from typing import Literal, Optional

Kind = Literal["decisive", "supporting", "exact"]
SourceStrength = Literal["weak", "strong"]
Basis = Literal["observed", "inference"]


@dataclass(frozen=True)
class Observation:
    id: str
    kind: Kind
    ruled_out: bool
    executed: bool
    source: str
    source_strength: SourceStrength
    basis: Basis
    signal: Optional[str] = None  # SPEC §18: signal does NOT influence veracity
