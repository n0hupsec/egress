"""Observation model (SPEC §16, §18).

kind is semantic (what was seen); weight carries the veracity grade input.
Every signal counts only with ruled_out:true (SPEC §18, §21).
"""
from dataclasses import dataclass
from typing import Literal, Optional

Weight = Literal["decisive", "supporting", "exact"]
SourceStrength = Literal["weak", "strong"]
Basis = Literal["observed", "inference"]


@dataclass(frozen=True)
class Observation:
    id: str
    kind: str  # semantic: port_state | dns_record | tls_banner | ...
    weight: Weight
    ruled_out: bool
    executed: bool
    source: str
    source_strength: SourceStrength
    basis: Basis
    signal: Optional[str] = None  # SPEC §18: signal does NOT influence veracity
