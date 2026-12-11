"""Honeypot risk (SPEC §21). Only the resolved DMZ target host, never subdomains.

Arithmetic mirrors veracity (3/1/5), bands 1-2 low / 3-5 medium / >=6 high.
high requires at least one executed decisive signal (ruled_out:true). A signal
counts only with ruled_out:true. high caps the cross at V2, scales p by 0.6, and
caps the budget. Honeypot never suppresses a hypothesis.
"""
from dataclasses import dataclass
from typing import Optional

from egress.model.observation import Observation

WEIGHTS = {"decisive": 3, "supporting": 1, "exact": 5}


@dataclass(frozen=True)
class Honeypot:
    level: str
    score: int
    cross_cap: Optional[str] = None
    p_multiplier: float = 1.0
    budget_capped: bool = False
    suppress: bool = False  # SPEC §21: "never suppresses"


def compute_honeypot(signals, *, is_target: bool = True) -> Honeypot:
    if not is_target:
        raise ValueError(
            "honeypot only applies to the resolved target host, not subdomains"
        )
    sig = list(signals)
    counted = [s for s in sig if s.ruled_out]
    score = sum(WEIGHTS[s.weight] for s in counted)
    decisive_ok = any(
        s.weight == "decisive" and s.ruled_out and s.executed for s in sig
    )

    if score == 0:
        decisive_executed = any(s.weight == "decisive" and s.executed for s in sig)
        return Honeypot("none" if decisive_executed else "unknown", 0)

    if score >= 6 and decisive_ok:
        level = "high"  # high requires >=1 executed decisive signal
    elif score >= 3:
        level = "medium"  # includes >=6 supporting-only (no decisive): capped at medium
    else:
        level = "low"

    if level == "high":
        return Honeypot("high", score, cross_cap="V2", p_multiplier=0.6,
                        budget_capped=True)
    return Honeypot(level, score)
