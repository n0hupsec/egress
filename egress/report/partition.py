"""MAIN/CANDIDATES partition (SPEC §3, §23).

MAIN requires >=1 direct observation and zero unresolved alternatives; evidence
that is only heuristic is rejected from MAIN (SPEC §3). Everything else is a
candidate and must carry why_unverified and promote_if. MAIN < 3 with non-empty
CANDIDATES raises the 'main list thin, review candidates' notice.
"""
from dataclasses import dataclass
from typing import Optional

from egress.errors import PartitionError  # re-exported for callers (SPEC §5 errors)

THIN_NOTICE = "main list thin, review candidates"

__all__ = ["partition", "Partition", "PartitionError", "THIN_NOTICE"]


@dataclass(frozen=True)
class Partition:
    main: list
    candidates: list
    thin: bool
    notice: Optional[str]
    color_eligible: frozenset


def _main_eligible(item: dict) -> bool:
    return (
        bool(item.get("has_direct_observation"))
        and int(item.get("alternatives_unresolved", 0)) == 0
        and not item.get("heuristic_only", False)
    )


def partition(items) -> Partition:
    main, candidates = [], []
    for item in items:
        (main if _main_eligible(item) else candidates).append(item)

    for c in candidates:
        if not c.get("why_unverified") or not c.get("promote_if"):
            raise PartitionError(
                f"candidate {c.get('id')!r} must carry why_unverified and promote_if"
            )

    thin = len(main) < 3 and len(candidates) > 0
    notice = THIN_NOTICE if thin else None
    color_eligible = frozenset(item["id"] for item in main)
    return Partition(main, candidates, thin, notice, color_eligible)
