"""Hypothesis ordering (SPEC §20, lexicographic).

requires satisfied -> veracity -> interest -> p.via -> p.service -> p.cred, then
blast_radius high. Total tie resolved by id.

Run breaker: the reader must not be fed a long run of the dominant class. The cap
per class is

    racha_max(k) = ceil(n_k / (n_others + 1))

computed from the global counts (n_others = total - n_k). The builder switches
class once the current run reaches racha_max(current) **if** another class still
has items; if none is left, it continues the same class. Relative order within a
class is preserved (stable). Deterministic and idempotent over the multiset
(order_hypotheses re-sorts, so applying it twice yields the same result).
"""
import math
from collections import Counter, deque

VERACITY_RANK = {"V3": 5, "V2": 4, "V1": 3, "none": 2, "unknown": 1, "V0": 0}


def _p(item: dict, key: str) -> float:
    return float((item.get("p") or {}).get(key, 0.0))


def _klass(item: dict) -> str:
    return str(item.get("class", ""))


def _path_len(item: dict) -> int:
    """Shorter paths first: a shallow route is a broader door than a deep one."""
    url = str(item.get("url", ""))
    tail = url.split("://", 1)[-1]
    return len(tail.split("/", 1)[-1]) if "/" in tail else 0


def _sort_key(item: dict):
    return (
        0 if item.get("requires_satisfied", True) else 1,
        -VERACITY_RANK.get(item.get("veracity", "unknown"), 0),
        -float(item.get("interest", 0)),
        -_p(item, "via"),
        -_p(item, "service"),
        -_p(item, "cred"),
        1 if item.get("blast_radius") == "high" else 0,
        _path_len(item),
        str(item.get("url", "")),
        str(item.get("id", "")),
    )


def _break_class_runs(items: list) -> list:
    n = len(items)
    if n <= 1:
        return list(items)

    counts = Counter(_klass(it) for it in items)

    def racha_max(k: str) -> int:
        return math.ceil(counts[k] / ((n - counts[k]) + 1))

    # FIFO queue per class preserves the incoming (sorted) relative order; the
    # original index drives global-order selection among the allowed classes.
    queues: dict = {}
    for idx, it in enumerate(items):
        queues.setdefault(_klass(it), deque()).append((idx, it))

    result = []
    cur_class = None
    run = 0
    for _ in range(n):
        available = [c for c, q in queues.items() if q]
        if (
            cur_class is not None
            and run >= racha_max(cur_class)
            and any(c != cur_class for c in available)
        ):
            allowed = [c for c in available if c != cur_class]
        else:
            allowed = available
        pick = min(allowed, key=lambda c: queues[c][0][0])
        _, it = queues[pick].popleft()
        result.append(it)
        if pick == cur_class:
            run += 1
        else:
            cur_class, run = pick, 1
    return result


def order_hypotheses(items: list) -> list:
    return _break_class_runs(sorted(items, key=_sort_key))
