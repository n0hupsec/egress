"""Hypothesis ordering (SPEC §20, lexicographic).

requires satisfied -> veracity -> interest -> p.via -> p.service -> p.cred.
blast_radius high goes last within the same veracity. At most two consecutive
items of the same class. Total tie resolved by id.
"""

VERACITY_RANK = {"V3": 5, "V2": 4, "V1": 3, "V0": 2, "none": 1, "unknown": 0}


def _p(item: dict, key: str) -> float:
    return float((item.get("p") or {}).get(key, 0.0))


def _sort_key(item: dict):
    return (
        0 if item.get("requires_satisfied", True) else 1,
        -VERACITY_RANK.get(item.get("veracity", "unknown"), 0),
        1 if item.get("blast_radius") == "high" else 0,
        -float(item.get("interest", 0)),
        -_p(item, "via"),
        -_p(item, "service"),
        -_p(item, "cred"),
        str(item.get("id", "")),
    )


def _break_class_runs(items: list) -> list:
    result = []
    pending = list(items)
    while pending:
        pick = 0
        if len(result) >= 2 and result[-1].get("class") == result[-2].get("class"):
            klass = result[-1].get("class")
            alt = next(
                (i for i, x in enumerate(pending) if x.get("class") != klass), None
            )
            if alt is not None:
                pick = alt
        result.append(pending.pop(pick))
    return result


def order_hypotheses(items: list) -> list:
    return _break_class_runs(sorted(items, key=_sort_key))
