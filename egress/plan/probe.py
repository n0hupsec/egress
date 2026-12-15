"""PROBE action selection: affects is mandatory, duplicates resolve by cost."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Action:
    id: str
    affects: tuple
    cost: int
    port: int = 0
    proto: str = "tcp"


@dataclass(frozen=True)
class PlanResult:
    admitted: tuple
    refused: tuple


def dedupe(actions):
    best = {}
    for action in actions:
        key = frozenset(action.affects)
        current = best.get(key)
        if current is None or (action.cost, action.id) < (current.cost, current.id):
            best[key] = action
    return tuple(sorted(best.values(), key=lambda action: action.id))


def plan(actions, budget, clock=None, role="unknown"):
    clock = clock or (lambda: 0)
    refused = [(action, "no affects") for action in actions if not action.affects]
    admitted = []
    for action in dedupe([action for action in actions if action.affects]):
        ok, reason = budget.admit(clock(), role)
        if ok:
            admitted.append(action)
        else:
            refused.append((action, reason))
    return PlanResult(tuple(admitted), tuple(refused))
