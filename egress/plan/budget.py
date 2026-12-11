"""Packet budget, burst pacing and negative window (SPEC 4, 15; ticket 08).

The clock is always injected, never read from the system, so the whole engine is
deterministic under test.
"""
import math
from dataclasses import dataclass

CONFIRM_TOTAL = 30
UNKNOWN_ROLE_TOTAL = 6
HONEYPOT_FACTOR = 0.6


@dataclass(frozen=True)
class Profile:
    name: str
    budget: int
    burst: int
    burst_gap_s: int
    negatives: int
    negatives_window_s: int


def _parse(path):
    """Read the three-level subset of yaml that opsec.yaml uses."""
    data = {}
    level1 = level2 = None
    with open(path, encoding="utf-8") as handle:
        for raw in handle:
            line = raw.split("#", 1)[0].rstrip()
            if not line.strip():
                continue
            indent = len(line) - len(line.lstrip())
            key, _, value = line.strip().partition(":")
            value = value.strip()
            if indent == 0:
                level2 = None
                if value:
                    data[key] = value
                    level1 = None
                else:
                    data[key] = {}
                    level1 = key
            elif indent == 2 and level1:
                if value:
                    data[level1][key] = value
                else:
                    data[level1][key] = {}
                    level2 = key
            elif indent == 4 and level1 and level2:
                data[level1][level2][key] = value
    return data


def load_profile(path, name):
    profiles = _parse(path).get("profiles", {})
    if name not in profiles:
        raise ValueError(f"unknown profile: {name}")
    raw = profiles[name]
    try:
        budget = int(raw["budget"])
    except KeyError:
        raise ValueError(f"profile {name} has no budget") from None
    return Profile(
        name=name,
        budget=budget,
        burst=int(raw.get("burst", 3)),
        burst_gap_s=int(raw.get("burst_gap_s", 20)),
        negatives=int(raw.get("negatives", 8)),
        negatives_window_s=int(raw.get("negatives_window_s", 60)),
    )


class Budget:
    def __init__(self, profile, *, confirm=False, hard_cap=None, honeypot="unknown"):
        self.profile = profile
        self.confirm = confirm
        self.hard_cap = profile.budget * 4 if hard_cap is None else hard_cap
        self.honeypot = honeypot
        self.used = 0
        self._burst = 0
        self._burst_at = None
        self._negatives = []

    def total(self, role="unknown"):
        if self.confirm:
            base = CONFIRM_TOTAL
        elif role == "unknown":
            base = UNKNOWN_ROLE_TOTAL
        else:
            base = self.profile.budget
        return min(base, self.hard_cap)

    def limit(self, role="unknown"):
        total = self.total(role)
        if self.honeypot == "high":
            return max(1, math.floor(total * HONEYPOT_FACTOR))
        return total

    def _prune(self, now):
        window = self.profile.negatives_window_s
        self._negatives = [stamp for stamp in self._negatives if now - stamp < window]

    def admit(self, now, role="unknown"):
        if self.used >= self.limit(role):
            return False, "budget exhausted"
        self._prune(now)
        if self._burst and self._burst_at is not None:
            if now - self._burst_at >= self.profile.burst_gap_s:
                self._burst = 0
        if self._burst >= self.profile.burst:
            return False, "burst full, wait between bursts"
        if len(self._negatives) >= self.profile.negatives:
            return False, "too many negatives in the window"
        if self._burst == 0:
            self._burst_at = now
        self._burst += 1
        self.used += 1
        return True, ""

    def record_negative(self, now):
        self._prune(now)
        self._negatives.append(now)