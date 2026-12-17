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


def _count(raw, key, default, minimum):
    """A numeric profile field, or a ValueError that names it."""
    try:
        value = int(raw.get(key, default))
    except (TypeError, ValueError):
        raise ValueError(f"profile field {key} is not a number") from None
    if value < minimum:
        raise ValueError(f"profile field {key} is below {minimum}")
    return value


def load_profile(path, name):
    profiles = _parse(path).get("profiles", {})
    if name not in profiles:
        raise ValueError(f"unknown profile: {name}")
    raw = profiles[name]
    if not isinstance(raw, dict):
        raise ValueError(f"profile {name} is not a block")
    if "budget" not in raw:
        raise ValueError(f"profile {name} has no budget")
    return Profile(
        name=name,
        budget=_count(raw, "budget", 0, 1),
        burst=_count(raw, "burst", 3, 1),
        burst_gap_s=_count(raw, "burst_gap_s", 20, 0),
        negatives=_count(raw, "negatives", 8, 0),
        negatives_window_s=_count(raw, "negatives_window_s", 60, 1),
    )


def declared_total(profile, *, confirm=False, hard_cap=None, honeypot="unknown", role="unknown"):
    """The ceiling the header publishes, without spending anything."""
    role = str(role or "unknown").lower()
    if role == "unknown":
        base = UNKNOWN_ROLE_TOTAL
    elif confirm:
        base = CONFIRM_TOTAL
    else:
        base = profile.budget
    total = base if hard_cap is None else min(base, hard_cap)
    if str(honeypot or "unknown").lower() == "high":
        return max(1, math.floor(total * HONEYPOT_FACTOR))
    return total


class Budget:
    def __init__(self, profile, *, confirm=False, hard_cap=None, honeypot="unknown"):
        self.profile = profile
        self.confirm = confirm
        self.hard_cap = hard_cap
        self.honeypot = str(honeypot or "unknown").lower()
        self.used = 0
        self._burst = 0
        self._burst_at = None
        self._negatives = []

    def total(self, role="unknown"):
        role = str(role or "unknown").lower()
        if role == "unknown":
            base = UNKNOWN_ROLE_TOTAL
        elif self.confirm:
            base = CONFIRM_TOTAL
        else:
            base = self.profile.budget
        if self.hard_cap is None:
            return base
        return min(base, self.hard_cap)

    def limit(self, role="unknown"):
        total = self.total(role)
        if self.honeypot == "high":
            return max(1, math.floor(total * HONEYPOT_FACTOR))
        return total

    def _prune(self, now):
        window = self.profile.negatives_window_s
        self._negatives = [stamp for stamp in self._negatives if now - stamp < window]

    def admit(self, now, role="unknown", *, burst=True):
        if self.used >= self.limit(role):
            return False, "budget exhausted"
        self._prune(now)
        if burst:
            if self._burst and self._burst_at is not None:
                if now - self._burst_at >= self.profile.burst_gap_s:
                    self._burst = 0
            if 0 < self.profile.burst <= self._burst:
                return False, "burst full, wait between bursts"
        if 0 < self.profile.negatives <= len(self._negatives):
            return False, "too many negatives in the window"
        if burst:
            if self._burst == 0:
                self._burst_at = now
            self._burst += 1
        self.used += 1
        return True, ""

    def record_negative(self, now):
        self._prune(now)
        self._negatives.append(now)
        limit = self.profile.negatives
        if limit > 0 and len(self._negatives) > limit:
            self._negatives = self._negatives[-limit:]
