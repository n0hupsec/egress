"""Interest score (SPEC §19). Derived, read-only. Clamped 0-100.

Veracity is the gate; interest never exceeds it. The concrete gate here:
interest never exceeds 60 without a direct observation.
"""

ROLE_MULT = {
    "jump": 1.5, "proxy": 1.5, "vpn": 1.5,
    "directory": 1.6,
    "web": 1.0,
    "printer": 0.6, "iot": 0.6,
}
NAME_HINT_EACH = 15
NAME_HINT_CAP = 25
NO_DIRECT_OBS_CEILING = 60


def _num(value, default=0.0):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number:
        return default
    return number


def compute_interest(inp: dict) -> int:
    base = _num(inp.get("base", 0))
    score = base * ROLE_MULT.get(inp.get("role"), 1.0)

    score += min(int(_num(inp.get("name_hints", 0))) * NAME_HINT_EACH, NAME_HINT_CAP)

    signal = inp.get("signal")
    if signal == "preauth":
        score += 20
    elif signal:
        score += 10

    if inp.get("pivot"):
        score += 15
    if inp.get("criticality"):
        score += 15

    intel = int(_num(inp.get("intel", 0)))
    if intel:
        score += max(5, min(intel, 25))

    if inp.get("blast_radius") == "high":
        score -= 10
    honeypot = inp.get("honeypot")
    if honeypot == "high":
        score -= 20
    elif honeypot == "medium":
        score -= 10
    if not inp.get("has_shell", True):
        score -= 10

    score = max(0, min(100, score))
    if not inp.get("has_direct_observation", False):
        score = min(score, NO_DIRECT_OBS_CEILING)
    return int(score)
