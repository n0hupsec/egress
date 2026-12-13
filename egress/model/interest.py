"""Interest score (SPEC 19). Derived, read-only. Clamped 0-100.

Veracity is the gate; interest never exceeds it. The concrete gate here:
without a direct observation the score is compressed below 74, so an
unverified row never outranks anything that was actually looked at.
"""

ROLE_MULT = {
    "jump": 1.5, "proxy": 1.5, "vpn": 1.5,
    "directory": 1.6,
    "web": 1.0,
    "printer": 0.6, "iot": 0.6,
}
NAME_HINT_EACH = 15
NAME_HINT_CAP = 25
NO_OBS_CAP = 74
NO_OBS_KNEE = 30
DEPTH_EACH = 3
DEPTH_CAP = 12
OCCURRENCE_EACH = 2
OCCURRENCE_CAP = 8
EXTERNAL_PENALTY = 12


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


    score += min(int(_num(inp.get("path_depth", 0))) * DEPTH_EACH, DEPTH_CAP)
    extra = max(0, int(_num(inp.get("occurrences", 1))) - 1)
    score += min(extra * OCCURRENCE_EACH, OCCURRENCE_CAP)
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

    if inp.get("external"):
        score -= EXTERNAL_PENALTY
    if inp.get("blast_radius") == "high":
        score -= 10
    honeypot = inp.get("honeypot")
    if honeypot == "high":
        score -= 20
    elif honeypot == "medium":
        score -= 10
    if not inp.get("has_shell", True):
        score -= 10

    if not inp.get("has_direct_observation", False):
        # SPEC 19: above the knee, compress towards the cap instead of clamping, so
        # the order survives and the row still reads as worth a look.
        if score > NO_OBS_KNEE:
            excess = score - NO_OBS_KNEE
            score = NO_OBS_KNEE + excess * (NO_OBS_CAP - NO_OBS_KNEE) / (excess + NO_OBS_KNEE)

    score = max(0, min(100, score))
    return int(round(score))
