"""Hypothesis object validation (SPEC §16 rejections, §17 reasoning rejections)."""

from egress.model.hypothesis import KINDS

MANDATORY = ("refuted_by", "safe_check", "command", "evidence")

NEEDS_ENV = frozenset(
    {"lab_linux", "lab_windows", "direct", "needs_tunnel", "needs_creds"}
)
STATUS = frozenset(
    {"proposed", "accepted", "testing", "confirmed", "refuted", "moot"}
)


class ValidationError(Exception):
    def __init__(self, field: str, message: str):
        super().__init__(f"{field}: {message}")
        self.field = field


def _blank(value) -> bool:
    if isinstance(value, str):
        return not value.strip()
    return value is None or (isinstance(value, (list, dict)) and len(value) == 0)


def validate_hypothesis(h: dict) -> None:
    for name in MANDATORY:
        if _blank(h.get(name)):
            raise ValidationError(name, "missing or empty")
    if not isinstance(h["evidence"], list):
        raise ValidationError("evidence", "must be a list with >=1 entry")
    for e in h["evidence"]:
        if isinstance(e, dict) and "kind" in e and e["kind"] not in KINDS:
            raise ValidationError("evidence", f"kind {e['kind']!r} is not a valid Kind")

    if "needs_env" in h and h["needs_env"] not in NEEDS_ENV:
        raise ValidationError("needs_env", f"must be one of {sorted(NEEDS_ENV)}")
    if "status" in h and h["status"] not in STATUS:
        raise ValidationError("status", f"must be one of {sorted(STATUS)}")

    r = h.get("razonamiento")
    if r is None:
        return
    for entry in r.get("observed") or []:
        if not isinstance(entry, dict) or entry.get("kind") != "fact":
            raise ValidationError("razonamiento.observed", "entries must be kind 'fact'")
    if r.get("inference") and _blank(r.get("bridging_assumption")):
        raise ValidationError(
            "razonamiento.bridging_assumption", "inference requires a bridging assumption"
        )
