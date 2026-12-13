"""Report header (SPEC §24 fields, §3 confidence warnings).

build_header returns a plain dict with the thirteen fields of §24 in a fixed
order. The two §3 warnings are computed from the real MAIN and CANDIDATES lists.
The forensic estimate is a packet band against the budget, never a duration.
"""
from datetime import datetime, timezone

FIELDS = (
    "target",
    "ip",
    "profile",
    "budget_used",
    "budget_total",
    "packets",
    "forensic",
    "topology",
    "branches",
    "honeypot",
    "timestamp",
    "engagement",
    "warnings",
)

SHORT_MAIN_MIN = 3
LOW_CONFIDENCE_RATIO = 0.3
SHORT_MAIN_WARNING = "main list thin, review candidates"
LOW_CONFIDENCE_WARNING = "low-confidence run"


def iso_z(stamp: float) -> str:
    """Epoch seconds to the ISO Z stamp the report carries."""
    moment = datetime.fromtimestamp(float(stamp), timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def forensic(packets: int, budget_total: float) -> str:
    """Packet band against the budget: never a duration."""
    packets = int(packets or 0)
    budget_total = float(budget_total or 0)
    if budget_total <= 0:
        return ">=10%" if packets else "<5%"
    ratio = packets / budget_total
    if ratio < 0.05:
        return "<5%"
    if ratio < 0.10:
        return "<10%"
    return ">=10%"


def _branches(topology) -> list:
    return list(getattr(topology, "branches", ()) or ())


def _warnings(main: list, candidates: list) -> list:
    """Both §3 warnings, independent, in a fixed order."""
    warnings = []
    if candidates and len(main) < SHORT_MAIN_MIN:
        warnings.append(SHORT_MAIN_WARNING)
    total = len(main) + len(candidates)
    if total and len(main) / total < LOW_CONFIDENCE_RATIO:
        warnings.append(LOW_CONFIDENCE_WARNING)
    return warnings


def build_header(machine, target, ip, topology, honeypot, engagement, *,
                 main, candidates, degraded=()) -> dict:
    """The §24 header. main and candidates are the real lists, not labels."""
    main = list(main)
    candidates = list(candidates)
    budget_total = float(getattr(machine, "budget_total", None) or getattr(machine, "budget", 0) or 0)
    if budget_total.is_integer():
        budget_total = int(budget_total)
    packets = int(getattr(machine, "packets", 0) or 0)
    spent = int(getattr(machine, "spent", 0) or 0)
    admitted = getattr(machine, "admitted", None)
    return {
        "target": str(target),
        "ip": str(ip),
        "profile": str(getattr(machine, "profile", "")),
        "budget_used": spent if admitted is None else int(admitted),
        "budget_total": budget_total,
        "packets": packets,
        "forensic": forensic(packets, budget_total),
        "topology": getattr(topology, "klass", topology),
        "branches": _branches(topology),
        "honeypot": getattr(honeypot, "level", honeypot),
        "timestamp": iso_z(machine.clock()),
        "engagement": engagement,
        "warnings": _warnings(main, candidates)
        + [f"degraded: {item}" for item in degraded],
    }
