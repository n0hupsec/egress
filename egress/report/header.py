"""Report header (SPEC §24 fields, §3 confidence warnings).

build_header returns a plain dict with the fields of 24 plus the client
signature, in a fixed order. The two §3 warnings are computed from the real MAIN and CANDIDATES lists.
The forensic estimate is a packet band against the budget, never a duration.
"""
import subprocess
from datetime import datetime, timezone

FIELDS = (
    "target",
    "ip",
    "profile",
    "noise",
    "client",
    "packets",
    "budget",
    "spent",
    "forensic",
    "blocked",
    "requests_passive",
    "requests_directed",
    "hosts_contacted",
    "footprint",
    "version", "schema", "exposure",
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


FORENSIC_BANDS = (
    (0.05, "<5%"),
    (0.10, "<10%"),
    (0.25, "<25%"),
    (0.50, "<50%"),
    (0.75, "<75%"),
    (1.00, "<100%"),
)


def forensic(packets: int, budget_total: float) -> str:
    """How loud the directed phase was: its packets against the ceiling."""
    packets = int(packets or 0)
    budget_total = float(budget_total or 0)
    if packets <= 0:
        return "none"
    if budget_total <= 0:
        return "no budget declared"
    share = min(packets / budget_total, 1.0)
    for limit, label in FORENSIC_BANDS:
        if share < limit:
            return label
    return "100%"



def _why(machine, main):
    """The most likely cause, from what the run actually did."""
    attempted = (
        int(getattr(machine, "admitted", 0) or 0)
        or int(getattr(machine, "spent", 0) or 0)
        or int(getattr(machine, "packets", 0) or 0)
    )
    if not attempted:
        return "; no packet was sent"
    if main and all(isinstance(item, dict) and item.get("heuristic_only") for item in main):
        return "; no direct observation"
    used = int(getattr(machine, "spent", 0) or 0)
    try:
        total = float(getattr(machine, "budget_total", 0) or 0)
    except (TypeError, ValueError):
        total = 0.0
    if total and used >= total:
        return "; budget exhausted"
    return ""


def _warnings(main: list, candidates: list, machine=None) -> list:
    """Both confidence warnings, independent, in a fixed order, each with its cause."""
    warnings = []
    if candidates and len(main) < SHORT_MAIN_MIN:
        warnings.append(SHORT_MAIN_WARNING)
    total = len(main) + len(candidates)
    if total and len(main) / total < LOW_CONFIDENCE_RATIO:
        share = int(len(main) / total * 100)
        limit = int(LOW_CONFIDENCE_RATIO * 100)
        warnings.append(
            f"{LOW_CONFIDENCE_WARNING}: {len(main)} of {total} in MAIN ({share}% < {limit}%)"
            + _why(machine, main)
        )
    return warnings


def build_header(machine, target, ip, exposure, honeypot, engagement, *,
                 main, candidates, client="") -> dict:
    """The §24 header. main and candidates are the real lists, not labels."""
    main = list(main)
    candidates = list(candidates)
    budget_total = float(getattr(machine, "budget_total", None) or getattr(machine, "budget", 0) or 0)
    if budget_total.is_integer():
        budget_total = int(budget_total)
    packets = int(getattr(machine, "packets", 0) or 0)
    directed = int(getattr(machine, "requests_directed", 0) or 0) + int(
        getattr(machine, "port_packets", 0) or 0
    )
    passive = int(getattr(machine, "requests_passive", 0) or 0)
    hosts = len(getattr(machine, "hosts", ()) or ())
    plural = "" if hosts == 1 else "s"
    return {
        "target": str(target),
        "ip": str(ip),
        "profile": str(getattr(machine, "profile", "")),
        "noise": str(getattr(machine, "noise", "normal")),
        "client": str(client or ""),
        "packets": packets,
        "budget": budget_total,
        "spent": int(getattr(machine, "spent", 0) or 0),
        "forensic": forensic(directed, budget_total),
        "blocked": "yes" if getattr(machine, "blocked", False) else None,
        "requests_passive": passive,
        "requests_directed": directed,
        "hosts_contacted": hosts,
        "footprint": f"{passive} passive, {directed} directed, {hosts} host{plural}",
        "version": _version(), "schema": SCHEMA, "exposure": str(getattr(exposure, "verdict", exposure) or "unknown"),
        "honeypot": getattr(honeypot, "level", honeypot),
        "timestamp": iso_z(machine.clock()),
        "engagement": engagement,
        "warnings": _warnings(main, candidates, machine),
    }


SCHEMA = "egress-report/3.14"


def _git(args):
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, timeout=2, check=True
    ).stdout.strip()


def _version():
    """The tree that produced this report, or the installed build.

    The hash comes first: an installed version number is a constant that does
    not move between commits, so alone it cannot identify the run. A dirty
    tree is marked, because the hash would otherwise name a commit the report
    was not produced from. unknown only when there is neither a repository nor
    an install.
    """
    try:
        head = _git(["rev-parse", "--short", "HEAD"])
        if head:
            return head + ("-dirty" if _git(["status", "--porcelain"]) else "")
    except Exception:  # noqa: BLE001
        pass
    try:
        from importlib.metadata import version

        return version("egress")
    except Exception:  # noqa: BLE001
        return "unknown"
