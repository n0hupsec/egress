"""State guards (SPEC §6) and the affects rule (SPEC §4).

A PROBE action without `affects` is not scheduled (SPEC §4).
"""
from egress.errors import E_NO_REPORT, E_SELECT_EMPTY


def ensure_select_viable(viable, force: bool, detail: str = "") -> None:
    """SELECT with zero viable and no --force => E_SELECT_EMPTY."""
    if not list(viable) and not force:
        raise E_SELECT_EMPTY(
            f"SELECT has zero viable actions and --force is not set{detail}"
        )


def ensure_report(report) -> None:
    """EXIT without a report => E_NO_REPORT."""
    if not report:
        raise E_NO_REPORT("EXIT reached without a report")


def schedule_probes(actions):
    """Only actions declaring a non-empty `affects` are scheduled (SPEC §4)."""
    return [a for a in actions if a.get("affects")]
