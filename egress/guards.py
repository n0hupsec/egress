"""State guards (SPEC §6) and the affects rule (SPEC §4).

A PROBE action without `affects` is not scheduled (SPEC §4).
"""
from egress.errors import (
    E_NO_REPORT,
    E_NO_ROUTE,
    E_NOT_ROOT,
    E_OBSERVE_WINDOW,
    E_SELECT_EMPTY,
)


def ensure_runtime(is_root: bool, iface, has_route: bool) -> None:
    """INIT guard (SPEC §5): root required, interface and route verified."""
    if not is_root:
        raise E_NOT_ROOT("root is required on the auditor machine")
    if not iface or not has_route:
        raise E_NO_ROUTE("SO_BINDTODEVICE interface/route verification failed")


def ensure_observe_window(window_open: bool) -> None:
    """PROBE before the observe-window guard => E_OBSERVE_WINDOW."""
    if not window_open:
        raise E_OBSERVE_WINDOW("PROBE entered before the OBSERVE_HOST window")


def ensure_select_viable(viable, force: bool) -> None:
    """SELECT with zero viable and no --force => E_SELECT_EMPTY."""
    if not list(viable) and not force:
        raise E_SELECT_EMPTY("SELECT has zero viable actions and --force is not set")


def ensure_report(report) -> None:
    """EXIT without a report => E_NO_REPORT."""
    if not report:
        raise E_NO_REPORT("EXIT reached without a report")


def schedule_probes(actions):
    """Only actions declaring a non-empty `affects` are scheduled (SPEC §4)."""
    return [a for a in actions if a.get("affects")]
