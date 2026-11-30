"""State guards (SPEC §6) and the affects rule (SPEC §4).

A PROBE action without `affects` is not scheduled (SPEC §4).
"""
import os
import socket

from egress.errors import (
    E_NO_REPORT,
    E_NO_ROUTE,
    E_NOT_ROOT,
    E_OBSERVE_WINDOW,
    E_SELECT_EMPTY,
)


def _real_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return geteuid() == 0 if geteuid is not None else False


def _real_default_route() -> bool:
    # UDP connect sets no traffic; it only succeeds if a route to the dest exists.
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("192.0.2.1", 9))  # TEST-NET-1, read-only route check
            return True
        finally:
            s.close()
    except OSError:
        return False


def ensure_runtime(is_root=None, iface=None, has_route=None) -> None:
    """INIT guard (SPEC §5): root required, interface and route verified.

    Parameters are kept for testing. When a parameter is None it is resolved from
    reality: root via os.geteuid()==0, iface via socket.if_nameindex(), and the
    default route via _real_default_route().
    """
    if is_root is None:
        is_root = _real_root()
    if not is_root:
        raise E_NOT_ROOT("root is required on the auditor machine")

    if iface is None:
        names = [name for _, name in socket.if_nameindex()]
        iface = names[0] if names else None
    if not iface:
        raise E_NO_ROUTE("no usable interface (socket.if_nameindex is empty)")

    if has_route is None:
        has_route = _real_default_route()
    if not has_route:
        raise E_NO_ROUTE("no default route")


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
