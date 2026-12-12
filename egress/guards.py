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


def _parse_proc_route():
    """Return (default_iface, has_default) from /proc/net/route.

    (None, None) when /proc/net/route is unavailable (non-Linux), so callers fall
    back. (iface, True) when a default (destination 00000000) line exists;
    (None, False) when the table has no default.
    """
    try:
        with open("/proc/net/route", encoding="ascii") as f:
            rows = f.read().splitlines()
    except OSError:
        return (None, None)
    for row in rows[1:]:
        cols = row.split()
        if len(cols) >= 2 and cols[1] == "00000000":
            return (cols[0], True)
    return (None, False)


def _iface_from_parsed(default_iface, if_names):
    """The usable interface: the default-route iface if it is not 'lo'; else the
    first non-'lo' interface; else None.

    Rejecting a default route that points at 'lo' is deliberate: a loopback-only
    host has no DMZ to resolve, so it must fail the INIT guard rather than appear
    usable.
    """
    if default_iface and default_iface != "lo":
        return default_iface
    if default_iface == "lo":
        return None
    for name in if_names:  # default_iface is None (unknown): first non-lo
        if name != "lo":
            return name
    return None


def _if_names():
    try:
        return [name for _, name in socket.if_nameindex()]
    except OSError:
        return []


def _real_iface():
    default_iface, _ = _parse_proc_route()
    return _iface_from_parsed(default_iface, _if_names())


def _real_default_route() -> bool:
    _, has = _parse_proc_route()
    if has is not None:
        return has
    # Fallback when /proc is absent: a UDP connect emits NO traffic; it only
    # succeeds if a route to the destination exists (SPEC-faithful, read-only).
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("192.0.2.1", 9))  # TEST-NET-1; existence of a route only
            return True
        finally:
            s.close()
    except OSError:
        return False


def ensure_runtime(is_root=None, iface=None, has_route=None):
    """INIT guard (SPEC §5): root required, interface and default route verified.

    Parameters are kept for testing; a None parameter is resolved from reality
    (os.geteuid, /proc/net/route, socket.if_nameindex). A loopback-only host
    resolves iface to None and is rejected with E_NO_ROUTE. Error messages carry
    the resolved evidence.
    """
    if is_root is None:
        is_root = _real_root()
    if not is_root:
        raise E_NOT_ROOT("root is required on the auditor machine (euid != 0)")

    if iface is None:
        iface = _real_iface()
    if not iface:
        raise E_NO_ROUTE(f"no usable non-loopback interface (iface={iface!r})")

    if has_route is None:
        has_route = _real_default_route()
    if not has_route:
        raise E_NO_ROUTE(f"no default route (iface={iface!r}, has_route={has_route!r})")
    return iface


def ensure_observe_window(window_open: bool) -> None:
    """PROBE before the observe-window guard => E_OBSERVE_WINDOW."""
    if not window_open:
        raise E_OBSERVE_WINDOW("PROBE entered before the OBSERVE_HOST window")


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
