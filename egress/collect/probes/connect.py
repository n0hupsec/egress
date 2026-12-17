"""TCP connect probe with an injected connector (SPEC 13, 15; ticket 14)."""
import errno
import socket
from dataclasses import dataclass

_UNREACHABLE = frozenset({errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EHOSTDOWN})


@dataclass(frozen=True)
class ProbeResult:
    port: int
    proto: str
    status: str
    cost: int
    executed: bool


def _connect(host, port, timeout):
    with socket.create_connection((host, port), timeout=timeout):
        pass


def _connect_udp(host, port, timeout):
    """A datagram socket: connect() proves nothing, only an ICMP refusal does."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.send(b"")
        sock.recv(1)

def _status(connect, host, port, timeout, proto="tcp"):
    try:
        connect(host, port, timeout)
    except (socket.timeout, TimeoutError):
        return "unknown" if proto == "udp" else "filtered"
    except OSError as exc:
        return "filtered" if exc.errno in _UNREACHABLE else "closed"
    return "open"


def status(host, port, timeout, proto="tcp", connect=None):
    """One probe, three states: open, closed or filtered. Never a guess."""
    connector = connect or (_connect_udp if proto == "udp" else _connect)
    return _status(connector, host, port, timeout, proto)


def _admit(budget, now, role, burst):
    """Admit with the burst flag when the budget takes it; doubles may not."""
    try:
        return budget.admit(now, role, burst=burst)
    except TypeError:
        return budget.admit(now, role)


def scan(entries, host, budget, clock=None, connect=None, timeout=2.0, confirm=False,
         role="unknown", burst=True, pace=None):
    clock = clock or (lambda: 0)
    injected = connect
    results = []
    observations = []
    for entry in entries:
        if entry.proto == "udp" and not confirm:
            results.append(ProbeResult(entry.port, entry.proto, "skipped", 0, False))
            continue
        if pace is not None:
            pace()
        admitted, _ = _admit(budget, clock(), role, burst)
        if not admitted:
            results.append(ProbeResult(entry.port, entry.proto, "skipped", 0, False))
            continue
        connector = injected or (_connect_udp if entry.proto == "udp" else _connect)
        status = _status(connector, host, entry.port, timeout, entry.proto)
        if status in ("closed", "filtered"):
            budget.record_negative(clock())
        executed = status == "open"
        results.append(ProbeResult(entry.port, entry.proto, status, entry.cost, executed))
        if executed:
            observations.append({"port": entry.port, "proto": entry.proto, "executed": True})
    return tuple(results), tuple(observations)
