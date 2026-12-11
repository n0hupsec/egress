"""TCP connect probe with an injected connector (SPEC 13, 15; ticket 14)."""
import socket
from dataclasses import dataclass

STATUSES = ("open", "closed", "filtered", "skipped")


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


def _status(connect, host, port, timeout):
    try:
        connect(host, port, timeout)
    except (socket.timeout, TimeoutError):
        return "filtered"
    except OSError:
        return "closed"
    return "open"


def scan(entries, host, budget, clock=None, connect=None, timeout=2.0, confirm=False,
         role="unknown"):
    clock = clock or (lambda: 0)
    connect = connect or _connect
    results = []
    observations = []
    for entry in entries:
        if entry.proto == "udp" and not confirm:
            results.append(ProbeResult(entry.port, entry.proto, "skipped", 0, False))
            continue
        admitted, _ = budget.admit(clock(), role)
        if not admitted:
            results.append(ProbeResult(entry.port, entry.proto, "skipped", 0, False))
            continue
        status = _status(connect, host, entry.port, timeout)
        if status in ("closed", "filtered"):
            budget.record_negative(clock())
        executed = status == "open"
        results.append(ProbeResult(entry.port, entry.proto, status, entry.cost, executed))
        if executed:
            observations.append({"port": entry.port, "proto": entry.proto, "executed": True})
    return tuple(results), tuple(observations)