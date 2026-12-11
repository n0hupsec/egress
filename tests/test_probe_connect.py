"""Ticket 14 - connect probe statuses, budget and UDP gating."""
import pathlib
import socket

from egress.collect.probes import connect as probe
from egress.plan.budget import Budget, load_profile
from egress.plan.ports import PortEntry

OPSEC = pathlib.Path(__file__).resolve().parents[1] / "data" / "opsec.yaml"


def _budget(**overrides):
    return Budget(load_profile(OPSEC, "cloud"), **overrides)


def _entries(*values):
    return [PortEntry(port=value, cost=1, klass="web", proto="tcp") for value in values]


def _clock():
    return iter(range(0, 10000, 30)).__next__


def _open(host, port, timeout):
    return None


def _closed(host, port, timeout):
    raise ConnectionRefusedError


def _timeout(host, port, timeout):
    raise socket.timeout


def test_open_when_the_connection_establishes():
    results, observations = probe.scan(_entries(80), "h", _budget(), connect=_open)
    assert results[0].status == "open"
    assert observations[0]["executed"] is True


def test_closed_when_it_refuses():
    results, observations = probe.scan(_entries(80), "h", _budget(), connect=_closed)
    assert results[0].status == "closed"
    assert observations == ()


def test_filtered_when_it_times_out():
    results, _ = probe.scan(_entries(80), "h", _budget(), connect=_timeout)
    assert results[0].status == "filtered"


def test_order_is_preserved():
    results, _ = probe.scan(_entries(1, 2, 3), "h", _budget(), clock=_clock(), connect=_closed)
    assert [result.port for result in results] == [1, 2, 3]


def test_budget_only_counts_emitted_ports():
    budget = _budget()
    probe.scan(_entries(1, 2, 3), "h", budget, clock=_clock(), connect=_closed)
    assert budget.used == 3


def test_exhausted_budget_marks_the_rest_skipped():
    budget = _budget(hard_cap=2)
    results, _ = probe.scan(_entries(1, 2, 3), "h", budget, clock=_clock(), connect=_closed)
    assert [result.status for result in results] == ["closed", "closed", "skipped"]
    assert budget.used == 2


def test_udp_is_skipped_without_confirm():
    entries = [PortEntry(port=161, cost=1, klass="udp", proto="udp")]
    results, _ = probe.scan(entries, "h", _budget(), connect=_open)
    assert results[0].status == "skipped"


def test_udp_is_probed_with_confirm():
    entries = [PortEntry(port=161, cost=1, klass="udp", proto="udp")]
    results, _ = probe.scan(entries, "h", _budget(), connect=_open, confirm=True)
    assert results[0].status == "open"


def test_timeout_is_passed_through():
    seen = {}

    def connect(host, port, timeout):
        seen["timeout"] = timeout

    probe.scan(_entries(80), "h", _budget(), connect=connect, timeout=7.5)
    assert seen["timeout"] == 7.5