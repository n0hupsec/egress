"""Ticket 14 - connect probe statuses, budget and UDP gating."""
import pathlib
import socket

from egress.collect.probes import connect as probe
from egress.plan.budget import Budget, load_profile
from egress.plan.ports import PortEntry

OPSEC = pathlib.Path(__file__).resolve().parents[1] / "egress" / "data" / "opsec.yaml"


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

def test_udp_uses_a_datagram_socket(monkeypatch):
    import importlib

    connect_mod = importlib.import_module("egress.collect.probes.connect")
    seen = {}

    class _Sock:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def settimeout(self, value):
            seen["timeout"] = value

        def connect(self, address):
            seen["address"] = address

        def send(self, payload):
            seen["sent"] = payload

        def recv(self, size):
            return b"\x00"

    def fake_socket(family, kind):
        seen["kind"] = kind
        return _Sock()

    monkeypatch.setattr(connect_mod.socket, "socket", fake_socket)
    connect_mod._connect_udp("10.0.0.1", 500, 1.5)
    assert seen["kind"] == connect_mod.socket.SOCK_DGRAM
    assert seen["address"] == ("10.0.0.1", 500)
    assert seen["timeout"] == 1.5


def test_a_silent_udp_port_is_unknown_not_filtered(monkeypatch):
    import importlib

    connect_mod = importlib.import_module("egress.collect.probes.connect")

    class _Sock:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def settimeout(self, value):
            pass

        def connect(self, address):
            pass

        def send(self, payload):
            pass

        def recv(self, size):
            raise connect_mod.socket.timeout()

    monkeypatch.setattr(connect_mod.socket, "socket", lambda *a: _Sock())
    assert connect_mod._status(connect_mod._connect_udp, "h", 500, 1.0, "udp") == "unknown"
