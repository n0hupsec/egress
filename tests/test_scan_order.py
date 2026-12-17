"""NDR tell: the port scan order is randomized, not gates-first."""
from types import SimpleNamespace

from egress import app
from egress.plan import ports

GATES = {22, 3389, 5985, 445, 21, 2049}


def _machine():
    return SimpleNamespace(
        clock=lambda: 0.0,
        confirm=True,
        profile="onprem_ngfw",
        scan_timeout=0.1,
        scan_rate=1000.0,
        jitter=(0.0, 0.0),
        blocked=False,
        open_ports=(),
        port_packets=0,
        spent=0,
        admitted=0,
    )


def _capture(monkeypatch):
    seen = {}

    def fake_scan(entries, host, budget, **kwargs):
        seen["ports"] = [entry.port for entry in entries]
        return (), ()

    monkeypatch.setattr(app.probe_connect, "scan", fake_scan)
    return seen


def test_the_scan_order_is_not_the_file_order(monkeypatch):
    seen = _capture(monkeypatch)
    file_order = list(ports.load_roles(app._data("ports_by_role.yaml")).get("dmz", ()))
    app._scan_ports(_machine(), "10.0.0.1", [], SimpleNamespace(level="low"))
    assert seen["ports"] != file_order
    assert set(seen["ports"]) == set(file_order)


def test_the_scan_order_is_not_gates_first(monkeypatch):
    seen = _capture(monkeypatch)
    app._scan_ports(_machine(), "10.0.0.1", [], SimpleNamespace(level="low"))
    assert set(seen["ports"][:6]) != GATES


def test_two_scans_differ(monkeypatch):
    seen = _capture(monkeypatch)
    app._scan_ports(_machine(), "10.0.0.1", [], SimpleNamespace(level="low"))
    first = list(seen["ports"])
    app._scan_ports(_machine(), "10.0.0.1", [], SimpleNamespace(level="low"))
    second = list(seen["ports"])
    assert first != second
