"""Hardening: ports already known survive the local socket read."""
from types import SimpleNamespace

from egress import app
from egress.collect import reads as reads_mod


class _Machine:
    is_root = True
    open_ports = (22,)


def test_open_ports_are_merged_not_overwritten(monkeypatch):
    sockets = (SimpleNamespace(local_port=80, state="0A"),)
    batch = SimpleNamespace(
        value=lambda name: {"neigh": (), "resolv": None, "sockets": sockets}.get(name)
    )
    monkeypatch.setattr(reads_mod, "run", lambda reads, privileged=True: batch)
    monkeypatch.setattr(reads_mod, "resolve_neighbours", lambda *a, **k: ())
    machine = _Machine()
    app._observe("ignored", machine)
    assert machine.open_ports == (22, 80)
