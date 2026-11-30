"""Fix 3 [06] — _parse_proc_route and _real_iface composition. python -m pytest"""
import builtins
import io

import pytest

from egress import guards

# Capture the real resolver at import time, before the conftest autouse fixture
# replaces guards._real_iface; it looks up _parse_proc_route/_if_names as module
# globals, so monkeypatching those still takes effect.
REAL_IFACE = guards._real_iface


def _fake_open(content=None, raise_oserror=False):
    real_open = builtins.open

    def fake(path, *a, **k):
        if str(path) == "/proc/net/route":
            if raise_oserror:
                raise OSError("no /proc here")
            return io.StringIO(content)
        return real_open(path, *a, **k)

    return fake


def test_parse_proc_route_default_line(monkeypatch):
    monkeypatch.setattr(
        builtins, "open",
        _fake_open("Iface\tDestination\tGateway\neth0\t00000000\t0102A8C0\n"),
    )
    assert guards._parse_proc_route() == ("eth0", True)


def test_parse_proc_route_no_default(monkeypatch):
    monkeypatch.setattr(
        builtins, "open",
        _fake_open("Iface\tDestination\tGateway\neth0\t0002A8C0\t00000000\n"),
    )
    assert guards._parse_proc_route() == (None, False)


def test_parse_proc_route_oserror(monkeypatch):
    monkeypatch.setattr(builtins, "open", _fake_open(raise_oserror=True))
    assert guards._parse_proc_route() == (None, None)


# composition: _real_iface uses _parse_proc_route + _if_names
def test_real_iface_takes_default_route_iface(monkeypatch):
    monkeypatch.setattr(guards, "_parse_proc_route", lambda: ("eth0", True))
    monkeypatch.setattr(guards, "_if_names", lambda: ["lo", "eth0"])
    assert REAL_IFACE() == "eth0"


def test_real_iface_rejects_loopback_default(monkeypatch):
    monkeypatch.setattr(guards, "_parse_proc_route", lambda: ("lo", True))
    monkeypatch.setattr(guards, "_if_names", lambda: ["lo", "eth0"])
    assert REAL_IFACE() is None
