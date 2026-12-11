"""Shared fixtures. The autouse runtime stub makes the suite OS-independent:
ensure_runtime's reality resolvers are forced to a healthy host. Reality tests
override these per test."""
import pytest

import egress.guards as guards


@pytest.fixture(autouse=True)
def _stub_runtime(monkeypatch):
    monkeypatch.setattr(guards, "_real_root", lambda: True)
    monkeypatch.setattr(guards, "_real_iface", lambda: "eth0")
    monkeypatch.setattr(guards, "_real_default_route", lambda: True)
