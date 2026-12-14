"""The runtime guard is covered here even though conftest stubs reality."""

import pytest

import egress.guards as guards


def test_without_root_the_runtime_guard_refuses():
    with pytest.raises(Exception) as raised:
        guards.ensure_runtime(is_root=False, iface="eth0", has_route=True)
    assert "root" in str(raised.value).lower()


def test_without_a_default_route_the_runtime_guard_refuses():
    with pytest.raises(Exception) as raised:
        guards.ensure_runtime(is_root=True, iface="eth0", has_route=False)
    assert "route" in str(raised.value).lower()
