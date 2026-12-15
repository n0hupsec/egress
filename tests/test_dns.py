"""Ticket 13 - host resolution with an injected resolver."""
import pytest

from egress.collect.dns import resolve_host


def test_resolver_is_called_once_and_returns_the_ipv4():
    calls = []

    def resolver(host, port):
        calls.append(host)
        return [(2, 1, 6, "", ("203.0.113.9", 0))]

    assert resolve_host("https://dmz.example/x", resolver) == "203.0.113.9"
    assert calls == ["dmz.example"]


def test_ipv6_only_answer_is_returned():
    def resolver(host, port):
        return [(10, 1, 6, "", ("2001:db8::1", 0, 0, 0))]

    assert resolve_host("https://dmz.example", resolver) == "2001:db8::1"


def test_empty_answer_raises():
    with pytest.raises(ValueError):
        resolve_host("https://dmz.example", lambda host, port: [])


def test_missing_host_raises():
    with pytest.raises(ValueError):
        resolve_host("dmz.example", lambda host, port: [])
