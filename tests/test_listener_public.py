"""F7: the listener separates bind from public, degrades on privilege, and stops."""
import pytest

from egress import app, cli
from egress.collect import listener as listener_mod


def test_public_host_is_what_goes_in_the_url():
    l = listener_mod.Listener("0.0.0.0", 0, "203.0.113.7")
    try:
        assert l.url("t").startswith("http://203.0.113.7:")
    finally:
        l.stop()


def test_without_public_the_bind_is_used():
    l = listener_mod.Listener("127.0.0.1", 0)
    try:
        assert l.url("t").startswith("http://127.0.0.1:")
    finally:
        l.stop()


def test_localhost_still_binds_loopback():
    l = listener_mod.Listener("localhost", 0)
    try:
        assert l.url("t").startswith("http://localhost:")
    finally:
        l.stop()


def test_the_cli_accepts_listen_public():
    parser = cli._parser()
    args = parser.parse_args([
        "https://dmz.example/",
        "--listen", "0.0.0.0:8080",
        "--listen-public", "203.0.113.7",
    ])
    assert args.listen_public == "203.0.113.7"


def test_a_privileged_port_degrades_instead_of_crashing(monkeypatch):
    def boom(address, handler):
        raise PermissionError("denied")

    monkeypatch.setattr(listener_mod.http.server, "ThreadingHTTPServer", boom)
    l = listener_mod.Listener("0.0.0.0", 443)
    assert l.note
    assert "443" in l.note
    assert l.port == 0
    l.start()
    l.stop()


def test_the_listener_is_stopped_even_on_error(monkeypatch):
    stopped = []

    class FakeListener:
        note = ""

        def start(self):
            return self

        def stop(self):
            stopped.append(1)

    monkeypatch.setattr(listener_mod, "Listener", lambda *a, **k: FakeListener())

    def boom(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(app, "load_transport", boom)
    code = cli.main(["https://dmz.example/", "--listen", "0.0.0.0:8080"])
    assert code == 1
    assert stopped == [1]
