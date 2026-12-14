"""Transport hardening: wall-clock deadline, fd hygiene, gzip, interface bind."""
import gzip
import http.client
import socket
import ssl
import urllib.error
import urllib.request

import pytest

from egress.collect import transport as transport_mod

from egress.collect.transport import HttpTransport


class _Opener:
    def __init__(self, result):
        self._result = result

    def open(self, request, timeout=None):
        if isinstance(self._result, Exception):
            raise self._result
        return self._result


class _Response:
    def __init__(self, clock, step, chunks):
        self._clock = clock
        self._step = step
        self._chunks = list(chunks)
        self.status = 200
        self.headers = {}

    def read(self, size):
        self._clock[0] += self._step
        return self._chunks.pop(0) if self._chunks else b""

    def geturl(self):
        return "http://x/"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Error(urllib.error.HTTPError):
    def __init__(self):
        super().__init__("http://x/", 404, "not found", {}, None)
        self._body = [b"missing"]
        self.closed = False

    def read(self, size=-1):
        return self._body.pop(0) if self._body else b""

    read1 = read

    def close(self):
        self.closed = True


def _transport(clock, step, chunks, timeout=10.0):
    response = _Response(clock, step, chunks)
    return HttpTransport(
        timeout=timeout, opener=_Opener(response), clock=lambda: clock[0]
    ), response


def test_deadline_bounds_a_dribbling_body():
    clock = [0.0]
    transport, _ = _transport(clock, 9.0, [b"a"] * 50)
    out = transport("http://x/")
    assert len(out.body) < 50


def test_error_body_is_closed():
    error = _Error()
    transport = HttpTransport(opener=_Opener(error))
    out = transport("http://x/")
    assert out.body == "missing"
    assert error.closed is True


def test_gzip_body_is_decompressed():
    clock = [0.0]
    transport, response = _transport(clock, 0.0, [gzip.compress(b"hello")])
    response.headers = {"Content-Encoding": "gzip"}
    assert transport("http://x/").body == "hello"


def test_identity_body_is_untouched():
    clock = [0.0]
    transport, _ = _transport(clock, 0.0, [b"plain"])
    assert transport("http://x/").body == "plain"


def test_iface_installs_a_binding_handler():
    transport = HttpTransport(iface="eth0")
    assert transport.iface == "eth0"
    assert [handler for handler in transport._opener.handlers if hasattr(handler, "_conn")]
class _Drip:
    """One byte per read1, pushing the clock past the timeout each time."""

    def __init__(self, clock, step):
        self._clock = clock
        self._step = step
        self.status = 200
        self.headers = {}

    def read1(self, size):
        self._clock[0] += self._step
        return b"a"

    def geturl(self):
        return "http://x/"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_deadline_bites_inside_a_single_chunk():
    clock = [0.0]
    transport = HttpTransport(
        timeout=10.0, opener=_Opener(_Drip(clock, 9.0)), clock=lambda: clock[0]
    )
    out = transport("http://x/")
    assert out.truncated is True
    assert len(out.body) == 2


def test_complete_body_is_not_flagged():
    clock = [0.0]
    transport, _ = _transport(clock, 0.0, [b"abc"])
    out = transport("http://x/")
    assert out.truncated is False


def test_redirect_handler_caps_every_code():
    handler = transport_mod._CappedRedirect
    base = urllib.request.HTTPRedirectHandler
    assert handler.http_error_302 is not base.http_error_302
    for code in ("301", "303", "307", "308"):
        assert getattr(handler, f"http_error_{code}") is handler.http_error_302


def test_bad_status_line_is_a_transport_error():
    transport = HttpTransport(opener=_Opener(http.client.BadStatusLine("x")))
    with pytest.raises(transport_mod.TransportError):
        transport("http://x/")


def test_https_tunnels_through_a_proxy(monkeypatch):
    calls = []

    class _Sock:
        def settimeout(self, value):
            pass

        def connect(self, address):
            calls.append(address)

    class _Context:
        verify_mode = ssl.CERT_NONE
        check_hostname = False
        def wrap_socket(self, sock, server_hostname=None):
            calls.append(("tls", server_hostname))
            return sock

    monkeypatch.setattr(transport_mod, "_open_socket", lambda *a: _Sock())
    conn = transport_mod._BoundHTTPS("proxy.example", 443, context=_Context())
    conn._tunnel_host = "dmz.example"
    conn._tunnel = lambda: calls.append("tunnel")
    conn.connect()
    assert "tunnel" in calls
    assert ("tls", "proxy.example") in calls


def test_ipv6_literals_use_the_right_family(monkeypatch):
    seen = {}

    class _Sock:
        def setsockopt(self, *args):
            pass

        def settimeout(self, value):
            pass

        def connect(self, address):
            seen["address"] = address

        def close(self):
            pass

    def fake_socket(family, socktype, proto):
        seen["family"] = family
        return _Sock()

    monkeypatch.setattr(transport_mod.socket, "socket", fake_socket)
    transport_mod._open_socket("::1", 80, 1.0, None)
    assert seen["family"] == socket.AF_INET6


def test_overflow_closes_the_socket(monkeypatch):
    closed = []

    class _Sock:
        def setsockopt(self, *args):
            pass

        def settimeout(self, value):
            pass

        def connect(self, address):
            raise OverflowError("port too large")

        def close(self):
            closed.append(True)

    monkeypatch.setattr(transport_mod.socket, "socket", lambda *a: _Sock())
    with pytest.raises(OverflowError):
        transport_mod._open_socket("127.0.0.1", 80, 1.0, None)
    assert closed == [True]


@pytest.mark.parametrize("value", [None, 0, -1])
def test_bad_timeout_is_rejected(value):
    with pytest.raises(ValueError):
        HttpTransport(timeout=value)
