"""Transport hardening: wall-clock deadline, fd hygiene, gzip, interface bind."""
import gzip
import urllib.error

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