"""Ticket 22 - real transport over an injected opener, no network."""
import io
import urllib.error

from egress import app
from egress.collect.transport import MAX_BODY, HttpTransport, Response
from egress.state import Machine


class _Response:
    def __init__(self, url, status, headers, body):
        self.url = url
        self.status = status
        self.headers = headers
        self.body = body

    def geturl(self):
        return self.url

    def read(self, size=None):
        chunk = self.body if size is None else self.body[:size]
        self.body = self.body[len(chunk):]
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Opener:
    def __init__(self, result):
        self.result = result
        self.timeouts = []

    def open(self, request, timeout=None):
        self.timeouts.append(timeout)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def test_normal_response_is_returned():
    opener = _Opener(_Response("https://dmz.example/", 200, {"server": "nginx"}, b"hi"))
    response = HttpTransport(opener=opener)("https://dmz.example/")
    assert response.status == 200
    assert response.headers["server"] == "nginx"
    assert response.body == "hi"


def test_final_url_is_the_redirect_target():
    opener = _Opener(_Response("https://other.example/x", 302, {}, b""))
    response = HttpTransport(opener=opener)("https://dmz.example/x")
    assert response.url == "https://other.example/x"


def test_http_error_is_a_response():
    error = urllib.error.HTTPError(
        "https://dmz.example/missing", 404, "Not Found", {}, io.BytesIO(b"gone")
    )
    response = HttpTransport(opener=_Opener(error))("https://dmz.example/missing")
    assert response.status == 404
    assert response.body == "gone"


def test_timeout_is_passed_to_the_opener():
    opener = _Opener(_Response("https://dmz.example/", 200, {}, b""))
    HttpTransport(timeout=3.5, opener=opener)("https://dmz.example/")
    assert opener.timeouts == [3.5]


def test_body_is_capped():
    opener = _Opener(_Response("https://dmz.example/", 200, {}, b"x" * (MAX_BODY + 10)))
    response = HttpTransport(opener=opener)("https://dmz.example/")
    assert len(response.body) == MAX_BODY


def test_real_name_resolves_to_the_http_transport():
    assert isinstance(app.load_transport("real", impersonate="none"), HttpTransport)

def test_real_transport_binds_the_interface():
    assert app.load_transport("real", iface="eth0", impersonate="none").iface == "eth0"

def test_machine_keeps_the_resolved_interface():
    machine = Machine(is_root=True, iface="eth0", has_route=True)
    assert machine.iface == "eth0"


def test_fake_name_still_resolves_to_the_double():
    transport = app.load_transport("fake")
    assert hasattr(transport, "analyze")


def test_response_dataclass_keeps_defaults():
    response = Response("u", 200, {})
    assert response.body == ""

def test_follow_false_returns_the_30x_with_its_location():
    class _ThirtyOne:
        def open(self, request, timeout=None):
            headers = {"Location": "https://dmz.example/"}
            raise urllib.error.HTTPError(
                request.full_url, 301, "Moved", headers, io.BytesIO(b"")
            )

    transport = HttpTransport(opener=_ThirtyOne())
    response = transport("http://dmz.example/", follow=False)
    assert response.status == 301
    assert response.headers.get("Location") == "https://dmz.example/"


def test_the_static_opener_is_not_the_following_one():
    transport = HttpTransport()
    assert transport._opener_static is not transport._opener


def test_real_name_defaults_to_impersonation():
    import pytest

    pytest.importorskip("curl_cffi")
    from egress.collect.impersonate import ImpersonatedTransport

    assert isinstance(app.load_transport("real"), ImpersonatedTransport)
