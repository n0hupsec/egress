"""F1.1: the impersonated transport leaves the headers to the profile."""
import sys
import types

from egress.collect.impersonate import ImpersonatedTransport


class _FakeResponse:
    url = "http://a.example/vendors"
    status_code = 200
    headers = {"Content-Type": "text/html"}

    def iter_content(self, size=None):
        yield b"a" * 100


class _FakeSession:
    def __init__(self):
        self.kwargs = None

    def get(self, url, **kwargs):
        self.kwargs = kwargs
        return _FakeResponse()


def _fake_curl_cffi(monkeypatch):
    module = types.SimpleNamespace(requests=types.SimpleNamespace(Session=_FakeSession))
    monkeypatch.setitem(sys.modules, "curl_cffi", module)


def test_the_chromium_profile_leaves_the_headers_to_the_profile(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    transport = ImpersonatedTransport(profile="chrome154")
    assert transport._headers() is None
    headers = transport._headers("http://a.example/vendors")
    assert headers == {"Referer": "http://a.example/"}
    assert len(headers) <= 2


def test_no_client_hint_is_resent(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    headers = ImpersonatedTransport(profile="chrome154")._headers("http://a.example/x") or {}
    assert not any(key.lower().startswith("sec-ch-ua") for key in headers)
    assert "User-Agent" not in headers
    assert "Accept-Language" not in headers
    assert "Accept" not in headers
    assert "Accept-Encoding" not in headers
    assert "Connection" not in headers


def test_the_session_gets_no_client_hint(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    transport = ImpersonatedTransport(profile="chrome154")
    transport("http://a.example/vendors")
    headers = transport._session.kwargs["headers"] or {}
    assert not any(key.lower().startswith("sec-ch-ua") for key in headers)
    assert headers.get("Referer") == "http://a.example/"


def test_an_explicit_user_agent_still_wins(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    headers = ImpersonatedTransport(profile="chrome154", user_agent="UA")._headers()
    assert headers["User-Agent"] == "UA"


def test_an_explicit_language_still_wins(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    headers = ImpersonatedTransport(profile="chrome154", language="es-ES,es;q=0.9")._headers()
    assert headers["Accept-Language"] == "es-ES,es;q=0.9"


def test_the_root_url_sends_no_referer(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    assert ImpersonatedTransport(profile="chrome154")._headers("http://a.example/") is None
