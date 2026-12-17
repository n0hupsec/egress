"""F1.6: --language reaches the transport and the header."""
import sys
import types

import pytest

from egress import app, cli
from egress.collect import identity
from egress.collect import transport as transport_mod
from egress.collect.transport import HttpTransport


class _FakeResponse:
    url = "http://a.example/"
    status_code = 200
    headers = {"Content-Type": "text/html"}

    def iter_content(self, size=None):
        yield b"a" * 10


class _FakeSession:
    def __init__(self):
        self.kwargs = None

    def get(self, url, **kwargs):
        self.kwargs = kwargs
        return _FakeResponse()


def _fake_curl_cffi(monkeypatch):
    module = types.SimpleNamespace(requests=types.SimpleNamespace(Session=_FakeSession))
    monkeypatch.setitem(sys.modules, "curl_cffi", module)


def test_load_transport_passes_language_to_the_stdlib_client():
    transport = app.load_transport("real", language="es-ES,es;q=0.9", impersonate="none")
    assert isinstance(transport, HttpTransport)
    assert transport.language == "es-ES,es;q=0.9"


def test_the_stdlib_header_reflects_the_language():
    transport = app.load_transport("real", language="es-ES,es;q=0.9", impersonate="none")
    headers = transport_mod._headers(
        transport.user_agent, "", transport.browser, transport.language, "",
        dest="document", same_origin=False,
    )
    assert headers["Accept-Language"] == "es-ES,es;q=0.9"


def test_without_the_flag_the_default_language_is_used():
    transport = app.load_transport("real", impersonate="none")
    headers = transport_mod._headers(
        transport.user_agent, "", transport.browser, transport.language, "",
        dest="document", same_origin=False,
    )
    assert headers["Accept-Language"] == identity.LANGUAGE


def test_load_transport_passes_language_to_the_impersonated_client(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    transport = app.load_transport("real", language="es-ES,es;q=0.9")
    assert transport._language_explicit is True
    assert transport._headers()["Accept-Language"] == "es-ES,es;q=0.9"


def test_without_the_flag_the_profile_decides(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    transport = app.load_transport("real")
    assert transport._language_explicit is False
    assert transport._headers() is None


def test_the_cli_accepts_language():
    parser = cli._parser()
    args = parser.parse_args(["https://dmz.example/", "--language", "es-ES,es;q=0.9"])
    assert args.language == "es-ES,es;q=0.9"


def test_the_cli_default_language_is_empty():
    parser = cli._parser()
    args = parser.parse_args(["https://dmz.example/"])
    assert args.language == ""


def test_the_cli_passes_language_to_load_transport(monkeypatch):
    seen = {}

    def fake_load(name, **kwargs):
        seen.update(kwargs)
        raise SystemExit(0)

    monkeypatch.setattr(app, "load_transport", fake_load)
    with pytest.raises(SystemExit):
        cli.main(["https://dmz.example/", "--language", "es-ES,es;q=0.9"])
    assert seen.get("language") == "es-ES,es;q=0.9"
