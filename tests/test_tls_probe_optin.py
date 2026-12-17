"""F2.1: the TLS probe is opt-in; one handshake per host by default."""
import sys
import types

import pytest

from egress import app, cli
from egress.collect import impersonate
from egress.collect.impersonate import ImpersonatedTransport


class _FakeResponse:
    url = "https://a.example/"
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


def test_tls_probe_is_off_by_default(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    assert ImpersonatedTransport(profile="chrome154").tls_probe is False


def test_tls_probe_can_be_enabled(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    assert ImpersonatedTransport(profile="chrome154", tls_probe=True).tls_probe is True


def test_no_probe_is_made_by_default(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    monkeypatch.setattr(impersonate, "probe_tls", lambda *a, **k: pytest.fail("probed"))
    transport = ImpersonatedTransport(profile="chrome154")
    transport("https://a.example/")
    assert transport.probes == 0
    assert transport.probes_for("a.example") == 0


def test_the_probe_runs_when_enabled(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    calls = []
    monkeypatch.setattr(
        impersonate, "probe_tls",
        lambda url, timeout=10.0: calls.append(url) or ("a.example",),
    )
    transport = ImpersonatedTransport(profile="chrome154", tls_probe=True)
    transport("https://a.example/")
    assert calls == ["https://a.example/"]
    assert transport.probes == 1
    assert transport.probes_for("a.example") == 1


def test_the_note_names_the_disabled_probe(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    transport = ImpersonatedTransport(profile="chrome154")
    assert "TLS probe disabled" in transport.tls_note


def test_the_note_is_absent_when_enabled(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    transport = ImpersonatedTransport(profile="chrome154", tls_probe=True)
    assert "TLS probe disabled" not in transport.tls_note


def test_load_transport_passes_tls_probe(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    transport = app.load_transport("real", tls_probe=True)
    assert transport.tls_probe is True


def test_load_transport_defaults_to_no_probe(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    transport = app.load_transport("real")
    assert transport.tls_probe is False


def test_the_cli_accepts_tls_probe():
    parser = cli._parser()
    args = parser.parse_args(["https://dmz.example/", "--tls-probe"])
    assert args.tls_probe is True


def test_the_cli_defaults_to_no_probe():
    parser = cli._parser()
    args = parser.parse_args(["https://dmz.example/"])
    assert args.tls_probe is False


def test_the_cli_passes_tls_probe_to_load_transport(monkeypatch):
    seen = {}

    def fake_load(name, **kwargs):
        seen.update(kwargs)
        raise SystemExit(0)

    monkeypatch.setattr(app, "load_transport", fake_load)
    with pytest.raises(SystemExit):
        cli.main(["https://dmz.example/", "--tls-probe"])
    assert seen.get("tls_probe") is True
