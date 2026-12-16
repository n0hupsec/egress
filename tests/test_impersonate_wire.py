"""Tests for the impersonated transport: overrides, cap and TLS probe."""
import sys
import types

import pytest

from egress.collect import impersonate
from egress.collect.impersonate import ImpersonatedTransport, probe_tls


class _FakeResponse:
    url = "http://x.example/"
    status_code = 200
    headers = {"Content-Type": "text/html"}

    def iter_content(self, size=None):
        yield b"a" * 100
        yield b"b" * 100


class _FakeSession:
    def __init__(self):
        self.kwargs = None

    def get(self, url, **kwargs):
        self.kwargs = kwargs
        return _FakeResponse()


def _fake_curl_cffi(monkeypatch):
    module = types.SimpleNamespace(requests=types.SimpleNamespace(Session=_FakeSession))
    monkeypatch.setitem(sys.modules, "curl_cffi", module)


def test_body_is_capped_at_max_body(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    monkeypatch.setattr(impersonate, "MAX_BODY", 150)
    transport = ImpersonatedTransport(profile="chrome")
    response = transport("http://x.example/")
    assert response.truncated is True
    assert len(response.raw) == 100
    assert response.tls == ()
    assert transport._session.kwargs["max_redirects"] == 10


def test_the_chromium_profile_sends_one_agreed_identity(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    headers = ImpersonatedTransport(profile="chrome154")._headers()
    assert "Chrome/154.0.0.0" in headers["User-Agent"]
    assert headers["sec-ch-ua-platform"] == '"Windows"'
    assert headers["sec-ch-ua"] == impersonate.identity.sec_ch_ua("154")
    assert '"154.0.8037.57"' in headers["sec-ch-ua-full-version-list"]
    assert headers["Accept-Language"] == impersonate.identity.LANGUAGE


def test_the_overrides_still_win(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    headers = ImpersonatedTransport(profile="chrome", user_agent="UA", referer="R")._headers()
    assert headers["User-Agent"] == "UA"
    assert headers["Referer"] == "R"


def test_a_route_refers_to_the_origin_and_the_root_does_not(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    transport = ImpersonatedTransport(profile="chrome154")
    assert "Referer" not in transport._headers("http://a.example/")
    assert transport._headers("http://a.example/vendors")["Referer"] == "http://a.example/"


def test_an_explicit_referer_wins(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    transport = ImpersonatedTransport(profile="chrome154", referer="https://from.example/")
    assert transport._headers("http://a.example/vendors")["Referer"] == "https://from.example/"


def test_a_non_chromium_profile_sends_no_hints(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    monkeypatch.setattr(impersonate, "_supported_profiles", lambda: {"safari17_0"})
    headers = ImpersonatedTransport(profile="safari17_0")._headers()
    assert "sec-ch-ua" not in headers
    assert headers["Accept-Language"] == impersonate.identity.LANGUAGE


def test_an_unknown_profile_ends_up_on_chrome_with_hints(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    monkeypatch.setattr(impersonate, "_supported_profiles", lambda: {"chrome154"})
    transport = ImpersonatedTransport(profile="firefox")
    assert transport.profile == "chrome154"
    assert "chrome154" in transport.tls_note
    assert "sec-ch-ua" in transport._headers()


def test_tls_probe_is_cached_per_host(monkeypatch):
    calls = []

    def fake(url, timeout=10.0):
        calls.append(url)
        return ("a.example",)

    monkeypatch.setattr(impersonate, "probe_tls", fake)
    transport = object.__new__(ImpersonatedTransport)
    transport.tls_probe = True
    transport.timeout = 1.0
    transport._sans = {}
    transport.probes = 0
    assert transport._tls("https://a.example/one") == ("a.example",)
    assert transport._tls("https://a.example/two") == ("a.example",)
    assert calls == ["https://a.example/one"]
    assert transport.probes == 1


def test_tls_probe_is_skipped_when_disabled(monkeypatch):
    monkeypatch.setattr(impersonate, "probe_tls", lambda *a, **k: pytest.fail("probed"))
    transport = object.__new__(ImpersonatedTransport)
    transport.tls_probe = False
    transport.timeout = 1.0
    transport._sans = {}
    assert transport._tls("https://a.example/") == ()


def test_probe_tls_ignores_plain_http():
    assert probe_tls("http://x.example/") == ()


def test_sans_ignores_garbage():
    assert impersonate._sans(b"not a certificate") == ()


def test_proxy_and_interface_reach_the_client():
    pytest.importorskip("curl_cffi")
    transport = ImpersonatedTransport(
        profile="chrome", proxy="http://127.0.0.1:3128", iface="192.0.2.10"
    )
    assert transport._kwargs["proxies"]["https"] == "http://127.0.0.1:3128"
    assert transport._kwargs["interface"] == "192.0.2.10"


def test_adapter_name_is_not_bound_on_windows(monkeypatch):
    monkeypatch.setattr(impersonate.os, "name", "nt")
    assert impersonate._interface("ethernet_0") == ""
    assert impersonate._interface("192.0.2.10") == "192.0.2.10"


def test_adapter_name_is_bound_elsewhere(monkeypatch):
    monkeypatch.setattr(impersonate.os, "name", "posix")
    assert impersonate._interface("eth0") == "eth0"


def test_verify_follows_the_ca_policy(monkeypatch):
    _fake_curl_cffi(monkeypatch)
    assert "verify" not in ImpersonatedTransport(profile="chrome")._kwargs
    assert ImpersonatedTransport(profile="chrome", insecure=True)._kwargs["verify"] is False
    assert ImpersonatedTransport(profile="chrome", ca_bundle="ca.pem")._kwargs["verify"] == "ca.pem"


def test_tls_context_is_none_without_policy():
    from egress.collect.transport import _tls_context

    assert _tls_context() is None


def test_tls_context_drops_verification():
    import ssl

    from egress.collect.transport import _tls_context

    context = _tls_context("", True)
    assert context.verify_mode == ssl.CERT_NONE
    assert context.check_hostname is False


def test_missing_ca_bundle_is_an_error(tmp_path):
    from egress.app import load_transport
    from egress.collect.transport import TransportError

    with pytest.raises(TransportError):
        load_transport("real", ca_bundle=str(tmp_path / "nope.pem"))
