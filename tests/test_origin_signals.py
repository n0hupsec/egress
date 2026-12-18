"""F5.3: only signals with a real producer stay in resolve."""
from types import SimpleNamespace

from egress import pipeline
from egress.infer.resolve import EDGE_SIGNALS, ORIGIN_SIGNALS


def _recon(sans=(), headers=None):
    page = SimpleNamespace(headers=headers or {}, url="https://dmz.example/", body="")
    return SimpleNamespace(
        pages=[page], cert_sans=tuple(sans), out_of_scope=[], favicon_hash=""
    )


def test_only_produced_signals_remain():
    produced = {"cert_san_on_ip", "non_cdn_ports", "aaaa_unproxied", "a_direct_datacenter", "cdn_asn", "cdn_ptr", "cf_ray_header"}
    assert set(ORIGIN_SIGNALS) | set(EDGE_SIGNALS) == produced


def test_non_cdn_port_is_an_origin_signal():
    signals = pipeline.signals(_recon(), "203.0.113.9", open_ports=(22,))
    assert "non_cdn_ports" in signals


def test_only_web_ports_is_not_a_signal():
    signals = pipeline.signals(_recon(), "203.0.113.9", open_ports=(80, 443, 8080, 8443))
    assert "non_cdn_ports" not in signals


def test_aaaa_with_an_edge_header_is_a_signal():
    signals = pipeline.signals(_recon(headers={"cf-ray": "abc"}), "203.0.113.9", has_aaaa=True)
    assert "aaaa_unproxied" in signals


def test_aaaa_without_an_edge_header_is_not():
    signals = pipeline.signals(_recon(), "203.0.113.9", has_aaaa=True)
    assert "aaaa_unproxied" not in signals


def test_no_aaaa_is_not_a_signal():
    signals = pipeline.signals(_recon(headers={"cf-ray": "abc"}), "203.0.113.9", has_aaaa=False)
    assert "aaaa_unproxied" not in signals


def test_has_aaaa_reads_the_record(monkeypatch, real_has_aaaa):
    monkeypatch.setattr(pipeline.socket, "getaddrinfo", lambda *a, **k: [("x",)])
    assert real_has_aaaa("dmz.example") is True


def test_has_aaaa_is_false_when_lookup_fails(monkeypatch, real_has_aaaa):
    def boom(*a, **k):
        raise pipeline.socket.gaierror()
    monkeypatch.setattr(pipeline.socket, "getaddrinfo", boom)
    assert real_has_aaaa("dmz.example") is False


def test_has_aaaa_is_false_without_a_host(real_has_aaaa):
    assert real_has_aaaa("") is False
