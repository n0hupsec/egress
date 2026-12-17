"""cdn_asn: the target IP in a curated CDN range is an edge signal."""
from types import SimpleNamespace

from egress import pipeline
from egress.infer import cdn
from egress.infer.resolve import EDGE_SIGNALS


def _recon():
    page = SimpleNamespace(headers={}, url="https://dmz.example/", body="")
    return SimpleNamespace(pages=[page], cert_sans=(), out_of_scope=[], favicon_hash="")


def test_a_cloudflare_ip_is_a_cdn():
    assert cdn.is_cdn("104.16.0.1") is True


def test_a_private_ip_is_not_a_cdn():
    assert cdn.is_cdn("10.0.0.1") is False


def test_garbage_is_not_a_cdn():
    assert cdn.is_cdn("not-an-ip") is False


def test_cdn_asn_is_an_edge_signal():
    assert "cdn_asn" in EDGE_SIGNALS


def test_signals_emits_cdn_asn_for_a_cdn_ip(monkeypatch):
    monkeypatch.setattr(pipeline, "is_cdn", lambda ip: True)
    assert "cdn_asn" in pipeline.signals(_recon(), "104.16.0.1")
