"""a_direct_datacenter: a PTR naming a hosting provider is an origin signal."""
from types import SimpleNamespace

from egress import pipeline
from egress.collect.transport import Response
from egress.infer.resolve import ORIGIN_SIGNALS


class _Fake:
    def __call__(self, url):
        return Response(url, 404, {}, "")


def _recon(headers=None):
    page = SimpleNamespace(headers=headers or {}, url="https://dmz.example/", body="")
    return SimpleNamespace(pages=[page], cert_sans=(), out_of_scope=[], favicon_hash="")


def test_a_datacenter_ptr_is_an_origin_signal():
    sig = pipeline.signals(_recon(), "203.0.113.9", pointer="ec2-1-2-3-4.compute.amazonaws.com")
    assert "a_direct_datacenter" in sig


def test_no_ptr_is_not_a_signal():
    assert "a_direct_datacenter" not in pipeline.signals(_recon(), "203.0.113.9", pointer="")


def test_a_consumer_ptr_is_not_a_signal():
    assert "a_direct_datacenter" not in pipeline.signals(
        _recon(), "203.0.113.9", pointer="cpe-1-2-3-4.telecable.es"
    )


def test_a_cdn_ip_wins_over_a_datacenter_ptr():
    sig = pipeline.signals(_recon(), "104.16.0.1", pointer="ec2-1-2-3-4.compute.amazonaws.com")
    assert "cdn_asn" in sig and "a_direct_datacenter" not in sig


def test_the_signal_is_registered_as_origin():
    assert "a_direct_datacenter" in ORIGIN_SIGNALS


def test_collect_reads_the_pointer(monkeypatch):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, resolver=None: "203.0.113.9")
    monkeypatch.setattr(pipeline, "_has_aaaa", lambda host: False)
    monkeypatch.setattr(pipeline, "_ptr_of", lambda ip: "ec2-1-2-3-4.compute.amazonaws.com")
    stages = pipeline.collect("https://dmz.example/", _Fake())
    assert stages.resolution.verdict == "origin"


def test_a_cdn_ptr_is_an_edge_signal():
    sig = pipeline.signals(_recon(), "185.199.108.153", pointer="cdn-185-199-108-153.github.com")
    assert "cdn_ptr" in sig
    assert "a_direct_datacenter" not in sig


def test_a_datacenter_ptr_is_not_a_cdn_ptr():
    sig = pipeline.signals(_recon(), "203.0.113.9", pointer="ec2-1-2-3-4.compute.amazonaws.com")
    assert "a_direct_datacenter" in sig and "cdn_ptr" not in sig
