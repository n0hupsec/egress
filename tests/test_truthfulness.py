"""Truthfulness: the exposure signals and the footprint must match what was seen.

A signal that fires on a proxy header, a redirect or a favicon is a claim the
run cannot back. The header publishes the exposure verdict, so a false signal
makes the report lie. These tests pin the honest mapping.
"""
from types import SimpleNamespace

from egress import pipeline
from egress.collect import sources


def _page(headers=None, url="https://dmz.example/"):
    return SimpleNamespace(headers=headers or {}, url=url, body="", raw=b"")


def _recon(pages=(), cert_sans=(), out_of_scope=(), favicon_hash=""):
    return SimpleNamespace(
        pages=list(pages),
        cert_sans=tuple(cert_sans),
        out_of_scope=list(out_of_scope),
        favicon_hash=favicon_hash,
    )


def test_x_cache_is_a_cdn_header_not_an_asn():
    signals = pipeline.signals(_recon([_page({"X-Cache": "HIT"})]), "203.0.113.9")
    assert "cf_ray_header" in signals
    assert "cdn_asn" not in signals


def test_via_alone_is_not_a_cdn_asn():
    signals = pipeline.signals(_recon([_page({"Via": "1.1 proxy"})]), "203.0.113.9")
    assert "cdn_asn" not in signals


def test_a_redirect_is_not_a_cname():
    signals = pipeline.signals(
        _recon([_page()], out_of_scope=["https://other.example/"]), "203.0.113.9"
    )
    assert "cname_to_cdn" not in signals


def test_a_favicon_is_not_same_app_by_ip():
    signals = pipeline.signals(
        _recon([_page(), _page()], favicon_hash="abc"), "203.0.113.9"
    )
    assert "same_app_by_ip" not in signals


def test_a_cert_that_names_the_ip_is_an_origin_signal():
    signals = pipeline.signals(
        _recon([_page()], cert_sans=["203.0.113.9"]), "203.0.113.9"
    )
    assert "cert_san_on_ip" in signals


def test_the_source_hosts_are_recorded():
    harvest = sources.Harvest()
    sources._json(
        lambda url: SimpleNamespace(body="[]", truncated=False),
        "https://crt.sh/?q=x",
        "crt.sh",
        harvest,
    )
    assert "crt.sh" in harvest.contacted
