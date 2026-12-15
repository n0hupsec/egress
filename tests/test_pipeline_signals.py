"""A SAN that carries the target IP is origin evidence (SPEC 10)."""
from types import SimpleNamespace

from egress import pipeline


def _recon(sans=(), pages=(), out_of_scope=(), favicon=""):
    return SimpleNamespace(
        pages=pages, out_of_scope=out_of_scope, favicon_hash=favicon, cert_sans=sans
    )


def test_the_ip_in_a_san_is_an_origin_signal():
    assert "cert_san_on_ip" in pipeline.signals(_recon(sans=("10.0.0.1",)), "10.0.0.1")


def test_another_name_in_the_san_is_not():
    assert "cert_san_on_ip" not in pipeline.signals(_recon(sans=("a.example",)), "10.0.0.1")


def test_no_certificate_is_silent():
    assert pipeline.signals(_recon(), "10.0.0.1") == []
