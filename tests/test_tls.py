"""TLS chain: peer SANs are captured and kept on the recon result."""
from types import SimpleNamespace

from egress.collect import recon, transport


def _response_with(cert):
    sock = SimpleNamespace(getpeercert=lambda: cert)
    return SimpleNamespace(fp=SimpleNamespace(raw=SimpleNamespace(_sock=sock)))


def test_san_dns_names_are_lowercased():
    cert = {"subjectAltName": (("DNS", "DB01.Corp.Internal"), ("IP", "10.0.0.1"))}
    assert transport._peer_sans(_response_with(cert)) == ("db01.corp.internal",)


def test_no_tls_yields_empty():
    assert transport._peer_sans(SimpleNamespace(fp=None)) == ()


def test_recon_keeps_the_sans():
    response = transport.Response("", 200, {}, "", tls=("db01.corp.internal",))
    result = recon.ReconResult()
    recon._fetch(lambda url: response, "https://dmz.example/", "dmz.example", result)
    assert result.cert_sans == ("db01.corp.internal",)
