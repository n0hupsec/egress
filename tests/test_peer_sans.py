"""The stdlib client reads SANs even with --insecure."""
import datetime
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from egress.collect import transport


def _der(names):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dmz.example")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=1))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def _response(der, dict_cert):
    sock = SimpleNamespace(
        getpeercert=lambda binary_form=False: der if binary_form else dict_cert
    )
    return SimpleNamespace(fp=SimpleNamespace(raw=SimpleNamespace(_sock=sock)))


def test_dict_cert_is_used_when_present():
    der = _der(["dmz.example"])
    resp = _response(der, {"subjectAltName": (("DNS", "Dmz.Example"),)})
    assert transport._peer_sans(resp) == ("dmz.example",)


def test_binary_cert_is_used_when_the_dict_is_empty():
    der = _der(["dmz.example", "api.dmz.example"])
    resp = _response(der, {})
    assert transport._peer_sans(resp) == ("dmz.example", "api.dmz.example")


def test_no_cert_is_empty():
    resp = _response(b"", {})
    assert transport._peer_sans(resp) == ()
