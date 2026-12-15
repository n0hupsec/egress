"""TLS trust against a local server: bundle, default and insecure."""
import datetime
import http.server
import ipaddress
import ssl
import threading

import pytest

# The reader is a declared dependency, but a bare checkout must still collect.
pytest.importorskip("cryptography")

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from egress.collect.transport import HttpTransport, TransportError

ONE_DAY = datetime.timedelta(days=1)


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _ca():
    key = _key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Egress Test CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - ONE_DAY)
        .not_valid_after(_now() + ONE_DAY)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _leaf(ca_key, ca_cert):
    key = _key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - ONE_DAY)
        .not_valid_after(_now() + ONE_DAY)
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


class _Quiet(http.server.HTTPServer):
    """A rejected handshake is the point of two tests here, so do not log it."""

    def handle_error(self, request, client_address):
        pass


class _Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html>ok</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def tls_server(tmp_path_factory):
    ca_key, ca_cert = _ca()
    key, cert = _leaf(ca_key, ca_cert)
    folder = tmp_path_factory.mktemp("tls")
    cert_file = folder / "cert.pem"
    key_file = folder / "key.pem"
    ca_file = folder / "ca.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    ca_file.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_file), str(key_file))
    server = _Quiet(("127.0.0.1", 0), _Page)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield {"port": server.server_address[1], "ca": str(ca_file)}
    server.shutdown()
    server.server_close()


def test_the_bundle_verifies_a_certificate_it_signed(tls_server):
    transport = HttpTransport(ca_bundle=tls_server["ca"])
    assert transport(f"https://localhost:{tls_server['port']}/").status == 200


def test_without_the_bundle_the_certificate_is_rejected(tls_server):
    transport = HttpTransport()
    with pytest.raises(TransportError):
        transport(f"https://localhost:{tls_server['port']}/")


def test_insecure_accepts_it_without_trust(tls_server):
    transport = HttpTransport(insecure=True)
    assert transport(f"https://localhost:{tls_server['port']}/").status == 200


def test_the_impersonated_client_honours_the_bundle(tls_server):
    pytest.importorskip("curl_cffi")
    from egress.collect.impersonate import ImpersonatedTransport

    transport = ImpersonatedTransport(profile="chrome", ca_bundle=tls_server["ca"])
    assert transport(f"https://localhost:{tls_server['port']}/").status == 200


def test_the_impersonated_client_rejects_without_the_bundle(tls_server):
    pytest.importorskip("curl_cffi")
    from egress.collect.impersonate import ImpersonatedTransport

    transport = ImpersonatedTransport(profile="chrome")
    with pytest.raises(TransportError):
        transport(f"https://localhost:{tls_server['port']}/")
