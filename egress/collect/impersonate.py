"""curl_cffi transport: the TLS handshake and HTTP/2 of a real browser."""
import ipaddress
import os
import socket
import ssl
from urllib.parse import urlsplit

from egress.collect.transport import MAX_BODY, Headers, Response, TransportError

EXTRA = "pip install curl_cffi"
CHUNK = 64 * 1024
CHROME_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:"
    "AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA"
)


try:  # a declared dependency; a broken install must not fake an empty result
    from cryptography import x509 as _x509
except ImportError:  # pragma: no cover - only on a broken install
    _x509 = None


def _sans(der):
    """DNS names in a DER certificate, or nothing when it cannot be read."""
    if _x509 is None:
        return ()
    try:
        cert = _x509.load_der_x509_certificate(der)
        names = cert.extensions.get_extension_for_class(_x509.SubjectAlternativeName)
        return tuple(v.lower() for v in names.value.get_values_for_type(_x509.DNSName))
    except Exception:  # noqa: BLE001 - a broken certificate is not a crash
        return ()


def probe_tls(url, timeout=10.0):
    """Peer certificate names, read with a browser-shaped ClientHello."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        return ()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.set_alpn_protocols(["h2", "http/1.1"])
        context.set_ciphers(CHROME_CIPHERS)
    except ssl.SSLError:
        pass
    try:
        with socket.create_connection((parts.hostname, parts.port or 443), timeout) as sock:
            with context.wrap_socket(sock, server_hostname=parts.hostname) as tls:
                return _sans(tls.getpeercert(binary_form=True))
    except (OSError, ssl.SSLError):
        return ()


def _interface(value):
    """The value libcurl can bind, or nothing.

    libcurl resolves a literal address everywhere; an adapter name depends on
    the platform, and on Windows every request fails with CURLE_INTERFACE_FAILED
    (45), so a name is only passed where it is known to work.
    """
    if not value:
        return ""
    if os.name != "nt":
        return value
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return ""
    return value


class ImpersonatedTransport:
    """Same interface as HttpTransport, with a browser's wire signature."""

    def __init__(self, profile="chrome", timeout=10.0, user_agent="", referer="",
                 proxy="", iface="", language="", tls_probe=True, ca_bundle="",
                 insecure=False):
        try:
            from curl_cffi import requests
        except ImportError:  # noqa: F401 - the extra is optional
            raise TransportError(f"impersonation needs curl_cffi: {EXTRA}") from None
        self._requests = requests
        self.profile = profile
        self.user_agent = user_agent or ""
        self.referer = referer or ""
        self.language = language or ""
        self.timeout = float(timeout)
        self.tls_probe = bool(tls_probe)
        self._sans = {}
        self._session = requests.Session()
        self.client = f"curl_cffi {profile}"
        self.tls_note = "" if _x509 is not None else "sans unavailable: pip install cryptography"
        self.probes = 0
        self.tls_policy = "insecure" if insecure else ("ca-bundle" if ca_bundle else "verified")
        self._kwargs = {}
        if insecure:
            self._kwargs["verify"] = False
        elif ca_bundle:
            self._kwargs["verify"] = ca_bundle
        if proxy:
            self._kwargs["proxies"] = {"http": proxy, "https": proxy}
        bound = _interface(iface)
        self.iface_ignored = bool(iface) and not bound
        if bound:
            self._kwargs["interface"] = bound

    def _headers(self):
        """Only what the caller overrides: the profile already sends the rest."""
        headers = {}
        if self.user_agent:
            headers["User-Agent"] = self.user_agent
        if self.referer:
            headers["Referer"] = self.referer
        if self.language:
            headers["Accept-Language"] = self.language
        return headers or None

    def probes_for(self, host):
        """One handshake per host, and only the host that was asked for."""
        return 1 if host and host in self._sans else 0

    def _tls(self, url):
        if not self.tls_probe:
            return ()
        host = urlsplit(url).hostname or ""
        if not host:
            return ()
        if host not in self._sans:
            self._sans[host] = probe_tls(url, self.timeout)
            self.probes += 1
        return self._sans[host]

    def __call__(self, url, follow=True):
        try:
            response = self._session.get(
                url,
                impersonate=self.profile,
                timeout=self.timeout,
                allow_redirects=follow,
                max_redirects=10,
                headers=self._headers(),
                stream=True,
                **self._kwargs,
            )
            chunks, size, truncated = [], 0, False
            for chunk in response.iter_content():
                if size + len(chunk) > MAX_BODY:
                    truncated = True
                    break
                chunks.append(chunk)
                size += len(chunk)
            raw = b"".join(chunks)
        except Exception as exc:  # noqa: BLE001 - one failure type for the caller
            raise TransportError(f"{type(exc).__name__}: {exc}") from None
        final = str(response.url)
        return Response(
            final,
            int(response.status_code),
            Headers(response.headers.items()),
            raw.decode("utf-8", "replace"),
            truncated,
            raw,
            self._tls(final or url),
        )
