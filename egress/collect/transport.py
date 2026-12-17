"""Injectable HTTP transport: no client, no retries, no magic."""
import http.client
import socket
import ssl
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import zlib
from dataclasses import dataclass

from egress.collect import identity
from egress.collect import pace

MAX_BODY = 2 * 1024 * 1024
MAX_DECOMPRESSED = 2 * 1024 * 1024
CHUNK = 64 * 1024
# The identity every request presents. One build, one language, one platform and
# the client hints derived from the same major, so nothing contradicts the string.
USER_AGENT = identity.user_agent(identity.REFERENCE_MAJOR)
_BIND_OPT = getattr(socket, "SO_BINDTODEVICE", None)
_FAILURES = (urllib.error.URLError, http.client.HTTPException, OSError, ValueError)


class TransportError(Exception):
    """One documented failure type for every way a fetch can go wrong."""


class Headers(dict):
    """Header map that keeps every repeated value and looks up case-insensitively.

    get returns the last value so existing call sites keep working; all returns
    every value in order, which is what Set-Cookie needs.
    """

    def __init__(self, pairs=()):
        super().__init__()
        self._all = {}
        for name, value in pairs:
            self[name] = value
            self._all.setdefault(name.lower(), []).append(value)

    def get(self, name, default=None):
        for key, value in self.items():
            if key.lower() == name.lower():
                return value
        return default

    def all(self, name):
        return tuple(self._all.get(name.lower(), ()))

@dataclass(frozen=True)
class Response:
    url: str
    status: int
    headers: dict
    body: str = ""
    truncated: bool = False
    raw: bytes = b""
    tls: tuple = ()


def _open_socket(host, port, timeout, iface):
    family, socktype, proto, _, address = socket.getaddrinfo(
        host, port, type=socket.SOCK_STREAM
    )[0]
    sock = socket.socket(family, socktype, proto)
    try:
        if iface and _BIND_OPT is not None:
            sock.setsockopt(socket.SOL_SOCKET, _BIND_OPT, iface.encode() + b"\x00")
        sock.settimeout(timeout)
        sock.connect(address)
    except (OSError, OverflowError):
        sock.close()
        raise
    return sock


class _BoundHTTP(http.client.HTTPConnection):
    iface = None

    def connect(self):
        self.sock = _open_socket(self.host, self.port, self.timeout, self.iface)


class _BoundHTTPS(http.client.HTTPSConnection):
    iface = None

    def connect(self):
        sock = _open_socket(self.host, self.port, self.timeout, self.iface)
        if self._tunnel_host:
            self.sock = sock
            self._tunnel()
            sock = self.sock
        name = self._tunnel_host or self.host
        self.sock = self._context.wrap_socket(sock, server_hostname=name)


class _CappedRedirect(urllib.request.HTTPRedirectHandler):
    """urllib reads a redirect body in full before following it; cap it."""

    def http_error_302(self, request, fp, code, msg, headers):
        try:
            fp.read(MAX_BODY)
        except _FAILURES:
            pass
        return super().http_error_302(request, fp, code, msg, headers)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


class _HTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, conn):
        super().__init__()
        self._conn = conn

    def http_open(self, request):
        return self.do_open(self._conn, request)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, conn, context=None):
        super().__init__(context=context)
        self._conn = conn

    def https_open(self, request):
        return self.do_open(self._conn, request, context=self._context)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Do not follow a 3xx; hand it back so Location stays visible."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _bound_opener(iface, follow=True, context=None):
    http = type("BoundHTTP", (_BoundHTTP,), {"iface": iface})
    https = type("BoundHTTPS", (_BoundHTTPS,), {"iface": iface})
    return urllib.request.build_opener(
        (_CappedRedirect() if follow else _NoRedirect()),
        _HTTPHandler(http),
        _HTTPSHandler(https, context),
    )


def _proxy_opener(proxy, follow=True, context=None):
    """A proxy is a decision, not a default: no proxy means a direct fetch."""
    handlers = [_CappedRedirect() if follow else _NoRedirect()]
    handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    if context is not None:
        handlers.append(_HTTPSHandler(http.client.HTTPSConnection, context))
    return urllib.request.build_opener(*handlers)


def _socket_of(response):
    for path in ("fp.raw._sock", "fp.fp.raw._sock"):
        node = response
        for part in path.split("."):
            node = getattr(node, part, None)
            if node is None:
                break
        if node is not None:
            return node
    return None


def _retime(response, seconds):
    sock = _socket_of(response)
    if sock is None:
        return
    try:
        sock.settimeout(seconds)
    except OSError:
        pass


def _peer_sans(response):
    """DNS names in the peer certificate; empty when there is no TLS.

    With --insecure the dict form is empty, so the DER form is parsed instead.
    """
    try:
        sock = response.fp.raw._sock
    except AttributeError:
        return ()
    try:
        cert = sock.getpeercert() or {}
    except (AttributeError, ValueError):
        cert = {}
    names = tuple(
        value.lower()
        for kind, value in cert.get("subjectAltName", ())
        if kind == "DNS"
    )
    if names:
        return names
    try:
        der = sock.getpeercert(binary_form=True)
    except (AttributeError, ValueError):
        return ()
    if not der:
        return ()
    try:
        from cryptography import x509
    except ImportError:
        return ()
    try:
        parsed = x509.load_der_x509_certificate(der)
        ext = parsed.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        return tuple(v.lower() for v in ext.value.get_values_for_type(x509.DNSName))
    except Exception:  # noqa: BLE001 - a broken certificate is not a crash
        return ()


def _decode(raw, encoding):
    if "gzip" in (encoding or "").lower():
        try:
            raw = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw, MAX_DECOMPRESSED)
        except zlib.error:
            pass
    return raw[:MAX_DECOMPRESSED].decode("utf-8", "replace")


def _retry_after(headers):
    """Seconds the server asked us to wait, capped at 30; 0 when absent or not numeric."""
    value = None
    if hasattr(headers, "get"):
        value = headers.get("Retry-After")
        if value is None:
            value = headers.get("retry-after")
    if value is None:
        return 0
    try:
        seconds = float(str(value).strip())
    except (TypeError, ValueError):
        return 0
    if seconds <= 0:
        return 0
    return min(seconds, 30.0)


def _maybe_wait(response):
    """Honour a numeric Retry-After on 429 or 503, capped at 30 seconds."""
    if response.status not in (429, 503):
        return
    seconds = _retry_after(response.headers)
    if seconds:
        pace.wait_exact(seconds)


CHROME_HEADER_ORDER = (
    "Connection",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-ch-ua-full-version-list",
    "sec-ch-ua-arch",
    "sec-ch-ua-bitness",
    "sec-ch-ua-wow64",
    "sec-ch-ua-model",
    "sec-ch-ua-platform-version",
    "Upgrade-Insecure-Requests",
    "User-Agent",
    "Accept",
    "Sec-Fetch-Site",
    "Sec-Fetch-Mode",
    "Sec-Fetch-User",
    "Sec-Fetch-Dest",
    "Accept-Encoding",
    "Accept-Language",
    "Referer",
    "Cookie",
)

IMAGE_EXT = frozenset({"png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "bmp", "avif"})


def _dest_for(url):
    """Sec-Fetch-Dest for a URL, by its path extension."""
    path = urlsplit(url or "").path.lower()
    tail = path.rsplit("/", 1)[-1]
    ext = tail.rsplit(".", 1)[-1] if "." in tail else ""
    if ext == "js":
        return "script"
    if ext == "css":
        return "style"
    if ext in IMAGE_EXT:
        return "image"
    if ext in ("json", "map"):
        return "empty"
    return "document"


def _sec_fetch(dest, same_origin):
    """The four Sec-Fetch-* headers Chrome sends for this kind of request."""
    if dest == "document":
        return {
            "Sec-Fetch-Site": "same-origin" if same_origin else "none",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-User": "?1",
            "Sec-Fetch-Dest": "document",
        }
    mode = "cors" if dest == "empty" else "no-cors"
    return {
        "Sec-Fetch-Site": "same-origin" if same_origin else "cross-site",
        "Sec-Fetch-Mode": mode,
        "Sec-Fetch-Dest": dest,
    }


def _headers(user_agent, referer, browser=False, language="", cookie="",
             dest="document", same_origin=False):
    """Headers for the stdlib client, in Chrome's order; the impersonated one lets its profile decide."""
    if browser:
        chromium = "Chrome/" in user_agent or "Edg/" in user_agent
        major = identity.major_of(user_agent) or identity.REFERENCE_MAJOR
        headers = {}
        headers["Connection"] = "close"
        if chromium:
            headers.update(identity.hints(major))
        headers["Upgrade-Insecure-Requests"] = "1"
        headers["User-Agent"] = user_agent
        headers["Accept"] = (
            "text/html,application/xhtml+xml,application/xml;q=0.9,"
            "image/avif,image/webp,*/*;q=0.8"
        )
        headers.update(_sec_fetch(dest, same_origin))
        headers["Accept-Encoding"] = "gzip, deflate"
        headers["Accept-Language"] = language or identity.LANGUAGE
    else:
        headers = {
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Encoding": "gzip",
            "Connection": "close",
        }
    if referer:
        headers["Referer"] = referer
    if cookie:
        headers["Cookie"] = cookie
    return headers


def _tls_context(ca_bundle="", insecure=False):
    """The outbound verification policy, or None when the default applies."""
    if not ca_bundle and not insecure:
        return None
    if insecure:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    context = ssl.create_default_context()
    context.load_verify_locations(cafile=ca_bundle)
    return context


class HttpTransport:
    def __init__(self, timeout=10.0, opener=None, iface=None, clock=None, proxy="", user_agent="", referer="", language="", ca_bundle="", insecure=False):
        if timeout is None or float(timeout) <= 0:
            raise ValueError("timeout must be a positive number of seconds")
        self.timeout = float(timeout)
        self.iface = iface
        self._clock = clock or time.monotonic
        self.proxy = proxy or ""
        self.user_agent = user_agent or USER_AGENT
        self.referer = referer or ""
        self.browser = self.user_agent.startswith("Mozilla/")
        self.language = language or ""
        self._cookies = {}
        self.verify = not insecure
        self.ca_bundle = ca_bundle or ""
        self.client = "stdlib"
        self.tls_policy = "insecure" if insecure else ("ca-bundle" if ca_bundle else "verified")
        context = _tls_context(self.ca_bundle, insecure)
        if opener is not None:
            self._opener = opener
            self._opener_static = opener
        elif proxy:
            self._opener = _proxy_opener(proxy, follow=True, context=context)
            self._opener_static = _proxy_opener(proxy, follow=False, context=context)
        elif iface:
            self._opener = _bound_opener(iface, context=context)
            self._opener_static = _bound_opener(iface, follow=False, context=context)
        else:
            self._opener = urllib.request.build_opener(
                _CappedRedirect(), _HTTPSHandler(http.client.HTTPSConnection, context)
            )
            self._opener_static = urllib.request.build_opener(
                _NoRedirect(), _HTTPSHandler(http.client.HTTPSConnection, context)
            )

    def _cookie(self, url):
        jar = self._cookies.get(urlsplit(url).hostname or "") or {}
        return "; ".join(f"{name}={value}" for name, value in jar.items())

    def _store(self, url, headers):
        values = headers.all("Set-Cookie") if hasattr(headers, "all") else ()
        if not values:
            return
        jar = self._cookies.setdefault(urlsplit(url).hostname or "", {})
        for raw in values:
            pair = raw.split(";", 1)[0]
            name, _, value = pair.partition("=")
            if name.strip():
                jar[name.strip()] = value.strip()

    def _read(self, response, deadline):
        """Read one chunk per underlying recv so the deadline actually bites."""
        read = getattr(response, "read1", None) or response.read
        chunks = []
        size = 0
        while True:
            if size >= MAX_BODY:
                return b"".join(chunks), True
            remaining = deadline - self._clock()
            if remaining <= 0:
                return b"".join(chunks), True
            _retime(response, remaining)
            chunk = read(min(CHUNK, MAX_BODY - size))
            if not chunk:
                return b"".join(chunks), False
            chunks.append(chunk)
            size += len(chunk)

    def __call__(self, url, follow=True):
        referer = self.referer or identity.referer_for(url)
        same_origin = bool(referer) and urlsplit(referer).hostname == urlsplit(url).hostname
        request = urllib.request.Request(
            url, headers=_headers(
                self.user_agent,
                referer,
                self.browser,
                self.language,
                self._cookie(url),
                dest=_dest_for(url),
                same_origin=same_origin,
            )
        )
        deadline = self._clock() + self.timeout
        try:
            with (self._opener if follow else self._opener_static).open(request, timeout=self.timeout) as response:
                raw, truncated = self._read(response, deadline)
                self._store(response.geturl() or url, response.headers)
                result = Response(
                    response.geturl(),
                    response.status,
                    Headers(response.headers.items()),
                    _decode(raw, response.headers.get("Content-Encoding")),
                    truncated,
                    raw,
                    _peer_sans(response),
                )
                _maybe_wait(result)
                return result
        except urllib.error.HTTPError as exc:
            try:
                raw, truncated = self._read(exc, deadline)
                result = Response(
                    exc.geturl() or url,
                    exc.code,
                    Headers((exc.headers or {}).items()),
                    _decode(raw, (exc.headers or {}).get("Content-Encoding")),
                    truncated,
                    raw,
                    _peer_sans(exc),
                )
                _maybe_wait(result)
                return result
            finally:
                exc.close()
        except _FAILURES as exc:
            raise TransportError(f"{type(exc).__name__}: {exc}") from None
