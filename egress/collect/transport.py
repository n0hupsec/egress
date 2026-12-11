"""Injectable HTTP transport: no client, no retries, no magic."""
import http.client
import socket
import time
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass

MAX_BODY = 512 * 1024
MAX_DECOMPRESSED = 2 * 1024 * 1024
CHUNK = 64 * 1024
USER_AGENT = "egress/0.1 (+black-box DMZ advisor)"
_BIND_OPT = getattr(socket, "SO_BINDTODEVICE", None)


@dataclass(frozen=True)
class Response:
    url: str
    status: int
    headers: dict
    body: str = ""


class Transport:
    """Base for transports; subclasses implement __call__(url) -> Response."""

    def __call__(self, url):
        raise NotImplementedError


def _open_socket(host, port, timeout, iface):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if iface and _BIND_OPT is not None:
            sock.setsockopt(socket.SOL_SOCKET, _BIND_OPT, iface.encode() + b"\x00")
        sock.settimeout(timeout)
        sock.connect((host, port))
    except OSError:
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
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _HTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, conn):
        super().__init__()
        self._conn = conn

    def http_open(self, request):
        return self.do_open(self._conn, request)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, conn):
        super().__init__()
        self._conn = conn

    def https_open(self, request):
        return self.do_open(self._conn, request, context=self._context)


def _bound_opener(iface):
    http = type("BoundHTTP", (_BoundHTTP,), {"iface": iface})
    https = type("BoundHTTPS", (_BoundHTTPS,), {"iface": iface})
    return urllib.request.build_opener(_HTTPHandler(http), _HTTPSHandler(https))


def _retime(response, seconds):
    try:
        response.fp.raw._sock.settimeout(seconds)
    except AttributeError:
        pass


def _decode(raw, encoding):
    if "gzip" in (encoding or "").lower():
        try:
            raw = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw, MAX_DECOMPRESSED)
        except zlib.error:
            pass
    return raw[:MAX_DECOMPRESSED].decode("utf-8", "replace")


class HttpTransport(Transport):
    def __init__(self, timeout=10.0, opener=None, iface=None, clock=None):
        self.timeout = timeout
        self.iface = iface
        self._clock = clock or time.monotonic
        if opener is not None:
            self._opener = opener
        elif iface:
            self._opener = _bound_opener(iface)
        else:
            self._opener = urllib.request.build_opener()

    def _read(self, response, deadline):
        chunks = []
        size = 0
        while size < MAX_BODY:
            remaining = deadline - self._clock()
            if remaining <= 0:
                break
            _retime(response, remaining)
            chunk = response.read(min(CHUNK, MAX_BODY - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        return b"".join(chunks)

    def __call__(self, url):
        request = urllib.request.Request(
            url, headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
        )
        deadline = self._clock() + self.timeout
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                body = _decode(
                    self._read(response, deadline),
                    response.headers.get("Content-Encoding"),
                )
                return Response(
                    response.geturl(), response.status, dict(response.headers), body
                )
        except urllib.error.HTTPError as exc:
            try:
                body = _decode(
                    self._read(exc, deadline),
                    (exc.headers or {}).get("Content-Encoding"),
                )
                return Response(exc.geturl() or url, exc.code, dict(exc.headers or {}), body)
            finally:
                exc.close()