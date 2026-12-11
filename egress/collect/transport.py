"""Injectable HTTP transport: no client, no retries, no magic."""
import urllib.error
import urllib.request
from dataclasses import dataclass

MAX_BODY = 512 * 1024
USER_AGENT = "egress/0.1 (+black-box DMZ advisor)"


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


class HttpTransport(Transport):
    def __init__(self, timeout=10.0, opener=None):
        self.timeout = timeout
        self._opener = opener or urllib.request.build_opener()

    def __call__(self, url):
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                body = response.read(MAX_BODY).decode("utf-8", "replace")
                return Response(
                    response.geturl(), response.status, dict(response.headers), body
                )
        except urllib.error.HTTPError as exc:
            body = exc.read(MAX_BODY).decode("utf-8", "replace")
            return Response(exc.geturl() or url, exc.code, dict(exc.headers or {}), body)