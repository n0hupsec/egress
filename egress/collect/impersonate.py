"""curl_cffi transport: the TLS handshake and HTTP/2 of a real browser."""
from egress.collect.transport import Headers, Response, TransportError

EXTRA = "pip install egress[ja3]"


class ImpersonatedTransport:
    """Same interface as HttpTransport, with a browser's wire signature."""

    def __init__(self, profile="chrome", timeout=10.0, user_agent=""):
        try:
            from curl_cffi import requests
        except ImportError as exc:  # noqa: F401 - the extra is optional
            raise TransportError(f"impersonation needs the extra: {EXTRA}") from None
        self._requests = requests
        self.profile = profile
        self.user_agent = user_agent or ""
        self.timeout = float(timeout)

    def __call__(self, url, follow=True):
        try:
            headers = {"User-Agent": self.user_agent} if self.user_agent else None
            response = self._requests.get(
                url,
                impersonate=self.profile,
                timeout=self.timeout,
                allow_redirects=follow,
                headers=headers,
            )
        except Exception as exc:  # noqa: BLE001 - one failure type for the caller
            raise TransportError(f"{type(exc).__name__}: {exc}") from None
        return Response(
            str(response.url),
            int(response.status_code),
            Headers(response.headers.items()),
            response.text,
            False,
            response.content,
        )
