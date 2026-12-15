"""--proxy must reach the client instead of vanishing."""
import http.server
import threading

import pytest

from egress.collect.transport import HttpTransport


class _Proxy(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):
        type(self).seen.append(self.path)
        body = b"via proxy"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture()
def proxy():
    _Proxy.seen = []
    server = http.server.HTTPServer(("127.0.0.1", 0), _Proxy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % server.server_address[1]
    server.shutdown()
    server.server_close()


def test_the_stdlib_client_uses_the_proxy(proxy):
    transport = HttpTransport(proxy=proxy)
    response = transport("http://example.invalid/")
    assert response.status == 200
    assert "via proxy" in response.body
    assert _Proxy.seen == ["http://example.invalid/"]


def test_the_impersonated_client_uses_the_proxy(proxy):
    pytest.importorskip("curl_cffi")
    from egress.collect.impersonate import ImpersonatedTransport

    transport = ImpersonatedTransport(profile="chrome", proxy=proxy)
    response = transport("http://example.invalid/")
    assert response.status == 200
    assert "via proxy" in response.body
    assert _Proxy.seen == ["http://example.invalid/"]
