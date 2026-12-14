"""A one-shot listener: proof that the target itself made the request."""

import http.server
import ipaddress
import threading


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.seen.append(self.path)
        body = b"ok\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # noqa: D401 - silence the default logger
        return


class Listener:
    """Binds ADDR:PORT and records every path it receives."""

    def __init__(self, advertise, port=0):
        bind = "0.0.0.0"
        if advertise == "localhost":
            bind = "127.0.0.1"
        elif advertise:
            try:
                ipaddress.ip_address(advertise)
                bind = advertise
            except ValueError:
                bind = "0.0.0.0"
        self.server = http.server.ThreadingHTTPServer((bind, int(port)), _Handler)
        self.server.seen = []
        self.advertise = advertise
        self.port = self.server.server_address[1]
        self._thread = None

    @property
    def seen(self):
        return list(self.server.seen)

    def url(self, token):
        return f"http://{self.advertise}:{self.port}/{token}"

    def start(self):
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
