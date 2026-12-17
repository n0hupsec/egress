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

    def __init__(self, advertise, port=0, public=""):
        bind = "0.0.0.0"
        if advertise == "localhost":
            bind = "127.0.0.1"
        elif advertise:
            try:
                ipaddress.ip_address(advertise)
                bind = advertise
            except ValueError:
                bind = "0.0.0.0"
        self.advertise = advertise
        self.public = public or advertise
        self.note = ""
        self.server = None
        self.port = 0
        self._thread = None
        try:
            self.server = http.server.ThreadingHTTPServer((bind, int(port)), _Handler)
            self.server.seen = []
            self.port = self.server.server_address[1]
        except PermissionError:
            self.note = (
                f"listen on port {port} needs privilege; "
                f"use a port above 1024 or run as root"
            )

    @property
    def seen(self):
        if self.server is None:
            return []
        return list(self.server.seen)

    def url(self, token):
        return f"http://{self.public}:{self.port}/{token}"

    def start(self):
        if self.server is None:
            return self
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        if self.server is None:
            return
        if self._thread is not None:
            self.server.shutdown()
        self.server.server_close()
