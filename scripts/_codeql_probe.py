"""Deliberate vulnerability: only used to observe how a CodeQL finding is
reported on a pull request. Never merged."""

import os
from http.server import BaseHTTPRequestHandler


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        name = self.path.lstrip("/")
        path = os.path.join("/srv/reports", name)
        with open(path, encoding="utf-8") as handle:
            body = handle.read().encode("utf-8")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)
