#!/usr/bin/env python3
"""Stub USB catalog for offline CLI tests (scripts/check-integrity.sh).

Serves /api/install from pre-rendered fixture scripts (see
render-fixture-install.mjs) and /api/version. Prints the bound port on
stdout, then serves until killed. Never touches the real catalog.

Optionally serves /engines/<file> from ENGINES_DIR (signed engine bootstrap).

Usage: python3 stub-catalog.py SCRIPT_DIR [ENGINES_DIR]
"""
import json
import os
import re
import socketserver
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

SCRIPT_DIR = Path(sys.argv[1])
ENGINES_DIR = Path(sys.argv[2]) if len(sys.argv) > 2 else None

# Everything this stub puts on disk comes from a URL (query string or path),
# so no value may ever be joined into a path unchecked: a request like
# /api/install?target=../../..&slug=x would otherwise serve any file the test
# runner can read. Names are matched against an allowlist AND the resolved
# path is required to stay directly inside its root, because the allowlist
# alone cannot see symlinks planted in the fixture directory.
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def safe_child(root, name):
    """Return the regular file `root/name`, or None when it is unsafe.

    Rejects: non-allowlisted names (so "..", absolute paths, "/" and "\\"
    never reach the join), symlinks (which could point outside the root) and
    anything whose resolved path is not a direct child of the resolved root.
    """
    if not isinstance(name, str) or not SAFE_NAME.match(name):
        return None
    try:
        root_resolved = root.resolve(strict=True)
        candidate = root / name
        if candidate.is_symlink():
            return None
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if resolved.parent != root_resolved or not resolved.is_file():
        return None
    return resolved


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/api/version":
            body = json.dumps({"current": "9.9.9"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        if url.path == "/api/install":
            q = parse_qs(url.query)
            target = q.get("target", ["generic"])[0]
            slug = q.get("slug", [None])[0]
            name = f"install-{target}-{slug}.sh" if slug \
                else f"install-{target}-full.sh"
            path = safe_child(SCRIPT_DIR, name)
            if path is None:
                self.send_response(404)
                self.end_headers()
                return
            body = path.read_bytes()
            sigfile = Path(str(path) + ".sig")
            sig = sigfile.read_text().strip() if sigfile.is_file() else None
            if os.environ.get("STUB_TAMPER") == "1":
                body += b"\n# tampered in transit\n"  # signature no longer matches
            self.send_response(200)
            self.send_header("Content-Type", "text/x-shellscript")
            if sig:
                self.send_header("X-USB-Signature", sig)
            self.end_headers()
            self.wfile.write(body)
            return
        if url.path.startswith("/engines/") and ENGINES_DIR is not None:
            name = url.path[len("/engines/"):]
            path = safe_child(ENGINES_DIR, name)
            if path is not None:
                body = path.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.end_headers()
                self.wfile.write(body)
                return
        self.send_response(404)
        self.end_headers()

    def log_message(self, *args):
        pass


class QuickServer(ThreadingHTTPServer):
    # http.server.HTTPServer.server_bind() resolves the bind address with
    # socket.getfqdn(), a reverse-DNS lookup that can hang for many seconds on
    # macOS CI runners - the port was never printed and the suite gave up.
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port


server = QuickServer(("127.0.0.1", 0), Handler)
print(server.server_address[1], flush=True)
server.serve_forever()