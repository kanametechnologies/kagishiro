"""Disposable synthetic website with one successful password change per acceptance run."""
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs


class Site(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/count":
            self.reply(200, json.dumps({"accepted": self.server.accepted}).encode())
        elif self.path == "/":
            self.reply(200, b'<form method="POST"><input type="password" name="new" required><button>Change</button></form>')
        else:
            self.reply(404, b"")

    def do_POST(self):
        if self.path != "/" or self.server.accepted:
            self.reply(409, b""); return
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= 2048:
            self.reply(400, b""); return
        value = parse_qs(self.rfile.read(size).decode()).get("new", [""])[0]
        if not hmac.compare_digest(hashlib.sha256(value.encode()).hexdigest(), os.environ["EXPECTED_DIGEST"]):
            self.reply(400, b""); return
        self.server.accepted += 1
        self.reply(200, b'<p id="accepted">1</p>')


with HTTPServer(("0.0.0.0", 8099), Site) as server:
    server.accepted = 0
    server.serve_forever()
