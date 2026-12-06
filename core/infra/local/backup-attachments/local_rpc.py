"""Unpublished local test endpoints. Each service owns its socket volume."""
import http.client
import json
import socket
import socketserver
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from api import wire


class Connection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=120)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class Rejected(Exception):
    def __init__(self, status, reason):
        self.status, self.reason = status, reason


def rpc(endpoint, path, payload):
    con = Connection(endpoint)
    try:
        con.request("POST", path, body=wire(payload))
        reply = con.getresponse()
        return reply.status, json.loads(reply.read())
    finally:
        con.close()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def dispatch(self):
        try:
            status, result = self.server.action(self)
        except Rejected as exc:
            status, result = exc.status, {"error": exc.reason}
        data = wire(result)
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_PUT = dispatch

    def length(self, maximum):
        supplied = self.headers.get("Content-Length", "")
        if not supplied.isdecimal() or len(supplied) > 10 or int(supplied) > maximum:
            raise Rejected(413, "length")
        return int(supplied)

    def payload(self):
        return json.loads(self.rfile.read(self.length(400 * 1024)))


def serve(endpoint, action):
    Path(endpoint).unlink(missing_ok=True)
    with socketserver.UnixStreamServer(endpoint, Handler) as server:
        server.action = action
        server.serve_forever()
