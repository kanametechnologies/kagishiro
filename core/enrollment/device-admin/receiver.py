"""Local notification receiver; unique event IDs make redelivery idempotent."""
from contextlib import closing
import http.client
import json
import os
import re
from pathlib import Path
import socket
import socketserver
import sqlite3
from http.server import BaseHTTPRequestHandler
from directory import request_id, Refused


SOCKET = "/notifications/receiver.sock"
DATABASE = "/inbox/received.sqlite"


class Inbox(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        try:
            size = int(self.headers["Content-Length"])
            if self.path != "/deliver" or not 0 < size < 512:
                raise ValueError
            packet = json.loads(self.rfile.read(size))
            event_id, kind = packet["event_id"], packet["kind"]
            # SP05-06 paired receipts already use 128-bit lowercase hex IDs.
            # Preserve their exact IDs for idempotent redelivery of existing events.
            if kind != "paired" or not isinstance(event_id,str) or not re.fullmatch(r"[0-9a-f]{32}",event_id):
                request_id(event_id)
            if set(packet) != {"event_id","kind"} or kind not in ("paired","revoked"):
                raise ValueError
            with closing(sqlite3.connect(DATABASE)) as db, db:
                db.execute("""INSERT INTO received VALUES(?,?,'delivered',1)
                    ON CONFLICT(event_id) DO UPDATE SET count=count+1 WHERE kind=excluded.kind""", (event_id,kind))
                if db.execute("SELECT kind FROM received WHERE event_id=?", (event_id,)).fetchone()[0] != kind:
                    raise ValueError
            payload = json.dumps(packet).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except (ValueError, KeyError, TypeError, Refused):
            self.send_error(400)


def deliver(event):
    with closing(http.client.HTTPConnection("localhost", timeout=2)) as conn:
        conn.sock = socket.socket(socket.AF_UNIX)
        conn.sock.settimeout(2)
        conn.sock.connect(SOCKET)
        conn.request("POST", "/deliver", json.dumps(event).encode(), {"Content-Type":"application/json"})
        reply = conn.getresponse()
        return reply.status == 200 and json.loads(reply.read()) == event


def dispatch(directory, stopped):
    while not stopped.is_set():
        event = directory.pending_notification()
        if event:
            try:
                if deliver(event):
                    directory.delivered(event["event_id"])
                    continue
            except (OSError, ValueError, http.client.HTTPException):
                pass
        stopped.wait(0.25)


if __name__ == "__main__":
    os.umask(0o077)
    with closing(sqlite3.connect(DATABASE)) as db:
        db.execute("CREATE TABLE IF NOT EXISTS received(event_id TEXT PRIMARY KEY,kind TEXT,status TEXT,count INTEGER)")
    Path(SOCKET).unlink(missing_ok=True)
    with socketserver.UnixStreamServer(SOCKET, Inbox) as server:
        server.serve_forever()
