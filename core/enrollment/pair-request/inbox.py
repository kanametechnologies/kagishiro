"""Local SMS or email test recipient. Delivery and private one-shot retrieval use different sockets."""
import json
import os
import socket
import socketserver
import sqlite3
import sys
import threading
import time
from pathlib import Path


def rpc(path, data):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(6)
        client.connect(path)
        client.sendall(json.dumps(data).encode() + b"\n")
        with client.makefile("rb") as stream:
            return json.loads(stream.readline(8192))


def serve(channel):
    messages = {}
    lock = threading.Lock()
    recipient = channel + "-registered-fixture"
    audit_file = "/inbox/delivery.sqlite"
    with sqlite3.connect(audit_file) as db:
        db.execute("CREATE TABLE IF NOT EXISTS delivered (seq INTEGER PRIMARY KEY, request TEXT UNIQUE NOT NULL, at_ns INTEGER NOT NULL)")

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            try:
                req = json.loads(self.rfile.readline(8192))
                with lock:
                    now = time.time()
                    for key in [k for k, v in messages.items() if v[0] <= now]:
                        del messages[key]
                    if self.server.admin:
                        if req["op"] == "audit":
                            with sqlite3.connect(audit_file) as db:
                                result = [{"channel":channel,"request":request,"recipient":recipient,
                                           "event":"delivered","sequence":seq,"timeNs":ns}
                                          for seq,request,ns in db.execute("SELECT * FROM delivered ORDER BY seq")]
                        elif req["op"] == "receive":
                            msg = messages.pop(req["request"], None)
                            result = {"code": msg[1] if msg else None}
                        else:
                            raise ValueError()
                    else:
                        if req.get("recipient") != recipient or req.get("expires", 0) <= now:
                            raise ValueError()
                        ident = req["request"]
                        with sqlite3.connect(audit_file) as db:
                            db.execute("INSERT INTO delivered(request,at_ns) VALUES(?,?)",(ident,time.time_ns()))
                        messages[ident] = (req["expires"], req["code"])
                        result = {"delivered":True}
            except (KeyError, ValueError, TypeError, sqlite3.Error):
                result = {"error":"recipient-refused"}
            self.wfile.write(json.dumps(result).encode()+b"\n")

    os.umask(0o077)
    public, private = "/inbox/send.sock", "/tmp/recipient.sock"
    for path in (public, private):
        Path(path).unlink(missing_ok=True)
    with socketserver.UnixStreamServer(public,Handler) as send, socketserver.UnixStreamServer(private,Handler) as read:
        read.admin, send.admin = True, False
        threading.Thread(target=read.serve_forever,daemon=True).start()
        send.serve_forever()


if __name__ == "__main__":
    if sys.argv[1] in ("sms","email"):
        serve(sys.argv[1])
    else:
        print(json.dumps(rpc("/tmp/recipient.sock",json.load(sys.stdin))))
