"""Read a signed SP04 file backup for an active device. No primary volume or writer credential."""
import base64
from contextlib import closing
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import sqlite3
import sys

sys.path[:0]=["/backup","/app/core/auth/device-proof-lab","/registry-code"]
from api import checked, verify_receipt, wire
from directory import Directory, Refused, utc
from protocol import verify_proof, RecentIds, Denial

SOCKET="/tmp/restore.sock"
seen=RecentIds()


class Restore(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def reply(self,status,value):
        payload=wire(value)
        self.send_response(status)
        self.send_header("Content-Length",str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
        self.wfile.flush()

    def do_GET(self):
        try:
            match=re.fullmatch(r"/disaster/versions/([1-9][0-9]{0,10})/([A-Za-z0-9_-]{1,128})/([1-9][0-9]{0,10})",self.path)
            if not match:
                return self.reply(404,{"error":"unknown-version"})
            actor=verify_proof(self.headers.get("DPoP"),"GET",os.environ["PUBLIC_ORIGIN"]+self.path,None,seen)
            seq,item,version=match.groups()
            with closing(sqlite3.connect("file:/freshness/devices.sqlite?mode=ro",uri=True)) as db, db:
                db.row_factory=sqlite3.Row
                db.execute("BEGIN")
                try:
                    Directory.check_live(db,actor)
                except Refused as refusal:
                    if str(refusal)=="device-revoked":
                        event=db.execute("SELECT event_id,seq,target FROM events WHERE target=? AND kind='revoked'",(actor,)).fetchone()
                        # Only this verifier can publish to this private volume. Keep the receipt across reader restart.
                        receipt={**dict(event),"route":"disaster-read","observed":utc()}
                        target=Path("/observations")/event["event_id"]
                        tmp=target.with_suffix(".tmp")
                        tmp.write_bytes(wire(receipt))
                        tmp.replace(target)
                    raise
                receipt=verify_receipt(checked("GET","/versions/"+seq))
                m=receipt["manifest"]
                if (m["item"],m["version"],m["seq"])!=(item,int(version),int(seq)):
                    raise ValueError("version-binding")
                ref,=(r for r in m["objects"] if r["kind"]=="item")
                data=checked("GET","/versions/"+seq+"/objects/"+ref["sha256"])
                if len(data)!=ref["size"] or hashlib.sha256(data).hexdigest()!=ref["sha256"]:
                    raise ValueError("object-binding")
                return self.reply(200,{"id":item,"version":m["version"],"manifest":receipt["sha256"],
                    "ciphertextSha256":ref["sha256"],"ciphertext":base64.b64encode(data).decode()})
        except (Refused,Denial) as exc:
            self.reply(403,{"error":str(exc)})
        except (ValueError,OSError,RuntimeError,sqlite3.Error,KeyError) as exc:
            self.reply(503,{"error":"backup-or-authority-unavailable"})


if __name__=="__main__":
    if sys.argv[1:]==["request"]:
        packet=json.load(sys.stdin)
        with closing(http.client.HTTPConnection("localhost",timeout=5)) as conn:
            conn.sock=socket.socket(socket.AF_UNIX)
            conn.sock.connect(SOCKET)
            conn.request("GET",packet["path"],headers={"DPoP":packet["proof"]})
            response=conn.getresponse()
            print(json.dumps({"status":response.status,"data":json.loads(response.read())}))
    else:
        Path(SOCKET).unlink(missing_ok=True)
        with socketserver.UnixStreamServer(SOCKET,Restore) as server:
            server.serve_forever()
