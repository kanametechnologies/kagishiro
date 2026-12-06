"""Acceptance-only process wrapper. Pause the real worker at one wire/SQLite boundary."""
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0,"/worker")
import worker
from api import Connection, sha

actor = os.environ.get("TEST_ACTOR","worker")
control = Path("/control")
original_upload = worker.upload
original_settle = worker.settle


def action():
    path = control/(actor+".arm")
    return json.loads(path.read_text()) if path.exists() else {}


def wait(controller, **observation):
    marker = control/(actor+".hit")
    data = {"atNs":time.time_ns(),"monotonicNs":time.monotonic_ns(),**controller,**observation}
    tmp = marker.with_suffix(".tmp")
    tmp.write_text(json.dumps(data))
    tmp.replace(marker)
    while (control/(actor+".arm")).exists():
        time.sleep(0.025)


def upload(path, body):
    armed = action()
    mode = armed.get("mode")
    if mode == "before-manifest" and path == "/versions/"+str(armed.get("seq")):
        wait(armed,path=path,manifestSha256=sha(body),objects=json.loads(body)["objects"])
    partial = mode == "half-object" and path.startswith("/objects/")
    pending_ack = mode in ("drop-response","late-response") and path == "/versions/"+str(armed.get("seq"))
    if not (partial or pending_ack):
        return original_upload(path,body)
    conn = Connection("localhost",timeout=60)
    try:
        conn.putrequest("PUT",path)
        conn.putheader("Content-Length",str(len(body)))
        conn.putheader("Authorization","Bearer "+Path("/role/token").read_text())
        conn.endheaders()
        count = len(body)//2 if partial else len(body)
        conn.send(body[:count])
        wait(armed,path=path,bodyBytes=len(body),sentBytes=count,requestSha256=sha(body),
             applicationReadResponse=False)
        if partial:
            conn.send(body[count:])
        response = conn.getresponse()
        if response.status not in (200,201):
            raise RuntimeError(f"destination HTTP {response.status}")
        return response.status,response.read()
    finally:
        conn.close()


def settle(db,seq,digest,status):
    armed = action()
    if armed.get("mode")=="before-settlement" and seq==armed["seq"]:
        wait(armed,signedReceiptVerified=True,sha256=digest,httpStatus=status)
    return original_settle(db,seq,digest,status)


if __name__=="__main__":
    worker.upload = upload
    worker.settle = settle
    worker.main()
