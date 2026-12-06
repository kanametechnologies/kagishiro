"""SP05-05 local Portal; Owner session and each device-signed operation are checked separately."""
from contextlib import closing
from http.cookies import SimpleCookie
from pathlib import Path
import http.client
import json
import secrets
import socket
import sys
import threading
import time
import jwt

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "core/infra/local/rancher"))
import runtime as rt
from protocol import check, Denial, proof_public, thumbprint, verify_signed
from directory import Directory, Refused, device_id, request_id
from receiver import dispatch


class Portal(rt.PersistentStack):
    def __enter__(self):
        super().__enter__()
        self.directory = Directory(rt.DATA / "devices.sqlite")
        self.requests = {}
        self.drop_once = None
        stop = threading.Event()
        worker = threading.Thread(target=dispatch, args=(self.directory, stop), daemon=True)
        worker.start()
        self.clean.callback(worker.join)
        self.clean.callback(stop.set)
        return self

    def admin(self, op, body):
        if op == "fixture":
            try:
                return {"event": self.directory.seed(body["a"], body["b"], body["c"])}
            except Refused as exc:
                raise Denial("fixture-refused") from exc
        if op == "drop-next":
            request_id(body["op"])
            self.drop_once = body["op"]
            return {"armed": True}
        return super().admin(op, body)

    def prepare(self, cookie, actor, body):
        allowed = {"action","target","name","op"}
        check(set(body) == allowed and all(isinstance(body[k], str) for k in allowed), "invalid-request")
        action = body["action"]
        check(action in ("list","lookup","rename","revoke"),"invalid-action")
        if action != "list":
            request_id(body["op"])
        if action in ("rename","revoke"):
            device_id(body["target"])
        check(len(body["name"]) <= 80 and (action == "rename" or not body["name"]), "invalid-name")
        if action in ("list","lookup"):
            check(not body["target"] and (action != "list" or not body["op"]), "invalid-request")
        now = int(time.time())
        self.requests = {k:v for k,v in self.requests.items() if v[0]["expires"] > now}
        check(len(self.requests) < 64,"too-many-requests")
        context = {**body, "device": actor, "deployment": rt.stack.DEPLOYMENT, "owner": self.identity.subject,
                   "origin": rt.ORIGIN, "nonce": secrets.token_urlsafe(24), "expires": now + 90}
        self.requests[context["nonce"]] = (context, cookie)
        return context

    def apply_proof(self, cookie, actor, body):
        nonce, proof = body["nonce"], body["proof"]
        entry = self.requests.pop(nonce, None)
        check(entry and entry[1] == cookie and entry[0]["expires"] > int(time.time()),"unknown-request")
        context = entry[0]
        key = proof_public(jwt.get_unverified_header(proof).get("jwk"))
        check(thumbprint(key) == context["device"] == actor,"device-mismatch")
        claims = verify_signed(proof,key,"device-management+jwt",actor,rt.ORIGIN,["intent"])
        check(claims["intent"] == context and claims["exp"] == context["expires"],"intent-mismatch")
        return self.directory.apply(actor, *(context[k] for k in ("action","target","name","op")))


class Handler(rt.Handler):
    def asset(self, name):
        mime = {".html":"text/html",".js":"text/javascript",".css":"text/css"}[Path(name).suffix]
        payload = (HERE/name).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mime+"; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.end_headers()
        self.wfile.write(payload)

    def dispatch(self):
        if self.server.control or self.path == "/health":
            return super().dispatch()
        app = self.server.app
        try:
            with app.tx_lock:
                check(app.gateway.admit("127.0.0.1"),"admission")
                if self.command == "GET" and self.path == "/":
                    return self.asset("portal.html")
                if self.command == "GET" and self.path in ("/portal.js","/portal.css"):
                    return self.asset(self.path[1:])
                check(self.command == "POST" and self.headers.get("Origin") == rt.ORIGIN,"origin")
                check(self.headers.get_content_type() == "application/json","content-type")
                size = int(self.headers.get("Content-Length","0"))
                check(0 < size <= 16384, "size")
                body = json.loads(self.rfile.read(size))
                if self.path == "/login":
                    actor = body["device"]
                    device_id(actor)
                    with closing(app.directory.connect()) as db:
                        app.directory.active(db,actor)
                    result = app.login(body)
                    app.actor = actor
                    app.requests.clear()
                    return self.send(200,result,cookie=app.ticket)
                jar = SimpleCookie()
                jar.load(self.headers.get("Cookie",""))
                ticket = jar[rt.COOKIE].value if rt.COOKIE in jar else None
                app.assert_owner(ticket)
                if self.path == "/prepare":
                    return self.send(200,app.prepare(ticket,app.actor,body))
                check(self.path == "/apply","route")
                result = app.apply_proof(ticket,app.actor,body)
                receipt = result.get("receipt",{})
                if app.drop_once and receipt.get("op") == app.drop_once:
                    app.drop_once = None
                    self.close_connection = True
                    return
                return self.send(200,result)
        except (Refused, Denial, ValueError, TypeError, KeyError, AssertionError, jwt.PyJWTError):
            self.send(403,{"error":"refused"})

    do_GET = do_POST = dispatch


def control(op):
    payload = sys.stdin.buffer.read(32769)
    with closing(http.client.HTTPConnection("localhost",timeout=8)) as conn:
        conn.sock = socket.socket(socket.AF_UNIX)
        conn.sock.connect(rt.CONTROL)
        conn.request("POST","/"+op,payload or b"{}",{"Content-Type":"application/json"})
        response = conn.getresponse()
        print(response.read().decode())
        return int(response.status != 200)


if __name__ == "__main__":
    if len(sys.argv) == 2:
        sys.exit(control(sys.argv[1]))
    rt.serve(Portal,Handler)
