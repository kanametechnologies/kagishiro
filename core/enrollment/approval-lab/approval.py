"""Single-Owner first-device approval experiment. Each deployment has two loopback TLS listeners."""
import html
import json
import secrets
import sys
import threading
import time
from contextlib import ExitStack
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from cryptography import x509

LAB = Path(__file__).resolve().parent
PROOF_LAB = LAB.parents[1] / "auth" / "device-proof-lab"
sys.path.insert(0, str(PROOF_LAB))
from local_tls import LocalTLS
from protocol import (Denial, ISSUER, check, issue, jwk, new_key, proof_public,
                      thumbprint, verify_signed)

OWNER = "owner-fixture"
PURPOSE = "first-device"
PROTOCOL = "kagishiro-enroll-v1"
TTL = 90


def instant():
    return int(time.time())


def page(title, values, controls=""):
    rows = "".join(f"<dt>{html.escape(k)}</dt><dd>{html.escape(str(v))}</dd>" for k, v in values.items())
    return ('<!doctype html><html lang="zh-Hant"><meta charset="utf-8">'
            f'<title>{html.escape(title)}</title><h1>{html.escape(title)}</h1><dl>{rows}</dl>{controls}</html>')


class Deployment:
    def __init__(self, name, idp_public):
        self.name = name
        self.idp = idp_public
        self.tls = LocalTLS()
        self.admin_context, admin_public = self.tls.devices["alpha"]
        self.admin_thumb = thumbprint(admin_public)
        self.identity = new_key()
        self.lock = threading.Lock()
        self.cleanup = ExitStack()
        self.nonces, self.sessions, self.pending, self.grants = {}, {}, {}, {}
        self.vault_sessions = set()
        self.events = []
        self.cookie_name = "enroll_" + name

    def __enter__(self):
        try:
            self.public_url = self.listen("portal")
            self.admin_url = self.listen("management")
        except BaseException:
            self.cleanup.close()
            raise
        return self

    def __exit__(self, *args):
        self.cleanup.close()

    def listen(self, role):
        class Handler(Endpoint):
            pass
        Handler.deployment, Handler.role = self, role
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.cleanup.callback(server.server_close)
        server.socket = self.tls.server.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
        thread.start()
        self.cleanup.callback(thread.join)
        self.cleanup.callback(server.shutdown)
        return f"https://127.0.0.1:{server.server_port}"

    def descriptor(self):
        return dict(deployment=self.name, portal=self.public_url, gateway=self.public_url,
                    issuer=ISSUER, protocol=PROTOCOL)

    def login(self, identity, nonce):
        end = self.nonces.pop(nonce, 0)
        check(instant() < end, "login-challenge-not-live")
        claims = verify_signed(identity, self.idp, "JWT", ISSUER, self.public_url,
                               ["sub", "nonce", "amr", "auth_time", "purpose", "deployment"])
        check(claims["nonce"] == nonce and claims["purpose"] == PURPOSE
              and claims["deployment"] == self.name, "login-context")
        check(isinstance(claims["amr"], list) and type(claims["auth_time"]) is int, "login-claims")
        handle = secrets.token_urlsafe(32)
        self.sessions[handle] = claims
        return handle

    def owner(self, handle):
        claims = self.sessions.get(handle)
        check(claims is not None and instant() < claims["exp"], "owner-session-required")
        check(claims["sub"] == OWNER, "designated-owner-mismatch")
        check("mfa" in claims["amr"] and claims["auth_time"] <= instant() < claims["auth_time"] + 300,
              "fresh-mfa-required")
        return claims

    def new_request(self, candidate, intended_key=None):
        rid = secrets.token_hex(12)
        req = dict(request=rid, deployment=self.name, owner=OWNER, issuer=ISSUER, purpose=PURPOSE,
                   expiry=instant()+TTL, candidate=candidate)
        self.pending[rid] = {"request": req, "device": None, "intendedKey": intended_key}
        return req

    def binding(self, rid):
        entry = self.pending.get(rid)
        check(entry is not None, "unknown-request")
        check(instant() < entry["request"]["expiry"], "expired-request")
        return entry

    def challenge(self, rid):
        entry = self.binding(rid)
        check(entry["device"] is None, "already-bound")
        challenge = secrets.token_urlsafe(32)
        entry["challenge"] = challenge
        return dict(**entry["request"], challenge=challenge)

    def attach(self, data):
        entry = self.binding(data["request"])
        check(entry["device"] is None, "already-bound")
        key = proof_public(data["key"])
        fingerprint = thumbprint(key)
        check(entry["intendedKey"] in (None, fingerprint), "reserved-device-mismatch")
        proof = verify_signed(data["proof"], key, "enroll-device+jwt", fingerprint,
                              self.public_url, ["challenge", "context", "display"])
        check(entry.get("challenge") and proof["challenge"] == entry["challenge"]
              and proof["context"] == entry["request"], "device-proof-mismatch")
        check(isinstance(proof["display"], str) and len(proof["display"]) <= 80, "device-label")
        entry.pop("challenge")
        entry["device"] = fingerprint
        entry["display"] = proof["display"]
        return dict(request=data["request"], fingerprint=fingerprint)

    def screen(self, rid):
        entry = self.binding(rid)
        req = entry["request"]
        check(entry["device"] is not None, "pending-device")
        values = {"部署": self.name, "Owner": OWNER, "用途": PURPOSE, "請求": rid,
                  "設備名稱": entry["display"], "設備公鑰指紋": entry["device"], "截止 Unix 秒": req["expiry"]}
        form = (f'<form action="/approve" method="post"><input type="hidden" name="request" value="{rid}">'
                '<label>輸入設備畫面顯示的請求編號<input name="observedRequest" required></label>'
                '<label>輸入設備畫面顯示的公鑰指紋<input name="observedKey" required></label>'
                '<button>核准首台設備</button></form>')
        return page("核對首台設備", values, form)

    def approve(self, data):
        entry = self.binding(data["request"])
        check(data["observedRequest"] == data["request"] and entry["device"] is not None
              and data["observedKey"] == entry["device"], "owner-device-comparison-failed")
        rid = data["request"]
        check(rid not in self.grants, "already-approved")
        approved_at = instant()
        check(approved_at < entry["request"]["expiry"], "expired-request")
        receipt = {**entry["request"], "device": entry["device"], "approvedAt": approved_at}
        self.grants[rid] = receipt
        return receipt

    def active_grants(self):
        now = instant()
        return sum(receipt["approvedAt"] <= now < receipt["expiry"] for receipt in self.grants.values())


class Endpoint(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def serve(self):
        d = self.deployment
        path = urlsplit(self.path)
        kind = "application/json"
        cookie_out = None
        status = 200
        decision = "accepted"
        with d.lock:
            try:
                if self.role == "management":
                    cert = self.connection.getpeercert(binary_form=True)
                    check(cert and thumbprint(x509.load_der_x509_certificate(cert).public_key()) == d.admin_thumb,
                          "trusted-management-required")
                args = parse_qs(path.query)
                body = {}
                if self.command == "POST":
                    size = int(self.headers.get("Content-Length", 0))
                    check(0 < size <= 16384, "request-size")
                    wire = self.rfile.read(size).decode()
                    if self.headers.get_content_type() == "application/x-www-form-urlencoded":
                        body = {k: v[0] for k, v in parse_qs(wire).items() if len(v) == 1}
                    else:
                        body = json.loads(wire)
                    check(isinstance(body, dict), "invalid-body")
                cookies = SimpleCookie()
                cookies.load(self.headers.get("Cookie", ""))
                handle = cookies[d.cookie_name].value if d.cookie_name in cookies else None
                route = (self.role, self.command, path.path)
                if route == ("management", "GET", "/trust"):
                    result = {**d.descriptor(), "identity": jwk(d.identity.public_key())}
                elif route == ("portal", "POST", "/identity"):
                    result = {"attestation": issue(d.identity, "deployment+jwt", d.name, "enrol-client",
                                                  challenge=body["challenge"], descriptor=d.descriptor())}
                elif route == ("portal", "POST", "/login/start"):
                    nonce = secrets.token_urlsafe(24)
                    d.nonces[nonce] = instant()+TTL
                    result = {"nonce": nonce}
                elif route == ("portal", "POST", "/login/finish"):
                    handle = d.login(body["identity"], body["nonce"])
                    cookie_out = f"{d.cookie_name}={handle}; Path=/; HttpOnly; Secure; SameSite=Strict"
                    result = {"signedIn": True}
                elif route == ("management", "POST", "/reserve"):
                    check(self.headers.get("Origin") == d.admin_url, "management-origin")
                    d.owner(handle)
                    intended = thumbprint(proof_public(body["intendedKey"]))
                    result = d.new_request("A", intended)
                elif route == ("portal", "POST", "/propose"):
                    result = d.new_request("B")
                elif route == ("portal", "POST", "/challenge"):
                    result = d.challenge(body["request"])
                elif route == ("portal", "POST", "/device"):
                    result = d.attach(body)
                elif route == ("management", "GET", "/requests"):
                    d.owner(handle)
                    options = "".join(f'<li><a href="/review?request={rid}">{html.escape(e["display"])} · '
                                      f'{rid} · {e["device"]}</a></li>' for rid, e in d.pending.items()
                                      if e["device"] and rid not in d.grants and instant() < e["request"]["expiry"])
                    kind = "text/html"
                    result = page("待批准設備", {"部署": d.name}, "<ul>"+options+"</ul>")
                elif route == ("management", "GET", "/review"):
                    d.owner(handle)
                    kind = "text/html"
                    result = d.screen(args["request"][0])
                elif route == ("management", "POST", "/approve"):
                    check(self.headers.get("Origin") == d.admin_url, "management-origin")
                    d.owner(handle)
                    receipt = d.approve(body)
                    kind = "text/html"
                    result = page("已核准首機", receipt)
                elif route == ("portal", "GET", "/vault"):
                    check(handle in d.vault_sessions, "vault-read-not-granted")
                    result = {"ciphertextVersion": 1}
                else:
                    raise Denial("unknown-route")
            except (KeyError, ValueError, TypeError, Denial) as e:
                decision = str(e) if isinstance(e, Denial) else "invalid-input"
                status = 403
                if path.path in ("/review", "/approve", "/requests"):
                    kind, result = "text/html", page("核准未完成", {"判定": decision})
                else:
                    result = {"decision": decision}
            d.events.append(dict(listener=self.role, path=path.path, result=decision, status=status))
        wire = (result if kind=="text/html" else json.dumps(result, ensure_ascii=False)).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind+"; charset=utf-8")
        self.send_header("Content-Length", str(len(wire)))
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Security-Policy","default-src 'none'; form-action 'self'; frame-ancestors 'none'")
        if cookie_out:
            self.send_header("Set-Cookie", cookie_out)
        self.end_headers()
        self.wfile.write(wire)

    do_GET = serve
    do_POST = serve
