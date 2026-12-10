"""Management sign-in for the retained local gateway. Private policy and Vault keys stay on the client."""
import base64
from contextlib import closing
from dataclasses import dataclass
import hashlib
from http.cookies import SimpleCookie
import json
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import time
import threading

sys.path.insert(0, "/persistent")
import server as persistent
from session import Denial, Directory, Refused, check, jwt, rt
from protocol import proof_public, thumbprint
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

CHALLENGE_SECONDS = 60
SESSION_SECONDS = 900
FLOW = "kg-management-login-v1"
PAGE = "__Host-kg-mgmt-page"
SESSION = "__Host-kg-mgmt"
BASE = "/management/"


def wire(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def hashed(value):
    return digest(value.encode())


def signature(key, value, compact):
    check(isinstance(compact, str) and len(compact) == 86, "invalid-confirmation")
    raw = base64.b64decode(compact + "==", altchars=b"-_", validate=True)
    check(len(raw) == 64, "invalid-confirmation")
    encoded = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    key.verify(encoded, wire(value), ec.ECDSA(hashes.SHA256()))


@dataclass
class Pending:
    page: str
    tab: str
    until: int
    challenge: list | None = None
    confirmed_sid: str | None = None


class ManagementMixin:
    def __enter__(self):
        super().__enter__()
        pins = json.loads(Path("/management-public.json").read_bytes())
        manifest = pins["binding"]
        identity = persistent.durable_identity()
        self.management_scope = dict(deployment=identity["deployment"], source=identity["source"],
                          owner=self.gateway.owner, vault=identity["vault"])
        check(set(manifest) == {*self.management_scope, "schema", "device", "policyKey", "deviceKey"}
              and all(manifest[k] == v for k, v in self.management_scope.items())
              and manifest["schema"] == "kg-management-install-v1", "installation-scope")
        first, = self.state()["linked"]
        device_key = proof_public(manifest["deviceKey"])
        self.management_device = manifest["device"]
        check(first["publicKeyJkt"] == self.management_device == thumbprint(device_key), "installation-owner")
        signature(device_key, manifest, pins["deviceSignature"])
        self.policy_key = proof_public(manifest["policyKey"])
        with self.directory.transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS management_binding(id INTEGER PRIMARY KEY CHECK(id=1), digest TEXT NOT NULL)")
            pin = digest(wire(manifest))
            db.execute("INSERT OR IGNORE INTO management_binding VALUES(1,?)", (pin,))
            check(db.execute("SELECT digest FROM management_binding WHERE id=1").fetchone()[0] == pin,
                  "management-binding-changed")
        # Signed expiry has epoch units; monotonic elapsed time prevents wall-clock rollback.
        self.tx_lock = threading.RLock()
        self.management_clock_origin = time.time() - time.monotonic()
        self.pending = {}
        self.admin_sessions = {}
        self.issued = self.deliveries = 0
        return self

    def now(self):
        return int(self.management_clock_origin + time.monotonic())

    def start_login(self, tab):
        now = self.now()
        self.pending = {key: value for key, value in self.pending.items() if value.until > now}
        check(len(self.pending) < 128, "management-busy")
        request, page = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.pending[request] = Pending(hashed(page), hashed(tab), now + CHALLENGE_SECONDS)
        # The page may wait up to 60 s to request the challenge. The challenge then has
        # its own 60 s life. The private page cookie must cover both intervals.
        return {"request": request}, (PAGE, page, 2 * CHALLENGE_SECONDS)

    def open_request(self, request):
        pending = self.pending.get(request)
        check(pending is not None and self.now() < pending.until, "invalid-or-expired-login")
        return pending

    def confirm_operation(self, db, action, body, headers):
        check(set(body) == ({"request"} if action == "challenge" else {"request", "proof"}), "request-fields")
        pending = self.open_request(body["request"])
        validate = self.authority.authorize("POST", rt.ORIGIN + BASE + action, headers)
        caller = validate()
        Directory.check_live(db, caller.thumb)
        check(caller.thumb == self.management_device, "unbound-management-device")
        # The gateway just validated the JWT, its device proof and the live OIDC session.
        token = headers["Authorization"].partition(" ")[2]
        sid = jwt.decode(token, options={"verify_signature": False})["sid"]
        check(self.policy.decide(sid, caller.thumb, "per-use", int(time.time()), None, None) == "allow",
              "required-mfa-session")
        if action == "challenge":
            check(pending.challenge is None, "challenge-already-issued")
            pending.until = self.now() + CHALLENGE_SECONDS
            pending.challenge = [FLOW, self.management_scope["deployment"], self.management_scope["source"], caller.vault, caller.owner,
                                 caller.thumb, "management-login", body["request"], digest(wire([pending.page,pending.tab])), hashed(sid),
                                 pending.until, secrets.token_urlsafe(32)]
            return {"challenge": pending.challenge}
        check(pending.challenge is not None and pending.confirmed_sid is None
              and pending.challenge[9] == hashed(sid), "different-or-consumed-session")
        signature(self.policy_key, pending.challenge, body["proof"])
        validate()
        check(self.now() < pending.until, "invalid-or-expired-login")
        pending.confirmed_sid = sid
        return {"confirmed": True}

    def claim(self, db, body, page, tab):
        check(set(body) == {"request"}, "request-fields")
        request = body["request"]
        pending = self.open_request(request)
        check(page and secrets.compare_digest(pending.page, hashed(page)) and
              secrets.compare_digest(pending.tab, hashed(tab)) and pending.confirmed_sid, "unconfirmed-page")
        Directory.check_live(db, self.management_device)
        sid = pending.confirmed_sid
        session = self.gateway.sessions.get(sid)
        now_idp = int(time.time())
        check(session and session.owner == self.management_scope["owner"]
              and session.deployment == self.management_scope["deployment"] and session.device == self.management_device
              and now_idp < min(session.until, session.mfa_until)
              and self.policy.decide(sid, self.management_device, "per-use", now_idp, None, None) == "allow",
              "management-originating-session-expired")
        now = self.now()
        self.admin_sessions = {key: row for key,row in self.admin_sessions.items() if row[0] > now}
        check(len(self.admin_sessions) < 128, "management-busy")
        handle = secrets.token_urlsafe(32)
        self.admin_sessions[hashed(handle)] = (now + SESSION_SECONDS, pending.tab)
        del self.pending[request]
        self.issued += 1
        return ({"issued": now, "expires": now + SESSION_SECONDS, "request": request},
                (SESSION, handle, SESSION_SECONDS))

    def current(self, db, handle, tab):
        check(bool(handle), "management-session-required")
        key = hashed(handle)
        row = self.admin_sessions.get(key)
        check(row and self.now() < row[0] and secrets.compare_digest(row[1], hashed(tab)), "management-session-unavailable")
        Directory.check_live(db, self.management_device)
        return key


class ManagementHandlerMixin:
    def tab_proof(self):
        # Cookies on loopback are shared across ports. The initiating page also owns an
        # origin-scoped, in-memory secret, sent only to its own pinned endpoint.
        tab = self.headers.get("X-Kagishiro-Page", "")
        check(re.fullmatch(r"[A-Za-z0-9_-]{43}", tab), "page-binding-required")
        return tab

    def cookie(self, name):
        jar = SimpleCookie()
        jar.load(self.headers.get("Cookie", ""))
        return jar[name].value if name in jar else ""

    def management_reply(self, data, cookie=None):
        if cookie is None:
            return self.send(200, data)
        name, value, age = cookie
        payload = wire(data)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Set-Cookie", f"{name}={value}; Path=/; Max-Age={age}; Secure; HttpOnly; SameSite=Strict")
        self.end_headers()
        self.wfile.write(payload)

    def dispatch(self):
        if self.server.control:
            return super().dispatch()
        app = self.server.app
        # Historic Portal operations still require their own Owner and signed-operation checks.
        # They must also pass the new management gate. They cannot open an independent weaker session.
        if self.path in ("/login", "/prepare", "/apply"):
            try:
                with app.tx_lock:
                    with app.directory.transaction() as db:
                        app.current(db, self.cookie(SESSION), self.tab_proof())
                    return super().dispatch()
            except (Refused, Denial, sqlite3.Error):
                return self.send(403, {"error": "management-refused"})
        if not self.path.startswith(BASE):
            return super().dispatch()
        try:
            action = self.path[len(BASE):]
            method = "GET" if action == "devices" else "POST"
            check(action in ("start", "challenge", "confirm", "claim", "devices", "logout") and
                  self.command == method and app.gateway.admit("127.0.0.1"), "admission")
            origin = self.headers.get("Origin")
            if action in ("challenge", "confirm"):
                # Only device-bound, signed requests use these two routes. Cross-site cookies grant them no access.
                check(origin == rt.ORIGIN or re.fullmatch(r"chrome-extension://[a-p]{32}", origin or ""), "origin")
            else:
                # A browser can omit Origin on a same-origin GET; a cross-site fetch cannot read the reply.
                check(origin == rt.ORIGIN or (method == "GET" and origin is None), "origin")
            body = {}
            if method == "POST":
                check(self.headers.get_content_type() == "application/json" and
                      0 < int(self.headers.get("Content-Length", "0")) <= 8192, "request-format")
                body = self.payload()
            with app.tx_lock, app.directory.transaction() as db:
                if action == "start":
                    check(not body, "request-fields")
                    return self.management_reply(*app.start_login(self.tab_proof()))
                if action in ("challenge", "confirm"):
                    return self.management_reply(app.confirm_operation(db, action, body, self.headers))
                if action == "claim":
                    return self.management_reply(*app.claim(db, body, self.cookie(PAGE), self.tab_proof()))
                key = app.current(db, self.cookie(SESSION), self.tab_proof())
                if action == "logout":
                    check(not body, "request-fields")
                    del app.admin_sessions[key]
                    return self.management_reply({"loggedOut": True}, (SESSION, "", 0))
                devices = Directory.snapshot(db, app.management_device)["devices"]
                app.deliveries += 1
                return self.management_reply({**app.management_scope, "devices": devices})
        except (Denial, Refused, InvalidSignature, ValueError, KeyError, TypeError, sqlite3.Error, persistent.session.ApiError):
            return self.send(403, {"error": "management-refused"})

    do_GET = do_POST = do_PUT = dispatch


class Management(ManagementMixin, persistent.Application):
    pass


class Handler(ManagementHandlerMixin, persistent.Handler):
    pass


def serve(app=Management, handler=Handler):
    with persistent.fence.lease():
        persistent.fence.check_source()
        rt.serve(app, handler)


if __name__ == "__main__":
    serve()
