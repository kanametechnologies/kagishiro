"""Persistent, isolated local test deployment over the accepted SP03 enrollment/read services."""
import http.client
import ipaddress
import json
import os
import secrets
import socket
import socketserver
import ssl
import sys
import tempfile
import threading
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "enrollment/browser-stack-lab"))
import stack
from enrollment import Identity, Refusal, encoded
from protocol import Denial, ISSUER, check, new_key, proof_public, thumbprint, verify_proof

DATA = Path("/data")
CONTROL = "/tmp/owner.sock"
EDGE = "/edge/https.sock"
ORIGIN = "https://127.0.0.1:" + os.environ.get("KAGISHIRO_LOCAL_PORT", "18443")
COOKIE = "__Host-kagishiro"
PORTAL_FORM = """<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><title>Kagishiro 本地登入</title>
<h1>本機測試 Owner 登入</h1><p>部署 {deployment}</p><form action="/login" method="post">
<label>測試 Owner 登入碼 <input type="password" name="ownerCode" required></label>
<label>本次測試 MFA 碼 <input type="password" name="mfaCode" required></label>
<button>登入</button></form></html>"""


def credentials():
    """Provision the stable outer TLS trust anchor and the SP03 database-verification key together."""
    path = DATA / "identity.json"
    if not path.exists():
        if (DATA / "enrollment.sqlite").exists():
            raise ValueError("missing deployment identity for existing database")
        ca, leaf = new_key(), new_key()
        now = datetime.now(timezone.utc)
        dep = "local-" + secrets.token_hex(12)
        cn = lambda value: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])
        def certificate(key, subject):
            return (x509.CertificateBuilder().subject_name(cn(subject)).issuer_name(cn(dep))
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=365)))
        root = certificate(ca, dep).add_extension(x509.BasicConstraints(ca=True, path_length=0), True).sign(ca, hashes.SHA256())
        server = (certificate(leaf, "Kagishiro loopback").add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                  .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
                  .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False).sign(ca, hashes.SHA256()))
        pem = serialization.Encoding.PEM
        key_pem = lambda k: k.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        obj = dict(deployment=dep, ca=root.public_bytes(pem).decode(), certificate=server.public_bytes(pem).decode(),
                   tlsKey=key_pem(leaf), receiptKey=key_pem(Ed25519PrivateKey.generate()))
        tmp = path.with_suffix(".new")
        tmp.write_bytes(encoded(obj))
        os.replace(tmp, path)
    return json.loads(path.read_bytes())


class Gateway(stack.BrowserGateway):
    def device_at_gateway(self, mode, headers, leaf, path, method, access):
        check(mode == "A", "unsupported-device-mode")
        return verify_proof(headers.get("DPoP"), method, ORIGIN + path, access, self.proof_ids)


class PersistentStack(stack.Application):
    def __enter__(self):
        self.conf = credentials()
        stack.DEPLOYMENT = self.conf["deployment"]
        self.receipt_issuer = serialization.load_pem_private_key(self.conf["receiptKey"].encode(), None)
        final = DATA / "enrollment.sqlite"
        self.db = final
        if not final.exists():
            self.db = DATA / "enrollment.new"
            self.db.unlink(missing_ok=True)
            with self.store(provision=True):
                pass
            os.replace(self.db, final)
            self.db = final
        self.state()
        tmp = self.clean.enter_context(tempfile.TemporaryDirectory())
        self.gateway = self.clean.enter_context(Gateway(self, Path(tmp)))
        self.portal = self.clean.enter_context(stack.Portal(self, self.issuer.public_key()))
        self.manager = stack.portal_client.Browser(self.portal.admin_context)
        self.client = stack.portal_client.Browser(self.portal.tls.client_context())
        self.tx_lock = threading.Lock()
        self.ticket = self.login_until = self.codes = None
        return self

    def descriptor(self):
        ca = x509.load_pem_x509_certificate(self.conf["ca"].encode())
        return {"deployment": stack.DEPLOYMENT, "url": ORIGIN, "caSha256": ca.fingerprint(hashes.SHA256()).hex()}

    def assert_owner(self, ticket):
        check(isinstance(ticket, str) and self.ticket is not None and secrets.compare_digest(ticket, self.ticket)
              and time.time() < self.login_until, "owner-session-required")
        return self.portal.owner(self.manager.cookies.get(self.portal.cookie_name))

    def authenticate_owner(self, body, manager):
        codes = self.codes
        self.codes = None
        check(codes and time.time() < codes["until"] and
              all(isinstance(body.get(k), str) and secrets.compare_digest(body[k], codes[k]) for k in ("ownerCode", "mfaCode")),
              "owner-or-mfa-refused")
        stack.portal_client.login(manager, self.portal, self.issuer)
        claims = self.portal.owner(manager.cookies[self.portal.cookie_name])
        check("mfa" in claims["amr"], "mfa-required")
        return claims

    def login(self, body):
        claims = self.authenticate_owner(body,self.manager)
        self.ticket, self.login_until = secrets.token_urlsafe(32), claims["exp"]
        identity = Identity(ISSUER, claims["sub"], stack.DEPLOYMENT, claims["auth_time"], claims["exp"], b"")
        self.identity = replace(identity, signature=self.receipt_issuer.sign(identity.message()))
        self.owner_handle = secrets.token_urlsafe(32)
        linked = self.state()["linked"]
        if linked:
            self.request = linked[0]["request"]
        return {"owner": claims["sub"], "mfaVerified": True}

    def admin(self, op, body):
        if op == "codes":
            self.codes = {"ownerCode": secrets.token_urlsafe(15), "mfaCode": secrets.token_urlsafe(8),
                          "until": int(time.time()) + 90}
            return self.codes
        if op == "trust":
            return {**self.descriptor(), "caPem": self.conf["ca"]}
        if op == "status":
            return {**self.descriptor(), "counts": self.state()["counts"]}
        if op == "state":
            return self.state()
        self.assert_owner(self.ticket)
        if op == "reserve":
            public = proof_public(body["key"])
            req = self.manager.visit(self.portal.admin_url, "POST", "/reserve", {"intendedKey": body["key"]})
            self.request = req["request"]
            response = self.client.visit(self.portal.public_url, "POST", "/challenge", {"request": self.request})
            nonce = response.pop("challenge")
            check(response == req, "reservation-mismatch")
            return {"request": req, "challenge": nonce, "portal": self.portal.public_url, "key": thumbprint(public)}
        if op == "approve":
            return self.approve(body)["approval"]
        raise Denial("unknown-management-operation")


class Handler(BaseHTTPRequestHandler):
    server_version = "KagishiroLocal"

    def log_message(self, *args):
        pass

    def send(self, code, value, *, html=False, cookie=None):
        payload = value.encode() if html else encoded(value)
        self.send_response(code)
        self.send_header("Content-Type", ("text/html" if html else "application/json") + "; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'")
        if cookie:
            self.send_header("Set-Cookie", f"{COOKIE}={cookie}; Path=/; Secure; HttpOnly; SameSite=Strict")
        self.end_headers()
        self.wfile.write(payload)

    def dispatch(self):
        app = self.server.app
        try:
            size = int(self.headers.get("Content-Length", "0"))
            check(0 <= size <= 32768, "request-size")
            data = self.rfile.read(size)
            form = self.headers.get_content_type() == "application/x-www-form-urlencoded"
            body = ({k: values[0] for k, values in parse_qs(data.decode()).items()} if form else json.loads(data)) if data else {}
            check(isinstance(body, dict), "object-required")
            with app.tx_lock:
                if self.server.control:
                    check(self.command == "POST", "invalid-method")
                    return self.send(200, app.admin(self.path.removeprefix("/"), body))
                if self.command == "GET" and self.path == "/health":
                    return self.send(200, {"ready": True})
                if self.command == "GET" and self.path == "/":
                    return self.send(200, PORTAL_FORM.format(deployment=stack.DEPLOYMENT), html=True)
                check(self.headers.get("Origin") in (None, ORIGIN), "untrusted-origin")
                if self.command == "POST" and self.path == "/login":
                    result = app.login(body)
                    return self.send(200, result, cookie=app.ticket)
                jar = SimpleCookie()
                jar.load(self.headers.get("Cookie", ""))
                app.assert_owner(jar[COOKIE].value if COOKIE in jar else None)
                if self.command == "POST" and self.path == "/grant":
                    return self.send(200, app.grant())
                public_routes = {"POST /challenge": "challenge", "POST /commit": "commit",
                                 "POST /token": "token", "GET /item": "read"}
                op = public_routes.get(self.command + " " + self.path)
                check(op is not None, "route-not-approved")
                if op in ("token", "read"):
                    body["dpop"] = self.headers.get("DPoP")
                if op == "read":
                    auth = self.headers.get("Authorization", "")
                    check(auth.startswith("DPoP "), "missing-access-token")
                    body.update(token=auth[5:], challenge=self.headers.get("X-Vault-Nonce"),
                                signature=self.headers.get("X-Vault-Proof"))
                # Only the test driver in SP03 could inject control/fault switches.
                allowed = {"challenge": ("action", "digest"), "commit": ("signature", "envelope", "challenge"),
                           "token": ("grant", "dpop"), "read": ("token", "challenge", "signature", "dpop")}
                result = app.dispatch({"op": op, **{k: body[k] for k in allowed[op] if k in body}})
                if op == "challenge":
                    return self.send(200, result)
                return self.send(result["status"], result["body"])
        except (KeyError, ValueError, TypeError, Denial, Refusal, AssertionError):
            self.send(403, {"result": "refused"})

    do_GET = dispatch
    do_POST = dispatch


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def serve(application=PersistentStack, handler=Handler):
    os.umask(0o077)
    with application() as app:
        ca = Path("/edge/ca.pem")
        ca.write_text(app.conf["ca"])
        ca.chmod(0o644)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        cert = x509.load_pem_x509_certificate(app.conf["certificate"].encode())
        with tls_files(app, cert) as pair:
            tls.load_cert_chain(*pair)
        for path in (CONTROL, EDGE):
            Path(path).unlink(missing_ok=True)
        with Server(CONTROL, handler) as local, Server(EDGE, handler) as public:
            local.app = public.app = app
            local.control, public.control = True, False
            public.socket = tls.wrap_socket(public.socket, server_side=True)
            os.chmod(EDGE, 0o666)
            worker = threading.Thread(target=local.serve_forever, daemon=True)
            worker.start()
            print(json.dumps({"ready": True, **app.descriptor()}), flush=True)
            try:
                public.serve_forever()
            finally:
                local.shutdown()
                worker.join()


def tls_files(app, cert):
    from local_tls import credentials as temporary_chain
    key = serialization.load_pem_private_key(app.conf["tlsKey"].encode(), None)
    return temporary_chain(cert, key)


def management(op):
    body = sys.stdin.buffer.read(32769) if op in ("reserve", "approve") else b"{}"
    conn = http.client.HTTPConnection("localhost", timeout=8)
    conn.sock = socket.socket(socket.AF_UNIX)
    conn.sock.connect(CONTROL)
    conn.request("POST", "/" + op, body, {"Content-Type": "application/json"})
    response = conn.getresponse()
    print(response.read().decode())
    conn.close()
    return int(response.status != 200)


if __name__ == "__main__":
    if sys.argv[1:] == ["serve"]:
        serve()
    elif len(sys.argv) == 2:
        sys.exit(management(sys.argv[1]))
