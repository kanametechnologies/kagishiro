"""Local SP02-06 fixture: controlled issuer, HTTPS gateway and protected HTTPS backend."""
import copy
import http.client
import json
import re
import secrets
import threading
import time
from contextlib import ExitStack
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from cryptography import x509

from local_tls import LocalTLS
from protocol import (API_AUD, BACKEND_AUD, CLIENT_AUD, GATEWAY, ISSUER, Denial, RecentIds, check,
                      hash64, issue, make_proof, new_key, proof_public, thumbprint, verify_proof, verify_signed)


def request_json(url, context, method, path, headers=None, body=None):
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname != "127.0.0.1":
        raise ValueError("fixture transport requires an IPv4 loopback HTTPS listener")
    connection = http.client.HTTPSConnection(parts.hostname, parts.port, context=context, timeout=8)
    try:
        payload = json.dumps(body).encode() if body is not None else None
        connection.request(method, path, payload, headers or {})
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


@dataclass
class Session:
    owner: str
    deployment: str
    mode: str
    device: str
    until: int
    mfa_until: int


class DeviceStack:
    def __init__(self, envelope, admit=None):
        self.envelope = copy.deepcopy(envelope)
        self.owner = envelope["owner"]
        self.deployment = envelope["deployment"]
        self.object_key = (envelope["vault"], envelope["objects"]["record"]["id"])
        self.version = envelope["objects"]["record"]["revision"]
        self.admit = admit if admit is not None else lambda addr: addr == "127.0.0.1"
        self.tls = LocalTLS()
        self.ca_pem = self.tls.ca_pem
        self.idp_key, self.gateway_key = new_key(), new_key()
        self.dpop_keys = {device: new_key() for device in ("alpha", "beta")}
        self.devices = {thumbprint(key.public_key()) for key in self.dpop_keys.values()}
        self.devices.update(thumbprint(pub) for _, pub in self.tls.devices.values())
        self.acl = {self.owner: {self.object_key}}
        self.grants, self.sessions = {}, {}
        self.proof_ids, self.handoff_ids = RecentIds(), RecentIds()
        self.trace = []
        self.lock = threading.RLock()
        self.cleanup = ExitStack()

    def __enter__(self):
        try:
            self.backend_url = self.listen("backend")
            self.url = self.listen("gateway")
        except BaseException:
            self.cleanup.close()
            raise
        return self

    def __exit__(self, *args):
        self.cleanup.close()

    def listen(self, role):
        class Handler(FixtureHandler):
            pass
        Handler.stack = self
        Handler.role = role
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.cleanup.callback(server.server_close)
        server.socket = self.tls.server.wrap_socket(server.socket, server_side=True)
        runner = threading.Thread(target=lambda: server.serve_forever(poll_interval=.05), daemon=True)
        runner.start()
        self.cleanup.callback(runner.join)
        self.cleanup.callback(server.shutdown)
        return f"https://127.0.0.1:{server.server_port}"

    def log(self, operation, layer, decision, **details):
        with self.lock:
            self.trace.append({"op": operation, "layer": layer, "decision": decision, **details})

    def grant_browser(self, public_jwk):
        """Trusted harness enrolls a synthetic device after test login; no public enrollment endpoint."""
        thumb = thumbprint(proof_public(public_jwk))
        with self.lock:
            self.devices.add(thumb)
            return self.grant("A", thumb)

    def login_claims(self, identity, nonce):
        claims = verify_signed(identity, self.idp_key.public_key(), "JWT", ISSUER, CLIENT_AUD,
                               ["sub", "nonce", "auth_time", "amr"])
        now = int(time.time())
        check(claims["sub"] == self.owner and claims["nonce"] == nonce, "oidc-login")
        check(isinstance(claims["amr"], list) and "mfa" in claims["amr"] and
              type(claims["auth_time"]) is int and claims["auth_time"] <= now < claims["auth_time"] + 86400,
              "oidc-mfa")
        return claims

    def grant(self, mode, thumb):
        with self.lock:
            check(thumb in self.devices and mode in ("A", "B"), "not-enrolled")
            nonce = secrets.token_urlsafe(24)
            now = int(time.time())
            # The synthetic IdP has a pre-arranged successful Owner login and MFA event.
            identity = issue(self.idp_key, "JWT", ISSUER, CLIENT_AUD, sub=self.owner,
                             nonce=nonce, auth_time=now, amr=["pwd", "mfa"])
            claims = self.login_claims(identity, nonce)
            sid, code = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
            self.sessions[sid] = Session(claims["sub"], self.deployment, mode, thumb, now + 900,
                                         claims["auth_time"] + 86400)
            self.grants[code] = (sid, now + 60)
            return code

    def client(self, mode, device="alpha"):
        return DeviceClient(self, mode, device)

    def device_at_gateway(self, mode, headers, leaf, path, method, access):
        if mode == "A":
            return verify_proof(headers.get("DPoP"), method, self.url + path, access, self.proof_ids)
        check(bool(leaf), "missing-mtls-peer")
        return thumbprint(x509.load_der_x509_certificate(leaf).public_key())

    def exchange(self, operation, body, headers, leaf):
        with self.lock:
            code = body.get("grant")
            check(isinstance(code, str) and code in self.grants, "invalid-grant")
            sid, expiry = self.grants[code]
            session = self.sessions[sid]
            check(int(time.time()) < expiry, "expired-grant")
            device = self.device_at_gateway(session.mode, headers, leaf, "/token", "POST", None)
            check(device == session.device and device in self.devices, "login-device-binding")
            cnf = {"jkt": device} if session.mode == "A" else {}
            token = issue(self.idp_key, "at+jwt", ISSUER, API_AUD, sub=session.owner, sid=sid,
                          deployment=session.deployment, mode=session.mode, cnf=cnf, scope="vault:read")
            del self.grants[code]
            scheme = "DPoP" if session.mode == "A" else "Bearer"
            self.log(operation, "issuer", "issued", candidate=session.mode, scheme=scheme,
                     publicBinding=device, idTokenAudience=CLIENT_AUD, accessTokenAudience=API_AUD,
                     proofOrigin="token-endpoint-dpop" if session.mode == "A" else "openssl-peer-certificate",
                     oidcMfa=True)
            return {"access_token": token, "token_type": scheme}

    def access_claims(self, compact):
        claims = verify_signed(compact, self.idp_key.public_key(), "at+jwt", ISSUER, API_AUD,
                               ["sub", "sid", "deployment", "mode", "cnf", "scope"])
        check(claims["mode"] in ("A", "B") and claims["scope"] == "vault:read", "token-scope")
        check(claims["sub"] == self.owner and claims["deployment"] == self.deployment, "owner-deployment")
        return claims

    def active(self, claims, device):
        session = self.sessions.get(claims["sid"])
        check(session is not None and session.owner == claims["sub"] and session.mode == claims["mode"]
              and session.deployment == claims["deployment"], "session-binding")
        now = int(time.time())
        check(now < session.until, "expired-session")
        check(now < session.mfa_until, "expired-mfa")
        check(device == session.device, "session-device-binding")
        check(device in self.devices, "inactive-device")
        if session.mode == "A":
            check(claims["cnf"] == {"jkt": device}, "token-device-binding")

    def handoff(self, operation, compact, device):
        return issue(self.gateway_key, "handoff+jwt", GATEWAY, BACKEND_AUD, op=operation,
                     device=device, token_hash=hash64(compact.encode("ascii")), jti=secrets.token_urlsafe(24),
                     method="GET", resource=list(self.object_key), exp=int(time.time()) + 10)

    def read(self, operation, headers, leaf):
        auth = headers.get("Authorization", "").split(" ")
        check(len(auth) == 2 and all(auth), "missing-access-token")
        scheme, compact = auth
        with self.lock:
            claims = self.access_claims(compact)
            mode = claims["mode"]
            check(scheme == ("DPoP" if mode == "A" else "Bearer"), "token-scheme")
            device = self.device_at_gateway(mode, headers, leaf, "/item", "GET", compact)
            self.active(claims, device)
            handoff = self.handoff(operation, compact, device)
            self.log(operation, "gateway", "device-verified", candidate=mode, publicBinding=device,
                     proofOrigin="verified-dpop" if mode == "A" else "openssl-peer-certificate")
        return request_json(self.backend_url, self.tls.anonymous, "POST", "/deliver",
                            {"X-Lab-Run": operation}, self.handoff_payload(compact, handoff, headers))

    def handoff_payload(self, compact, handoff, headers):
        return {"token": compact, "handoff": handoff}

    def authorized_envelope(self, operation, claims, attestation, payload):
        return self.envelope

    def deliver(self, operation, payload):
        with self.lock:
            compact = payload.get("token")
            try:
                att = verify_signed(payload.get("handoff"), self.gateway_key.public_key(), "handoff+jwt",
                                    GATEWAY, BACKEND_AUD, ["token_hash", "op", "device", "method", "resource", "jti"])
            except Denial as e:
                raise Denial("untrusted-gateway-handoff") from e
            check(isinstance(compact, str) and att["token_hash"] == hash64(compact.encode("ascii"))
                  and att["op"] == operation and att["method"] == "GET"
                  and att["resource"] == list(self.object_key), "handoff-binding")
            self.handoff_ids.take(att["jti"], att["exp"])
            claims = self.access_claims(compact)
            self.active(claims, att["device"])
            check(self.object_key in self.acl.get(claims["sub"], set()), "object-not-authorized")
            envelope = self.authorized_envelope(operation, claims, att, payload)
            self.log(operation, "backend", "ciphertext-delivered", version=self.version,
                     candidate=claims["mode"], owner=claims["sub"], deployment=claims["deployment"],
                     objectId=self.object_key[1], gatewaySignature=True, currentSessionAndMfa=True)
            return envelope


class FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.dispatch()

    def do_POST(self):
        self.dispatch()

    def body(self):
        size = int(self.headers.get("Content-Length", 0))
        check(0 < size <= 32768, "request-size")
        value = json.loads(self.rfile.read(size))
        check(isinstance(value, dict), "request-format")
        return value

    def dispatch(self):
        operation = self.headers.get("X-Lab-Run", "") or secrets.token_hex(10)
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", operation):
            operation = secrets.token_hex(10)
        status = 200
        try:
            path = urlsplit(self.path).path
            if self.role == "backend" and (self.command, path) == ("POST", "/deliver"):
                result = self.stack.deliver(operation, self.body())
            elif self.role == "gateway":
                check(self.stack.admit(self.client_address[0]), "network-admission")
                peer_cert = self.connection.getpeercert(binary_form=True)
                self.stack.log(operation, "tls", "handshake-accepted", tlsVersion=self.connection.version(),
                               verifiedPeerCertSHA256=hash64(peer_cert) if peer_cert else None)
                if (self.command, path) == ("GET", "/item"):
                    status, result = self.stack.read(operation, self.headers, peer_cert)
                elif (self.command, path) == ("POST", "/token"):
                    result = self.stack.exchange(operation, self.body(), self.headers, peer_cert)
                else:
                    raise Denial("route")
            else:
                raise Denial("route")
        except (Denial, ValueError, TypeError, UnicodeError) as e:
            reason = str(e) if isinstance(e, Denial) else "request-format"
            self.stack.log(operation, self.role, reason)
            status, result = 403, {"denied": reason}
        payload = json.dumps(result, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class DeviceClient:
    def __init__(self, stack, mode, label):
        if mode not in ("A", "B"):
            raise ValueError("Unknown candidate")
        self.stack, self.mode, self.label = stack, mode, label
        self.private = stack.dpop_keys[label]
        self.context = stack.tls.anonymous if mode == "A" else stack.tls.devices[label][0]
        public = self.private.public_key() if mode == "A" else stack.tls.devices[label][1]
        self.device = thumbprint(public)
        self.token = None

    def login(self, op="login"):
        grant = self.stack.grant(self.mode, self.device)
        headers = {"X-Lab-Run": op}
        if self.mode == "A":
            headers["DPoP"] = make_proof(self.private, "POST", self.stack.url + "/token")
        status, result = request_json(self.stack.url, self.context, "POST", "/token", headers, {"grant": grant})
        check(status == 200, "fixture-login-failed")
        self.token = result["access_token"]
        self.scheme = result["token_type"]
        return self

    def read(self, op="read"):
        headers = {"X-Lab-Run": op, "Authorization": self.scheme + " " + self.token}
        if self.mode == "A":
            headers["DPoP"] = make_proof(self.private, "GET", self.stack.url + "/item", self.token)
        return request_json(self.stack.url, self.context, "GET", "/item", headers)
