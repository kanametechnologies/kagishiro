"""First-device enrollment connected to the loopback ingress and persistent vault."""
import base64
import http.client
import io
import json
import secrets
import socket
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from http.server import ThreadingHTTPServer
from importlib import import_module
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

HERE = Path(__file__).resolve().parent
CORE = HERE.parents[1]
PROOF_LAB = CORE / "auth/device-proof-lab"
LOCAL_INGRESS = CORE / "infra/local/ingress-lab"
sys.path[:0] = [str(HERE.parent / "approval-lab"), str(HERE.parent / "commit-lab"),
                str(HERE.parent), str(PROOF_LAB), str(LOCAL_INGRESS)]

import approval
from device_stack import Session, request_json
from enrollment import Enrollment, Identity, PURPOSE, RESULT_PURPOSE, Refusal, digest, encoded, result_binding
from local_ingress import LocalIngress
from protocol import (GATEWAY, Denial, ISSUER, RecentIds, check, issue, new_key, proof_public,
                      thumbprint, verify_signed)

portal_client = import_module("approval-lab.exercise")
DEPLOYMENT, VAULT = "deploy-fixture", "vault-fixture"
ENROLLMENT_AUD = "urn:kagishiro:local-enrollment"
OVERLAY_BYTES = (HERE / "enrollment-routes.json").read_bytes().replace(b"\r\n", b"\n")
OVERLAY = json.loads(OVERLAY_BYTES)
if OVERLAY != {"schema": "sp03-first-device-ingress/1", "baseProfile": "rest-waf", "proofMode": "A",
               "transactionRoutes": ["POST /enroll/challenge", "POST /enroll/commit", "POST /enroll/result"]}:
    raise ValueError("unapproved enrollment route declaration")


def field_names(obj, prefix=""):
    out = set()
    if isinstance(obj, dict):
        for key, value in obj.items():
            field = prefix + key
            out.add(field)
            out.update(field_names(value, field + "."))
    return out


def der_signature(raw):
    check(isinstance(raw, str) and len(raw) == 86, "device-signature-format")
    try:
        data = base64.b64decode(raw + "==", altchars=b"-_", validate=True)
    except ValueError as error:
        raise Denial("device-signature-format") from error
    check(len(data) == 64 and base64.urlsafe_b64encode(data).decode().rstrip("=") == raw,
          "device-signature-format")
    return encode_dss_signature(int.from_bytes(data[:32], "big"), int.from_bytes(data[32:], "big"))


class BrowserGateway(LocalIngress):
    application_routes = tuple(OVERLAY["transactionRoutes"])

    def __init__(self, app, config_dir):
        # Only routing metadata exists before the first durable commit.
        route = {"deployment": DEPLOYMENT, "owner": approval.OWNER, "vault": VAULT,
                 "objects": {"record": {"id": "P3", "revision": 1}}}
        super().__init__(route, workdir=config_dir, mode=OVERLAY["proofMode"], profile=OVERLAY["baseProfile"])
        self.app = app
        self.devices.clear()
        self.dpop_keys.clear()
        self.acl.clear()

    def readback(self):
        return {**super().readback(), "enrollmentOverlaySha256": digest(OVERLAY_BYTES)}

    def gateway_application(self, operation, route, headers, body):
        app = self.app
        app.observe(operation, "gateway", route, body, headers)
        check(app.owner_handle is not None and headers.get("Authorization") == "Session " + app.owner_handle,
              "owner-session-required")
        app.portal.owner(app.manager.cookies.get(app.portal.cookie_name))
        handoff = issue(self.gateway_key, "enrollment-hop+jwt", GATEWAY, ENROLLMENT_AUD,
                        op=operation, route=route, payload=digest(encoded(body)), sub=app.identity.subject,
                        deployment=DEPLOYMENT, jti=secrets.token_hex(16), exp=int(time.time()) + 15)
        self.log(operation, "gateway", "verified-owner-handoff", route=route)
        # Separate authenticated TLS hop. Dropped backend replies propagate to the outer socket.
        return request_json(app.portal.admin_url, app.portal.admin_context, "POST",
                            "/internal" + route.split(" ", 1)[1], {"X-Lab-Run": operation},
                            {"request": body, "handoff": handoff})

    def exchange(self, operation, body, headers, leaf):
        self.app.observe(operation, "gateway", "token-request", body, headers)
        return super().exchange(operation, body, headers, leaf)

    def read(self, operation, headers, leaf):
        self.app.observe(operation, "gateway", "read-request", {}, headers)
        return super().read(operation, headers, leaf)

    def handoff_payload(self, compact, handoff, headers):
        return {**super().handoff_payload(compact, handoff, headers),
                "nonce": headers.get("X-Vault-Nonce"), "proof": headers.get("X-Vault-Proof")}

    def deliver(self, operation, payload):
        self.app.observe(operation, "backend", "handoff-received", payload)
        return super().deliver(operation, payload)

    def authorized_envelope(self, operation, claims, attestation, payload):
        # Access/MFA, bound DPoP, the signed hop, device registry and ACL passed upstream.
        # This final independent proof is verified against the actual committed device key.
        check(claims["sid"] in self.app.identities, "session-binding")
        identity = self.app.identities[claims["sid"]]
        try:
            with self.app.store() as store:
                data = store.read(identity, VAULT, payload["nonce"], der_signature(payload["proof"]))
        except Refusal as error:
            raise Denial(str(error)) from None
        envelope = json.loads(data)
        record = envelope["objects"]["record"]
        check((envelope["vault"], record["id"]) == self.object_key and record["revision"] == self.version,
              "persisted-resource-binding")
        self.app.log(operation, "storage", "authorized-vault-read", publicKeyJkt=attestation["device"],
                     bytes=len(data), envelopeSha256=digest(data), version=record["revision"])
        return envelope


class Portal(approval.Deployment):
    def __init__(self, app, issuer):
        super().__init__(DEPLOYMENT, issuer)
        self.app = app

    def descriptor(self):
        return {**super().descriptor(), "gateway": self.app.gateway.url}

    def listen(self, role):
        class Handler(PortalHandler):
            pass
        Handler.role, Handler.deployment = role, self
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.cleanup.callback(server.server_close)
        server.socket = self.tls.server.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
        thread.start()
        self.cleanup.callback(thread.join)
        self.cleanup.callback(server.shutdown)
        return f"https://127.0.0.1:{server.server_port}"


class PortalHandler(approval.Endpoint):
    def send_response(self, code, message=None):
        self.http_status = code
        return super().send_response(code, message)

    def dispatch(self):
        app = self.deployment.app
        operation = self.headers.get("X-Lab-Run") or app.operation
        path = urlsplit(self.path).path
        # Record only the observed field names, never request bodies or authentication headers.
        size = int(self.headers.get("Content-Length", 0))
        if not 0 <= size <= 16384:
            self.send_error(413)
            return
        body = {}
        self.http_status = None
        reader = self.rfile
        try:
            if size:
                wire = reader.read(size)
                self.rfile = io.BytesIO(wire)
                if self.headers.get_content_type() == "application/x-www-form-urlencoded":
                    body = parse_qs(wire.decode())
                else:
                    try:
                        body = json.loads(wire)
                    except (UnicodeError, ValueError):
                        self.send_error(400)
                        return
            app.observe(operation, self.role, path, body, self.headers)
            if self.role == "management" and path.startswith("/internal/enroll/"):
                return self.transact(app, operation, path, body)
            if path in ("/reserve", "/propose", "/approve", "/challenge", "/device"):
                with app.store() as store:
                    if store.closed():
                        self.send_error(403, "already-initialized")
                        return
            return super().serve()
        finally:
            self.rfile = reader
            with app.trace_lock:
                app.portal_observations.append({"op": operation, "listener": self.role, "path": path,
                                                "fields": sorted(field_names(body)), "status": self.http_status,
                                                "result": ("accepted" if self.http_status == 200 else
                                                           "closed-without-reply" if self.http_status is None else "denied")})

    def transact(self, app, operation, path, body):
        status = 200
        try:
            check(self.command == "POST" and isinstance(body, dict), "request-format")
            cert = self.connection.getpeercert(binary_form=True)
            check(cert and thumbprint(x509.load_der_x509_certificate(cert).public_key()) == app.portal.admin_thumb,
                  "trusted-ingress-transport")
            check(set(body) == {"request", "handoff"}, "untrusted-gateway-handoff")
            claims = verify_signed(body["handoff"], app.gateway.gateway_key.public_key(),
                                   "enrollment-hop+jwt", GATEWAY, ENROLLMENT_AUD,
                                   ["op", "route", "payload", "sub", "deployment", "jti"])
            body = body["request"]
            route = "POST " + path.removeprefix("/internal")
            check(route in app.gateway.application_routes and claims["route"] == route
                  and claims["op"] == operation and claims["deployment"] == DEPLOYMENT
                  and claims["sub"] == approval.OWNER and claims["payload"] == digest(encoded(body)),
                  "untrusted-gateway-handoff")
            with app.gateway.lock:
                app.enroll_hops.take(claims["jti"], claims["exp"])
            app.portal.owner(app.manager.cookies.get(app.portal.cookie_name))
            check(app.identity is not None, "owner-session-required")
            with app.store() as store:
                if path == "/internal/enroll/challenge":
                    check(set(body) == {"action", "digest"}, "challenge-fields")
                    value = app.issue_challenge(body, store)
                elif path == "/internal/enroll/commit":
                    check(set(body) == {"challenge", "signature", "envelope", "request"}, "commit-fields")
                    wire = encoded(body["envelope"])
                    result = store.commit(app.identity, body["request"], body["challenge"],
                                          der_signature(body.get("signature")), wire)
                    value = {"result": result}
                    app.log(operation, "storage", "first-device-committed", result=result, envelopeSha256=digest(wire))
                else:
                    check(set(body) == {"challenge", "signature", "digest", "request"}, "lookup-fields")
                    value = store.lookup(app.identity, body["request"], body["challenge"],
                                         der_signature(body.get("signature")), body["digest"])
                    app.log(operation, "storage", "original-result-returned", **value)
            if path == "/internal/enroll/commit" and app.drop_operation == operation:
                app.drop_operation = None
                app.log(operation, "portal", "connection-closed-before-commit-response")
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)
                return
        except (Denial, Refusal, KeyError, ValueError, TypeError) as error:
            reason = str(error) if isinstance(error, (Denial, Refusal)) else "request-format"
            status, value = 403, {"denied": reason}
            app.log(operation, "portal", reason)
        wire = encoded(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(wire)))
        self.end_headers()
        self.wfile.write(wire)

    do_GET = dispatch
    do_POST = dispatch


class Application:
    def __init__(self):
        self.clean = ExitStack()
        self.issuer = new_key()
        self.receipt_issuer = Ed25519PrivateKey.generate()
        self.events = []
        self.portal_observations = []
        self.inventory = {}
        self.trace_lock = threading.Lock()
        self.operation = "setup"
        self.owner_handle = self.identity = self.request = self.drop_operation = None
        self.identities = {}
        self.enroll_hops = RecentIds()

    def __enter__(self):
        try:
            tmp = Path(self.clean.enter_context(tempfile.TemporaryDirectory(prefix="sp03-vault-", dir=HERE)))
            self.db = tmp / "enrollment.sqlite"
            with self.store(provision=True):
                pass
            config_dir = tmp / "ingress"
            config_dir.mkdir()
            self.gateway = self.clean.enter_context(BrowserGateway(self, config_dir))
            self.portal = self.clean.enter_context(Portal(self, self.issuer.public_key()))
            self.manager = portal_client.Browser(self.portal.admin_context)
            self.client = portal_client.Browser(self.portal.tls.client_context())
            return self
        except BaseException:
            self.clean.close()
            raise

    def __exit__(self, *args):
        self.clean.close()

    @contextmanager
    def store(self, *, provision=False):
        store = Enrollment(self.db, DEPLOYMENT, ISSUER, approval.OWNER, self.receipt_issuer.public_key(),
                           provision=provision)
        try:
            yield store
        finally:
            store.db.close()

    def log(self, operation, layer, decision, **details):
        with self.trace_lock:
            self.events.append({"op": operation, "layer": layer, "decision": decision, **details})

    def observe(self, operation, layer, action, body, headers=()):
        fields = sorted(field_names(body))
        header_names = sorted(set(k.lower() for k in headers))
        with self.trace_lock:
            self.inventory.setdefault(layer, set()).update(fields + header_names)
            self.events.append({"op": operation, "layer": layer, "decision": "received",
                                "path": action, "fields": fields, "headers": header_names})

    def state(self):
        with self.store() as store:
            return store.audit()

    def setup(self):
        return {"portal": self.portal.public_url, "gateway": self.gateway.url,
                "caPem": self.gateway.ca_pem, "portalCaPem": self.portal.tls.ca_pem,
                "state": self.state(), "runtime": self.gateway.readback()}

    def begin(self, args):
        key = proof_public(args["key"])
        desc = self.manager.visit(self.portal.admin_url, "GET", "/trust")
        verdict, peer = portal_client.verify_target(desc, self.portal.public_url, self.client)
        check(verdict == "accepted", "deployment-identity")
        portal_client.login(self.manager, self.portal, self.issuer)
        req = self.manager.visit(self.portal.admin_url, "POST", "/reserve", {"intendedKey": args["key"]})
        self.request = req["request"]
        result = self.client.visit(self.portal.public_url, "POST", "/challenge", {"request": self.request})
        nonce = result.pop("challenge")
        check(result == req and req["owner"] == approval.OWNER, "request-binding")
        self.log(self.operation, "management", "deployment-verified", device=thumbprint(key), protocol=desc["protocol"])
        return {"request": req, "challenge": nonce, "portal": self.portal.public_url,
                "trust": {"descriptor": {k:v for k,v in desc.items() if k != "identity"},
                          "expectedIdentity": thumbprint(proof_public(desc["identity"])), "peer": peer}}

    def approve(self, args):
        request = self.request
        key = proof_public(args["key"])
        if "proof" in args:
            self.client.visit(self.portal.public_url, "POST", "/device",
                              {"request": request, "key": args["key"], "proof": args["proof"]})
        page = self.manager.visit(self.portal.admin_url, "GET", "/review?" + urlencode({"request": request}))
        form = portal_client.OwnerForm(page)
        check(form.action == "/approve" and form.values.get("request") == request, "management-form")
        self.manager.visit(self.portal.admin_url, "POST", form.action, {**form.values,
                           "observedKey": args["observedKey"], "observedRequest": args["observedRequest"]}, form=True)
        with self.portal.lock:
            receipt = dict(self.portal.grants[request])
            claims = self.portal.owner(self.manager.cookies[self.portal.cookie_name])
        check(receipt["device"] == thumbprint(key) and receipt["purpose"] == PURPOSE and
              (receipt["owner"], receipt["issuer"], receipt["deployment"]) ==
              (approval.OWNER, ISSUER, DEPLOYMENT), "approval-scope")
        with self.store() as store:
            store.authorize(request, key, receipt["expiry"])
        identity = Identity(ISSUER, claims["sub"], DEPLOYMENT, claims["auth_time"], claims["exp"], b"")
        self.identity = replace(identity, signature=self.receipt_issuer.sign(identity.message()))
        self.owner_handle = secrets.token_urlsafe(32)
        self.log(self.operation, "management", "approved-key-bound-to-store", publicKeyJkt=receipt["device"],
                 request=request, owner=claims["sub"], issuer=ISSUER, verifiedMfa="mfa" in claims["amr"])
        return {"approval": receipt, "state": self.state()}

    def issue_challenge(self, args, store):
        action = args["action"]
        request = VAULT if action == "vault-read" else self.request
        check(self.identity is not None, "owner-session-required")
        nonce = store.challenge(action, request)
        value = "" if action == "vault-read" else args["digest"]
        if action == RESULT_PURPOSE:
            value = result_binding(self.identity, value)
        return {"identity": {"issuer": ISSUER, "subject": self.identity.subject, "deployment": DEPLOYMENT},
                "action": action, "request": request, "challenge": nonce, "payloadDigest": value}

    def transact(self, op, args):
        fields = ("challenge", "signature", "envelope") if op == "commit" else ("challenge", "signature", "digest")
        body = {name: args[name] for name in fields}
        body["request"] = self.request
        headers = {"Authorization": "Session " + self.owner_handle, "X-Lab-Run": self.operation}
        if op == "commit" and args.get("dropReply"):
            self.drop_operation = self.operation
        try:
            path = "/enroll/commit" if op == "commit" else "/enroll/result"
            status, result = request_json(self.gateway.url, self.gateway.tls.anonymous,
                                          "POST", path, headers, body)
            return {"status": status, "body": result, "received": int(status == 200)}
        except http.client.RemoteDisconnected:
            if op != "commit" or not args.get("dropReply") or self.drop_operation is not None:
                raise
            return {"status": 0, "body": None, "received": 0, "connectionClosed": True}

    def grant(self):
        claims = self.portal.owner(self.manager.cookies[self.portal.cookie_name])
        with self.store() as store:
            state = store.audit()
            check(state["counts"] == [1, 1, 1, 1], "first-device-not-committed")
            row, = state["linked"]
            check(row["request"] == self.request and row["subject"] == claims["sub"], "grant-binding")
            # Use only the record's public routing metadata to configure the harness.
            # A later /item requires an independent fresh proof to retrieve the protected bytes.
            route = store.db.execute("""SELECT json_extract(CAST(envelope AS TEXT),'$.objects.record.id'),
                                        json_extract(CAST(envelope AS TEXT),'$.objects.record.revision')
                                        FROM vaults WHERE result=?""", (row["result"],)).fetchone()
        thumb, now = row["publicKeyJkt"], int(time.time())
        code, sid = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        with self.gateway.lock:
            self.gateway.object_key = (row["vault"], route[0])
            self.gateway.version = route[1]
            self.gateway.devices.add(thumb)
            self.gateway.acl[claims["sub"]] = {self.gateway.object_key}
            self.gateway.sessions[sid] = Session(claims["sub"], DEPLOYMENT, "A", thumb,
                                                claims["exp"], min(claims["exp"], claims["auth_time"] + 300))
            self.gateway.grants[code] = (sid, min(now + 60, claims["exp"]))
            self.identities[sid] = self.identity
        self.log(self.operation, "issuer", "portal-session-bound-to-committed-device",
                 publicKeyJkt=thumb, result=row["result"], owner=claims["sub"])
        return {"grant": code}

    def dispatch(self, args):
        op = args["op"]
        self.operation = args.get("operation", op)
        if op == "setup":
            return self.setup()
        if op == "begin":
            return self.begin(args)
        if op == "approve":
            return self.approve(args)
        if op == "challenge":
            status, result = request_json(self.gateway.url, self.gateway.tls.anonymous, "POST", "/enroll/challenge",
                                         {"Authorization": "Session " + self.owner_handle,
                                          "X-Lab-Run": self.operation},
                                         {"action": args["action"], "digest": args.get("digest", "")})
            check(status == 200, result.get("denied", "challenge-refused"))
            return result
        if op in ("commit", "lookup"):
            return self.transact(op, args)
        if op == "grant":
            return self.grant()
        if op in ("token", "read"):
            headers = {"X-Lab-Run": self.operation}
            if args.get("dpop"):
                headers["DPoP"] = args["dpop"]
            if op == "token":
                status, body = request_json(self.gateway.url, self.gateway.tls.anonymous, "POST", "/token",
                                            headers, {"grant": args["grant"]})
            else:
                headers.update({"Authorization": "DPoP " + args["token"], "X-Vault-Nonce": args["challenge"],
                                "X-Vault-Proof": args["signature"]})
                status, body = request_json(self.gateway.url, self.gateway.tls.anonymous, "GET", "/item", headers)
            return {"status": status, "body": body}
        if op == "admission":
            self.gateway.set_admission(args["allowed"])
            return {"allowed": args["allowed"]}
        if op == "session":
            check(type(args["active"]) is bool, "session-state")
            with self.gateway.lock:
                for sid, session in self.gateway.sessions.items():
                    session.until = self.identities[sid].expires if args["active"] else int(time.time()) - 1
            return {"active": args["active"]}
        if op == "audit":
            return {"state": self.state(), "events": self.events, "portalEvents": self.portal_observations,
                    "portalAuthorityDecisions": self.portal.events,
                    "deviceEvents": self.gateway.trace, "fields": {k: sorted(v) for k,v in self.inventory.items()},
                    "runtime": self.gateway.readback()}
        raise ValueError("unknown command")
