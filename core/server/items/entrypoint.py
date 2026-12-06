"""Local HTTPS item adapter using the existing SP03 Owner session and enrolled device."""
import json
import re
import secrets
import sqlite3
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "auth/device-proof-lab"))
from protocol import Denial, ISSUER, check, issue, proof_public, verify_proof, verify_signed
from .store import ApiError, IDENTIFIER, MAX_CIPHERTEXT, Mutation


ITEM_AUDIENCE = "urn:kagishiro:local-items"
ITEM_SCOPES = "items:read items:write"
ITEM_PATH = re.compile(r"/items/(" + IDENTIFIER.pattern + ")")
RECEIPT_PATH = re.compile(ITEM_PATH.pattern + r"/operations/(" + IDENTIFIER.pattern + ")")
BACKUP_PATH = re.compile(ITEM_PATH.pattern + r"/backup")


@dataclass(frozen=True)
class Caller:
    issuer: str
    owner: str
    deployment: str
    vault: str
    thumb: str
    key: ec.EllipticCurvePublicKey


class ItemAuthority:
    def __init__(self, gateway, vault):
        self.gateway = gateway
        self.vault = vault

    def exchange(self, origin, grant, proof):
        """Exchange only a fresh, trusted SP03 login grant, never an existing read token."""
        gw = self.gateway
        with gw.lock:
            check(isinstance(grant, str) and grant in gw.grants, "invalid-grant")
            sid, expires = gw.grants[grant]
            session = gw.sessions.get(sid)
            check(session and session.mode == "A" and session.owner == gw.owner
                  and session.deployment == gw.deployment, "session-binding")
            now = int(time.time())
            check(now < min(expires, session.until, session.mfa_until), "expired-grant")
            thumb = verify_proof(proof, "POST", origin + "/token", None, gw.proof_ids)
            check(thumb == session.device and thumb in gw.devices, "login-device-binding")
            compact = issue(gw.idp_key, "at+jwt", ISSUER, ITEM_AUDIENCE, sub=session.owner,
                            deployment=session.deployment, vault=self.vault, sid=sid, mode="A",
                            cnf={"jkt": thumb}, scope=ITEM_SCOPES, exp=min(now + 180, session.until, session.mfa_until))
            del gw.grants[grant]
            return {"token_type": "DPoP", "access_token": compact}

    def authorize(self, method, uri, headers):
        scheme, _, token = headers.get("Authorization", "").partition(" ")
        check(scheme == "DPoP" and token, "owner-session-required")
        gw = self.gateway
        with gw.lock:
            claims = verify_signed(token, gw.idp_key.public_key(), "at+jwt", ISSUER, ITEM_AUDIENCE,
                                   ["sub", "sid", "deployment", "vault", "mode", "cnf", "scope"])
            check(claims["sub"] == gw.owner and claims["deployment"] == gw.deployment
                  and claims["vault"] == self.vault and claims["mode"] == "A", "owner-vault-binding")
            scope = "items:read" if method == "GET" else "items:write"
            check(isinstance(claims["scope"], str) and scope in claims["scope"].split(), "token-scope")
            compact = headers.get("DPoP")
            thumb = verify_proof(compact, method, uri, token, gw.proof_ids)
            gw.active(claims, thumb)
            key = proof_public(jwt.get_unverified_header(compact)["jwk"])
        caller = Caller(ISSUER, claims["sub"], claims["deployment"], self.vault, thumb, key)

        def revalidate():
            with gw.lock:
                check(int(time.time()) < claims["exp"], "expired-access-token")
                gw.active(claims, thumb)
                return caller

        return revalidate


class ItemHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, *_):
        pass

    def payload(self):
        if self.headers.get("Transfer-Encoding"):
            raise ApiError(400, "request-format")
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,8}", lengths[0]):
            raise ApiError(400, "request-format")
        size = int(lengths[0])
        if not 0 < size <= 4 * ((MAX_CIPHERTEXT + 2) // 3) + 4096:
            raise ApiError(413, "request-size")
        try:
            value = json.loads(self.rfile.read(size))
        except (ValueError, RecursionError):
            raise ApiError(400, "request-format") from None
        if not isinstance(value, dict):
            raise ApiError(400, "request-format")
        return value

    def dispatch(self):
        server = self.server
        run = self.headers.get("X-Lab-Run", "")
        if not IDENTIFIER.fullmatch(run):
            run = secrets.token_hex(12)
        layer = "gateway"
        try:
            check(server.authority.gateway.admit(self.client_address[0]), "network-admission")
            if self.command == "POST" and self.path == "/token":
                result = server.authority.exchange(server.origin, self.payload().get("grant"), self.headers.get("DPoP"))
                event = "token-issued"
            else:
                lookup = RECEIPT_PATH.fullmatch(self.path) if self.command == "GET" else None
                backup = BACKUP_PATH.fullmatch(self.path) if self.command == "GET" else None
                match = lookup or backup or ITEM_PATH.fullmatch(self.path)
                if not match or self.command not in ("GET", "PUT"):
                    raise ApiError(404, "route-not-found")
                revalidate = server.authority.authorize(self.command, server.origin + self.path, self.headers)
                mutation = Mutation.parse(self.payload()) if self.command == "PUT" else None
                layer = "storage"
                result = server.store.apply(match[1], mutation, revalidate, operation=lookup[2] if lookup else None,
                                            backup=bool(backup))
                if backup:
                    event = "backup-status"
                elif self.command == "GET" and not lookup:
                    event = "ciphertext-delivered"
                else:
                    event = "durable-receipt"
            server.observe(run, layer, event)
            status = 200
        except (Denial, ApiError) as error:
            status = error.status if isinstance(error, ApiError) else 403
            result = {"error": str(error)}
            server.observe(run, layer, str(error))
        except sqlite3.OperationalError:
            status, result = 503, {"error": "storage-unavailable"}
            server.observe(run, layer, "storage-unavailable")
        self.reply(status, result)

    def reply(self, status, value):
        data = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_PUT = do_POST = dispatch


@contextmanager
def serve_items(authority, store, observe, handler=ItemHandler):
    """One loopback ingress; the SQLite service has no separately addressable HTTP port."""
    gw = authority.gateway
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        server.authority, server.store, server.observe = authority, store, observe
        server.origin = f"https://127.0.0.1:{server.server_port}"
        server.socket = gw.tls.server.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            yield server.origin
        finally:
            server.shutdown()
            thread.join()
