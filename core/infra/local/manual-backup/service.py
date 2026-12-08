"""Confirm Owner-scoped operations and materialize one immutable snapshot per accepted operation."""
import base64
from contextlib import closing
import http.client
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import sqlite3
import ssl
import threading
import time
import traceback
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from api import scope, sha, wire
from archive_cut import capture
from checkpoint import expected

STATE = Path("/state")
DB = STATE / "manual.sqlite"
SNAPSHOTS = STATE / "snapshots"
LOCK = threading.Lock()
ALLOWED_ACTIONS = {"manual-backup", "permanent-delete", "vault-export"}


class Refused(Exception):
    def __init__(self, reason):
        self.reason = reason


def require(value, reason):
    if not value:
        raise Refused(reason)


def unb64(value):
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def policy_key(jwk):
    require((jwk["crv"], jwk["kty"]) == ("P-256", "EC"), "wrong-key")
    return ec.EllipticCurvePublicNumbers(int.from_bytes(unb64(jwk["x"]), "big"),
                                         int.from_bytes(unb64(jwk["y"]), "big"), ec.SECP256R1()).public_key()


def valid_device(pins):
    with closing(sqlite3.connect("file:/registry/devices.sqlite?mode=ro", uri=True)) as registry:
        registry.execute("BEGIN")
        return registry.execute("SELECT live FROM authority_availability WHERE singleton=1").fetchone() == (1,) and (
            registry.execute("SELECT state FROM devices WHERE id=?", (pins["device"],)).fetchone() == ("active",))


def require_live_session(session, pins):
    require(isinstance(session, dict) and set(session) == {"token", "proof"}, "live-session-required")
    # Use the same TLS client profile as the SP06-01 Owner CLI and Gateway health probe.
    # Trust only this installation's CA and verify its loopback subject alternative name.
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_verify_locations(cadata=pins["gatewayCa"])
    conn = http.client.HTTPConnection("gateway", 8443, timeout=5)
    try:
        with socket.create_connection(("gateway", 8443), timeout=5) as transport:
            conn.sock = tls.wrap_socket(transport, server_hostname="127.0.0.1")
            conn.request("GET", "/items", headers={"Authorization":"DPoP " + session["token"],
                         "Origin":pins["gatewayOrigin"], "DPoP":session["proof"]})
            response = conn.getresponse()
            require(response.status == 200, "live-session-rejected")
            response.read()
        # The pinned Gateway has just validated signature, issuer, audience, expiry, device proof and live policy.
        claims = json.loads(unb64(session["token"].split(".")[1]))
        require(claims["vault"] == pins["vault"] and claims["cnf"]["jkt"] == pins["device"], "wrong-session-device")
    finally:
        conn.close()


def finish(db, operation):
    row = db.execute("SELECT manifest,result FROM jobs WHERE op=?", (operation,)).fetchone()
    if row[1]:
        return json.loads(row[1])
    result = {"operation": operation, **capture(json.loads(row[0]), SNAPSHOTS / operation)}
    with db:
        db.execute("UPDATE jobs SET result=? WHERE op=?", (wire(result), operation))
    return result


def dispatch(role, request, pins):
    require(role == "owner", "scheduler-role-denied")
    action, intent = request["verb"], request["intent"]
    require(isinstance(intent, list) and len(intent) == 8, "invalid-intent")
    schema, source, vault, device, kind, target, version, operation = intent
    require(schema == "kg-sensitive-intent-v1" and source == scope()["source"] and vault == scope()["vault"]
            and device == pins["device"] and valid_device(pins), "device-or-scope")
    require(type(operation) is str and str(UUID(operation)) == operation and kind in ALLOWED_ACTIONS
            and isinstance(target, str) and type(version) is int, "invalid-intent")
    challenge = request.get("challenge")
    signature = request.get("confirmation", "")
    session = request.get("session", {})
    day_message = ["kg-sensitive-device-v1", action, intent, sha(wire(challenge)), sha(signature.encode()), sha(wire(session))]
    daily = serialization.load_der_public_key(base64.b64decode(pins["deviceSpki"], validate=True))
    daily.verify(unb64(request["deviceProof"]), wire(day_message), ec.ECDSA(hashes.SHA256()))
    require_live_session(session, pins)
    with LOCK, closing(sqlite3.connect(DB)) as db:
        row = db.execute("SELECT intent,nonce_hash,expires,state FROM challenges WHERE op=?", (operation,)).fetchone()
        if action == "begin":
            require(kind == "manual-backup" and target == vault, "unsupported-target")
            require(row is None, "operation-exists")
            require(version > 0 and expected()["cut"] == version, "cut-changed")
            nonce = secrets.token_hex(32)
            expiry = int(time.time()) + int(os.environ["CONFIRM_TTL"])
            with db:
                db.execute("INSERT INTO challenges VALUES(?,?,?,?,?)",
                           (operation, wire(intent), sha(nonce.encode()), expiry, "open"))
            return {"challenge": ["kg-sensitive-confirm-v1", intent, expiry, nonce]}
        require(row is not None and row[0] == wire(intent), "intent-mismatch")
        if action == "status":
            require(row[3] == "consumed", "no-accepted-job")
            return finish(db, operation)
        require(row[3] == "open", "confirmation-" + row[3])
        if action == "cancel":
            with db:
                db.execute("UPDATE challenges SET state='cancelled' WHERE op=?", (operation,))
            return {"cancelled": True}
        require(action == "submit", "invalid-verb")
        require(int(time.time()) < row[2], "confirmation-expired")
        require(isinstance(challenge, list) and len(challenge) == 4 and
                challenge[:3] == ["kg-sensitive-confirm-v1", intent, row[2]]
                and isinstance(challenge[3], str) and hmac.compare_digest(sha(challenge[3].encode()), row[1]),
                "challenge-mismatch")
        proof = unb64(signature)
        require(len(proof) == 64, "confirmation-signature")
        as_der = encode_dss_signature(int.from_bytes(proof[:32], "big"), int.from_bytes(proof[32:], "big"))
        policy_key(pins["confirmationKey"]).verify(as_der, wire(challenge), ec.ECDSA(hashes.SHA256()))
        manifest = expected()
        require(kind == "manual-backup" and target == vault and manifest["cut"] == version, "cut-changed")
        with db:
            db.execute("UPDATE challenges SET state='consumed' WHERE op=?", (operation,))
            db.execute("INSERT INTO jobs(op,manifest) VALUES(?,?)", (operation, wire(manifest)))
        return finish(db, operation)


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(15)
        line = self.rfile.readline(16385)
        if not line:
            return
        actor, verb, op, kind = self.server.role, "invalid", None, None
        try:
            require(len(line) <= 16384, "request-size")
            data = json.loads(line)
            if data.get("verb") in ("begin", "submit", "cancel", "status"):
                verb = data["verb"]
            intent = data.get("intent", [])
            if isinstance(intent, list) and len(intent) == 8:
                if intent[4] in ALLOWED_ACTIONS:
                    kind = intent[4]
                if str(UUID(intent[7])) == intent[7]:
                    op = intent[7]
            result = {"ok": True, "result": dispatch(actor, data, self.server.pins)}
            reason = "ok"
        except Refused as exc:
            reason = exc.reason
        except InvalidSignature:
            reason = "invalid-signature"
        except ssl.SSLCertVerificationError:
            reason = "gateway-trust-failed"
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            frame = traceback.extract_tb(exc.__traceback__)[-1]
            print(json.dumps({"invalidInputAt":f"{Path(frame.filename).name}:{frame.lineno}", "errorType":type(exc).__name__}), flush=True)
            reason = "invalid-request"
        except (RuntimeError, OSError, sqlite3.Error):
            reason = "storage-not-ready"
        if reason != "ok":
            result = {"ok": False, "reason": reason}
        print(json.dumps(dict(actor=actor, verb=verb, kind=kind, operation=op, result=reason,
                              utcEpoch=int(time.time()))), flush=True)
        self.wfile.write(wire(result) + b"\n")


def main():
    os.umask(0o077)
    SNAPSHOTS.mkdir(exist_ok=True)
    ttl = int(os.environ["CONFIRM_TTL"])
    if not 2 <= ttl <= 300:
        raise ValueError("confirmation lifetime must be 2 through 300 seconds")
    pins = json.loads(Path("/trust.json").read_bytes())
    if any(pins.get(k) != v for k, v in scope().items()) or sha(Path("/role/trust.pub").read_bytes()) != pins["archiveSha256"]:
        raise ValueError("pinned-deployment-mismatch")
    device_key = serialization.load_der_public_key(base64.b64decode(pins["deviceSpki"], validate=True))
    if not isinstance(device_key, ec.EllipticCurvePublicKey) or not isinstance(device_key.curve, ec.SECP256R1):
        raise ValueError("wrong-device-key-type")
    pub = device_key.public_numbers()
    def coord(number):
        return base64.urlsafe_b64encode(number.to_bytes(32, "big")).decode().rstrip("=")
    jwk = {"kty":"EC", "crv":"P-256", "x":coord(pub.x), "y":coord(pub.y)}
    fingerprint = base64.urlsafe_b64encode(bytes.fromhex(sha(wire(jwk)))).decode().rstrip("=")
    if fingerprint != pins["device"]:
        raise ValueError("wrong-device-key-binding")
    with closing(sqlite3.connect(DB)) as db:
        db.executescript("""CREATE TABLE IF NOT EXISTS challenges(op TEXT PRIMARY KEY, intent BLOB NOT NULL,
          nonce_hash TEXT NOT NULL, expires INTEGER NOT NULL, state TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS jobs(op TEXT PRIMARY KEY, manifest BLOB NOT NULL, result BLOB);
          CREATE TABLE IF NOT EXISTS trust(id INTEGER PRIMARY KEY CHECK(id=1), digest TEXT NOT NULL);""")
        fingerprint = sha(wire(pins))
        with db:
            db.execute("INSERT OR IGNORE INTO trust VALUES(1,?)", (fingerprint,))
            if db.execute("SELECT digest FROM trust WHERE id=1").fetchone()[0] != fingerprint:
                raise ValueError("changed-installed-trust")
    servers = []
    for role in ("owner", "schedule"):
        path = Path("/") / role / "api.sock"
        path.unlink(missing_ok=True)
        server = socketserver.UnixStreamServer(str(path), Handler)
        server.role, server.pins = role, pins
        servers.append(server)
    threading.Thread(target=servers[1].serve_forever, daemon=True).start()
    servers[0].serve_forever()


if __name__ == "__main__":
    main()
