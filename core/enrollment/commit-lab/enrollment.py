"""Local first-device commit service. The authenticated management fixture owns grant changes."""
import base64
import binascii
import hashlib
import json
import secrets
import sqlite3
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "auth/device-proof-lab"))
from protocol import thumbprint


PURPOSE = "first-device"
CHALLENGE_TICKS = 15
RESULT_PURPOSE = "first-device-result"
# Local D02 acceptance profile, in the same authority clock units as grants.
RESULT_RETENTION_TICKS = 60


def device_key(stored):
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), stored)


def validated_envelope(envelope, deployment, subject):
    """Check v1 public structure. Only an authorized client can authenticate and open these packets."""
    def field_size(value):
        if not isinstance(value, str) or not value.isascii():
            return -1
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
        return len(raw) if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() == value else -1

    def packet(p, purpose, identifier, key_packet=False):
        size = field_size(p["ciphertext"])
        return (p["purpose"] == purpose and p["id"] == identifier and
                type(p["revision"]) is int and p["revision"] > 0 and
                field_size(p["nonce"]) == 12 and field_size(p["tag"]) == 16 and
                (size == 32 if key_packet else size > 0))

    try:
        v = json.loads(envelope)
        require(v["deployment"] == deployment and v["owner"] == subject
                and isinstance(v["vault"], str) and v["vault"]
                and type(v["vaultGeneration"]) is int and v["vaultGeneration"] > 0,
                "envelope-scope-or-version")
        require(v["format"] == "kagishiro-envelope" and type(v["version"]) is int and v["version"] == 1
                and v["suite"] == "scrypt-hkdf-sha256-aes256gcm-v1" and v["candidate"] in ("A", "B"),
                "unsupported-envelope")
        kdf = v["kdf"]
        require((kdf["name"], kdf["N"], kdf["r"], kdf["p"]) == ("scrypt", 32768, 8, 1)
                and field_size(kdf["salt"]) == 16, "invalid-envelope-kdf")
        daily = v["daily"]
        require(isinstance(daily, dict) and bool(daily) and
                (set(daily) == {"owner"} if v["candidate"] == "A" else set(daily) <= {"device-a", "device-b"})
                and all(packet(p, "daily-vault-key", slot, True) for slot, p in daily.items()),
                "missing-or-invalid-key-wrap")
        if "recovery" in v:
            require(packet(v["recovery"], "recovery-vault-key", "owner", True), "invalid-recovery-wrap")
        objects = v["objects"]
        for kind in ("record", "attachment"):
            entry = objects[kind]
            require(isinstance(entry["id"], str) and entry["id"] and packet(entry, kind, entry["id"]),
                    "invalid-envelope-object")
        return v
    except (KeyError, TypeError, ValueError, UnicodeError, binascii.Error) as error:
        raise Refusal("malformed-envelope") from error


class Refusal(Exception):
    def __init__(self, reason, tick=None):
        super().__init__(reason)
        self.tick = tick


def require(condition, reason, tick=None):
    if not condition:
        raise Refusal(reason, tick)


def encoded(values):
    return json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Identity:
    issuer: str
    subject: str
    deployment: str
    issued: int
    expires: int
    signature: bytes

    def message(self):
        return encoded(["sp03-owner-v1", self.issuer, self.subject, self.deployment,
                        self.issued, self.expires])


def device_message(identity, action, request, challenge, payload_digest):
    return encoded(["sp03-device-v1", identity.issuer, identity.subject, identity.deployment,
                    action, request, challenge, payload_digest])


def result_binding(identity, envelope_sha256):
    """Bind the result proof to the signed session and original initialization payload."""
    return digest(encoded(["sp03-result-v1", digest(identity.message()),
                           digest(identity.signature), envelope_sha256]))


def check_signature(key, signature, message, reason):
    try:
        key.verify(signature, message)
    except (InvalidSignature, ValueError, TypeError) as e:
        raise Refusal(reason) from e


SCHEMA = """
CREATE TABLE IF NOT EXISTS configuration (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    deployment TEXT NOT NULL, issuer TEXT NOT NULL, subject TEXT NOT NULL, issuer_key BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
    request TEXT PRIMARY KEY, deployment TEXT NOT NULL, issuer TEXT NOT NULL, subject TEXT NOT NULL,
    purpose TEXT NOT NULL, public_key BLOB NOT NULL, issued INTEGER NOT NULL, expires INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('active','cancelled','replaced','consumed'))
);
CREATE TABLE IF NOT EXISTS challenges (
    nonce TEXT PRIMARY KEY, action TEXT NOT NULL, request TEXT NOT NULL,
    issued INTEGER NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS owners (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), result TEXT UNIQUE NOT NULL,
    issuer TEXT NOT NULL, subject TEXT NOT NULL, deployment TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vaults (
    result TEXT PRIMARY KEY REFERENCES owners(result), vault TEXT NOT NULL, key_version INTEGER NOT NULL,
    envelope BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    result TEXT PRIMARY KEY REFERENCES owners(result), public_key BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS consumptions (
    result TEXT PRIMARY KEY REFERENCES owners(result), request TEXT UNIQUE NOT NULL REFERENCES grants(request),
    committed INTEGER NOT NULL
);
"""


class Enrollment:
    def __init__(self, path, deployment, issuer, subject, issuer_key, clock=None, *, provision=False):
        self.deployment, self.issuer, self.subject = deployment, issuer, subject
        self.issuer_key = issuer_key
        self.clock = clock or (lambda: int(time.time()))
        path = Path(path).resolve()
        if provision:
            path.touch(exist_ok=False)
        self.db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA synchronous=FULL")
        expected = (deployment, issuer, subject, issuer_key.public_bytes_raw())
        try:
            if provision:
                self.db.executescript(SCHEMA)
            with self.write():
                if provision:
                    self.db.execute("INSERT INTO configuration VALUES (1,?,?,?,?)", expected)
                row = self.db.execute("SELECT deployment,issuer,subject,issuer_key FROM configuration").fetchone()
                require(row is not None and tuple(row) == expected, "configuration-mismatch")
        except BaseException:
            self.db.close()
            raise

    @contextmanager
    def write(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def closed(self):
        return self.db.execute("SELECT 1 FROM owners WHERE singleton=1").fetchone() is not None

    # Trusted management inputs for this stand-alone store, never client operations.
    def authorize(self, request, public_key, expires, replacing=None):
        with self.write():
            require(not self.closed(), "already-initialized")
            issued = self.clock()
            require(issued < expires, "invalid-grant-window")
            require(isinstance(public_key, ec.EllipticCurvePublicKey)
                    and isinstance(public_key.curve, ec.SECP256R1), "unsupported-device-key")
            if replacing is not None:
                self.change_active(replacing, "replaced")
            self.db.execute("INSERT INTO grants VALUES (?,?,?,?,?,?,?,?, 'active')",
                            (request, self.deployment, self.issuer, self.subject, PURPOSE,
                             public_key.public_bytes(serialization.Encoding.X962,
                                                     serialization.PublicFormat.CompressedPoint), issued, expires))

    def change_active(self, request, state):
        changed = self.db.execute("UPDATE grants SET state=? WHERE request=? AND state='active'",
                                  (state, request))
        require(changed.rowcount == 1, "inactive-grant")

    def cancel(self, request):
        with self.write():
            self.change_active(request, "cancelled")

    def challenge(self, action, request):
        require(action in (PURPOSE, "vault-read", RESULT_PURPOSE), "unknown-operation")
        with self.write():
            issued = self.clock()
            self.db.execute("DELETE FROM challenges WHERE expires<=?", (issued,))
            nonce = secrets.token_urlsafe(32)
            self.db.execute("INSERT INTO challenges VALUES (?,?,?,?,?)",
                            (nonce, action, request, issued, issued + CHALLENGE_TICKS))
        return nonce

    def verify_caller(self, identity, action, request, nonce, payload_digest, public_key, signature):
        check_signature(self.issuer_key, identity.signature, identity.message(), "invalid-owner-signature")
        require((identity.issuer, identity.subject, identity.deployment) ==
                (self.issuer, self.subject, self.deployment), "owner-or-deployment")
        row = self.db.execute("SELECT * FROM challenges WHERE nonce=? AND action=? AND request=?",
                              (nonce, action, request)).fetchone()
        require(row is not None, "unknown-challenge")
        try:
            device_key(public_key).verify(signature, device_message(identity, action, request, nonce, payload_digest),
                                          ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, TypeError, ValueError) as error:
            raise Refusal("device-proof") from error
        return row

    def check_windows(self, identity, challenge, now):
        require(identity.issued <= now < identity.expires, "owner-session-expired", now)
        require(challenge["issued"] <= now < challenge["expires"], "device-challenge-expired", now)

    def commit(self, identity, request, nonce, signature, envelope):
        with self.write():
            require(not self.closed(), "already-initialized")
            grant = self.db.execute("SELECT * FROM grants WHERE request=?", (request,)).fetchone()
            require(grant is not None, "unknown-grant")
            require((grant["deployment"], grant["issuer"], grant["subject"], grant["purpose"]) ==
                    (self.deployment, self.issuer, self.subject, PURPOSE), "grant-scope")
            proof = self.verify_caller(identity, PURPOSE, request, nonce, digest(envelope),
                                       grant["public_key"], signature)
            metadata = validated_envelope(envelope, self.deployment, self.subject)
            result = secrets.token_hex(16)
            self.db.execute("INSERT INTO owners VALUES (1,?,?,?,?)",
                            (result, self.issuer, self.subject, self.deployment))
            self.db.execute("INSERT INTO vaults VALUES (?,?,?,?)",
                            (result, metadata["vault"], metadata["vaultGeneration"], envelope))
            self.db.execute("INSERT INTO devices VALUES (?,?)", (result, grant["public_key"]))
            self.db.execute("DELETE FROM challenges WHERE nonce=?", (nonce,))
            # Linearization decision under the same writer lock. The preceding writes
            # are invisible to readers and roll back if any final condition fails.
            now = self.clock()
            self.check_windows(identity, proof, now)
            require(grant["state"] == "active", "grant-" + grant["state"], now)
            require(grant["issued"] <= now < grant["expires"], "grant-expired", now)
            self.change_active(request, "consumed")
            self.db.execute("INSERT INTO consumptions VALUES (?,?,?)", (result, request, now))
        return result

    def lookup(self, identity, request, nonce, signature, envelope_sha256):
        """Confirm the original receipt. This operation confers no vault access."""
        with self.write():
            # These linked rows are the enrollment snapshot written once by commit().
            row = self.db.execute("""
                SELECT c.result, c.committed, d.public_key, v.vault, v.key_version, v.envelope
                FROM consumptions c JOIN devices d USING(result) JOIN vaults v USING(result)
                WHERE c.request=?
            """, (request,)).fetchone()
            try:
                require(row is not None and isinstance(identity, Identity) and isinstance(identity.signature, bytes)
                        and isinstance(envelope_sha256, str)
                        and len(envelope_sha256) == 64, "result-unavailable")
                proof = self.verify_caller(identity, RESULT_PURPOSE, request, nonce,
                                           result_binding(identity, envelope_sha256), row["public_key"], signature)
                now = self.clock()
                self.check_windows(identity, proof, now)
                require(row["committed"] <= now < row["committed"] + RESULT_RETENTION_TICKS
                        and digest(row["envelope"]) == envelope_sha256, "result-unavailable")
            except Refusal:
                # Use the same public denial for unknown requests, wrong holders and expired receipts.
                raise Refusal("result-unavailable") from None
            self.db.execute("DELETE FROM challenges WHERE nonce=?", (nonce,))
            return {"result": row["result"], "vault": row["vault"], "key_version": row["key_version"]}

    def read(self, identity, vault, nonce, signature):
        with self.write():
            row = self.db.execute("""SELECT d.public_key, v.envelope FROM devices d
                                     JOIN vaults v USING(result) WHERE v.vault=?""", (vault,)).fetchone()
            require(row is not None, "no-authorized-device-or-vault")
            challenge = self.verify_caller(identity, "vault-read", vault, nonce, "", row["public_key"], signature)
            self.check_windows(identity, challenge, self.clock())
            self.db.execute("DELETE FROM challenges WHERE nonce=?", (nonce,))
        return bytes(row["envelope"])

    def audit(self):
        counts = self.db.execute("""SELECT (SELECT count(*) FROM owners), (SELECT count(*) FROM vaults),
                                    (SELECT count(*) FROM devices), (SELECT count(*) FROM consumptions)""").fetchone()
        rows = self.db.execute("""SELECT o.result, o.issuer, o.subject, o.deployment, v.vault, v.key_version,
                                  v.envelope, d.public_key, c.request, c.committed, g.state
                                  FROM owners o JOIN vaults v USING(result) JOIN devices d USING(result)
                                  JOIN consumptions c USING(result) JOIN grants g USING(request)""").fetchall()
        linked = []
        for row in rows:
            item = dict(row)
            item["publicKeyJkt"] = thumbprint(device_key(item.pop("public_key")))
            item["envelopeSha256"] = digest(item.pop("envelope"))
            linked.append(item)
        return {"counts": list(counts), "linked": linked}
