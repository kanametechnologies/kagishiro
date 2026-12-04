"""Versioned opaque item bytes in the same SQLite authority as first-device enrollment."""
import base64
import hashlib
import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec


IDENTIFIER = re.compile(r"[A-Za-z0-9_-]{1,128}")
MAX_CIPHERTEXT = 256 * 1024
SCHEMA = """
CREATE TABLE IF NOT EXISTS item_versions (
    vault_result TEXT NOT NULL REFERENCES vaults(result),
    item_id TEXT NOT NULL,
    version INTEGER NOT NULL CHECK(version > 0),
    device TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    expected_version INTEGER,
    ciphertext BLOB NOT NULL,
    sha256 TEXT NOT NULL,
    PRIMARY KEY (vault_result, item_id, version),
    UNIQUE (vault_result, device, operation_id)
);
"""


class ApiError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


@dataclass(frozen=True)
class Mutation:
    operation: str
    expected: int | None
    ciphertext: bytes
    sha256: str

    @classmethod
    def parse(cls, body):
        if not isinstance(body, dict) or set(body) != {"operationId", "expectedVersion", "ciphertext"}:
            raise ApiError(400, "invalid-write")
        op, expected, blob = body["operationId"], body["expectedVersion"], body["ciphertext"]
        if not isinstance(op, str) or not IDENTIFIER.fullmatch(op):
            raise ApiError(400, "invalid-operation-id")
        if expected is not None and (type(expected) is not int or not 0 < expected < 2**63 - 1):
            raise ApiError(400, "invalid-expected-version")
        if not isinstance(blob, str):
            raise ApiError(400, "invalid-ciphertext")
        try:
            raw = base64.b64decode(blob, validate=True)
        except ValueError:
            raise ApiError(400, "invalid-ciphertext") from None
        if not 0 < len(raw) <= MAX_CIPHERTEXT or base64.b64encode(raw).decode("ascii") != blob:
            raise ApiError(400, "invalid-ciphertext")
        return cls(op, expected, raw, hashlib.sha256(raw).hexdigest())


def receipt(item, version, operation, sha):
    return {"id": item, "version": version, "operationId": operation, "ciphertextSha256": sha}


class ItemStore:
    def __init__(self, enrollment_db):
        self.uri = Path(enrollment_db).resolve().as_uri() + "?mode=rw"
        with closing(self.connect()) as db:
            db.execute(SCHEMA)

    def connect(self):
        db = sqlite3.connect(self.uri, uri=True, isolation_level=None, timeout=8)
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def apply(self, item, mutation, revalidate):
        """Recheck the session and committed enrollment at the storage decision point."""
        if not isinstance(item, str) or not IDENTIFIER.fullmatch(item):
            raise ApiError(400, "invalid-item-id")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN" if mutation is None else "BEGIN IMMEDIATE")
            caller = revalidate()
            row = db.execute("""SELECT v.result, d.public_key FROM owners o
                                JOIN vaults v USING(result) JOIN devices d USING(result)
                                WHERE o.issuer=? AND o.subject=? AND o.deployment=? AND v.vault=?""",
                             (caller.issuer, caller.owner, caller.deployment, caller.vault)).fetchone()
            if row is None:
                raise ApiError(403, "no-enrolled-vault")
            vault_result, committed_key = row
            key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), committed_key)
            if key.public_numbers() != caller.key.public_numbers():
                raise ApiError(403, "device-not-enrolled")
            if mutation is None:
                row = db.execute("""SELECT version, ciphertext, sha256 FROM item_versions
                                    WHERE vault_result=? AND item_id=? ORDER BY version DESC LIMIT 1""",
                                 (vault_result, item)).fetchone()
                if row is None:
                    raise ApiError(404, "item-not-found")
                version, data, sha = row
                return {"id": item, "version": version, "ciphertext": base64.b64encode(data).decode("ascii"),
                        "ciphertextSha256": sha}
            return self.write(db, vault_result, caller.thumb, item, mutation)

    @staticmethod
    def write(db, vault, device, item, mutation):
        prior = db.execute("""SELECT item_id, expected_version, sha256, version FROM item_versions
                              WHERE vault_result=? AND device=? AND operation_id=?""",
                           (vault, device, mutation.operation)).fetchone()
        if prior:
            if prior[:3] != (item, mutation.expected, mutation.sha256):
                raise ApiError(409, "operation-id-reused")
            return receipt(item, prior[3], mutation.operation, mutation.sha256)
        (current,) = db.execute("SELECT MAX(version) FROM item_versions WHERE vault_result=? AND item_id=?",
                                (vault, item)).fetchone()
        if current != mutation.expected:
            raise ApiError(409, "version-conflict")
        next_version = (current or 0) + 1
        db.execute("""INSERT INTO item_versions
                      (vault_result,item_id,version,device,operation_id,expected_version,ciphertext,sha256)
                      VALUES (?,?,?,?,?,?,?,?)""",
                   (vault, item, next_version, device, mutation.operation, mutation.expected,
                    mutation.ciphertext, mutation.sha256))
        return receipt(item, next_version, mutation.operation, mutation.sha256)
