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
BACKUP_PROGRESS = Path("/backup-progress/delivery.sqlite")
DIGEST = re.compile(r"[0-9a-f]{64}")
PAIRED_SCHEMA = """
CREATE TABLE IF NOT EXISTS paired_devices (
    signing TEXT PRIMARY KEY, public_key BLOB NOT NULL, recipient TEXT NOT NULL,
    vault_result TEXT NOT NULL REFERENCES vaults(result), request TEXT NOT NULL UNIQUE,
    active INTEGER NOT NULL CHECK(active IN (0,1))
);
"""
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
    def __init__(self, enrollment_db, paired_registry=None):
        self.uri = Path(enrollment_db).resolve().as_uri() + "?mode=rw"
        self.paired_registry = paired_registry
        with closing(self.connect()) as db:
            initialize_items(db)

    def connect(self):
        db = sqlite3.connect(self.uri, uri=True, isolation_level=None, timeout=8)
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        if self.paired_registry is not None:
            db.execute("ATTACH DATABASE ? AS registry", (str(self.paired_registry),))
        return db

    def apply(self, item, mutation, revalidate, *, operation=None, backup=False):
        """Recheck the session and committed enrollment at the storage decision point."""
        if not isinstance(item, str) or not IDENTIFIER.fullmatch(item):
            raise ApiError(400, "invalid-item-id")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN" if mutation is None else "BEGIN IMMEDIATE")
            return self.apply_in(db, item, mutation, revalidate(), operation=operation, backup=backup)

    def vault_for(self, db, caller):
        row = db.execute("""SELECT v.result, d.public_key FROM owners o
                            JOIN vaults v USING(result) JOIN devices d USING(result)
                            WHERE o.issuer=? AND o.subject=? AND o.deployment=? AND v.vault=?""",
                         (caller.issuer, caller.owner, caller.deployment, caller.vault)).fetchone()
        if row is None:
            raise ApiError(403, "no-enrolled-vault")
        vault_result, committed_key = row
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), committed_key)
        if key.public_numbers() != caller.key.public_numbers():
            paired = self.paired_registry and db.execute("""SELECT p.public_key FROM paired_devices p
                JOIN registry.devices d ON d.id=p.signing WHERE p.vault_result=? AND p.signing=?
                AND p.active=1 AND d.state='active'""", (vault_result, caller.thumb)).fetchone()
            if not paired or ec.EllipticCurvePublicKey.from_encoded_point(
                    ec.SECP256R1(), paired[0]).public_numbers() != caller.key.public_numbers():
                raise ApiError(403, "device-not-enrolled")
        return vault_result

    def apply_in(self, db, item, mutation, caller, *, operation=None, backup=False):
        """Use the caller's open transaction when the live registry shares the commit."""
        if not isinstance(item, str) or not IDENTIFIER.fullmatch(item):
            raise ApiError(400, "invalid-item-id")
        vault_result = self.vault_for(db, caller)
        if backup:
            return backup_status(db, vault_result, caller.vault, item)
        if operation is not None:
            return lookup_receipt(db, vault_result, caller.thumb, item, operation)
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


def lookup_receipt(db, vault, device, item, operation):
    row = db.execute("""SELECT version, sha256 FROM item_versions
                        WHERE vault_result=? AND device=? AND item_id=? AND operation_id=?""",
                     (vault, device, item, operation)).fetchone()
    if row is None:
        raise ApiError(404, "operation-not-found")
    return receipt(item, row[0], operation, row[1])


def backup_status(source, vault_result, public_vault, item, *, progress_path=BACKUP_PROGRESS):
    """Report the last destination receipt verified by the worker for this source snapshot."""
    source_id, cut = source.execute(
        "SELECT source_id,baseline_through_seq FROM item_backup_cut WHERE singleton=1"
    ).fetchone()
    current, = source.execute(
        "SELECT MAX(version) FROM item_versions WHERE vault_result=? AND item_id=?", (vault_result, item)
    ).fetchone()
    if current is None:
        raise ApiError(404, "item-not-found")
    result = {"id": item, "sourceVersion": current, "recoverableVersion": None, "observed": False}
    try:
        uri = progress_path.as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=0.2)) as progress:
            progress.execute("BEGIN")
            binding = progress.execute("SELECT source,vault FROM binding WHERE id=1").fetchone()
            if binding != (source_id, public_vault):
                return result
            # SP04-07 records the baseline and each version only after checking its signed receipt.
            baseline = progress.execute("SELECT receipt_sha FROM initial_cut WHERE cut=?", (cut,)).fetchone()
            if not baseline or not DIGEST.fullmatch(str(baseline[0])):
                return result
            settled = progress.execute(
                """SELECT seq,version,op,item_sha,intended_sha,receipt_sha,settled_ns
                   FROM delivery WHERE item=? AND version<=?
                   AND (receipt_sha IS NOT NULL OR settled_ns IS NOT NULL)
                   ORDER BY version DESC LIMIT 1""", (item, current)
            ).fetchone()
    except sqlite3.Error:
        # Includes a missing mount or a busy/invalid ledger. Source durability is independent.
        return result
    if settled:
        seq, version, operation, item_sha, intended, received, settled_ns = settled
        if type(settled_ns) is not int or settled_ns <= 0 or received != intended or not DIGEST.fullmatch(str(received)):
            return result
        original = source.execute(
            """SELECT seq,operation_id,ciphertext_sha256 FROM item_backup_feed
               WHERE source_id=? AND vault_result=? AND item_id=? AND version=?""",
            (source_id, vault_result, item, version)
        ).fetchone()
        if original != (seq, operation, item_sha):
            return result
        result["recoverableVersion"] = version
    result["observed"] = True
    return result


def initialize_items(db):
    """Backfill and switch on incremental capture under one SQLite writer lock."""
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(PAIRED_SCHEMA)
        db.execute(SCHEMA)
        db.execute("""CREATE TABLE IF NOT EXISTS item_backup_events (
            seq INTEGER PRIMARY KEY,
            vault_result TEXT NOT NULL, item_id TEXT NOT NULL, version INTEGER NOT NULL,
            origin TEXT NOT NULL CHECK(origin IN ('baseline','incremental')),
            precommit_utc TEXT,
            UNIQUE(vault_result,item_id,version),
            FOREIGN KEY(vault_result,item_id,version) REFERENCES item_versions(vault_result,item_id,version)
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS item_backup_cut (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            source_id TEXT NOT NULL, baseline_through_seq INTEGER NOT NULL
        )""")
        if db.execute("SELECT 1 FROM item_backup_cut WHERE singleton=1").fetchone() is None:
            db.execute("""INSERT INTO item_backup_events(vault_result,item_id,version,origin)
                          SELECT vault_result,item_id,version,'baseline' FROM item_versions ORDER BY rowid""")
            db.execute("""INSERT INTO item_backup_cut SELECT 1, lower(hex(randomblob(16))),
                          coalesce(max(seq),0) FROM item_backup_events""")
        # A previous trial process still using its original INSERT also captures its event.
        db.execute("""CREATE TRIGGER IF NOT EXISTS capture_item_backup AFTER INSERT ON item_versions
                      BEGIN
                        INSERT INTO item_backup_events(vault_result,item_id,version,origin,precommit_utc)
                        VALUES(NEW.vault_result,NEW.item_id,NEW.version,'incremental',
                               strftime('%Y-%m-%dT%H:%M:%fZ','now'));
                      END""")
        # Local worker contract. Ciphertext stays in the immutable version row.
        db.execute("""CREATE VIEW IF NOT EXISTS item_backup_feed AS
                      SELECT c.source_id,c.baseline_through_seq,e.seq,e.origin,e.precommit_utc,
                             v.vault_result,v.item_id,v.version,v.device,v.operation_id,v.expected_version,
                             v.sha256 AS ciphertext_sha256
                      FROM item_backup_events e JOIN item_versions v USING(vault_result,item_id,version)
                      CROSS JOIN item_backup_cut c""")
