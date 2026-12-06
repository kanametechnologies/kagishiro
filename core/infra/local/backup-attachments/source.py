"""Local card fixture for a ciphertext pre-upload plus an atomic SP04-04 version/reference commit."""
import base64
import hashlib
import os
import re
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path

from api import wire
from attachment_format import BLOCK
from local_rpc import Rejected, serve
from store import ApiError, IDENTIFIER, ItemStore, Mutation, initialize_items


ROOT = Path("/primary")
DB = ROOT / "primary.sqlite"
OBJECTS = ROOT / "objects"
VAULT = os.environ["VAULT_ID"]
DIGEST = re.compile("[0-9a-f]{64}")


def connect():
    db = sqlite3.connect(DB, isolation_level=None)
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA synchronous=FULL")
    return db


def initialize():
    OBJECTS.mkdir(exist_ok=True)
    with closing(connect()) as db:
        db.execute("CREATE TABLE IF NOT EXISTS vaults(result TEXT PRIMARY KEY)")
        db.execute("INSERT OR IGNORE INTO vaults VALUES(?)", (VAULT,))
        initialize_items(db)
        db.execute("""CREATE TABLE IF NOT EXISTS attachment_version_materials(
                   vault_result TEXT, item_id TEXT, version INTEGER, refs_json BLOB NOT NULL,
                   keywrap BLOB NOT NULL, PRIMARY KEY(vault_result,item_id,version),
                   FOREIGN KEY(vault_result,item_id,version) REFERENCES item_versions)""")
        db.execute("""CREATE TABLE IF NOT EXISTS attachment_commit_observations(
                   vault_result TEXT, item_id TEXT, version INTEGER, boot_id TEXT NOT NULL,
                   lower_ns INTEGER, upper_ns INTEGER, PRIMARY KEY(vault_result,item_id,version),
                   FOREIGN KEY(vault_result,item_id,version) REFERENCES item_versions)""")


def stage(request, digest):
    length = request.length(192 * 1024 * 1024)
    received = 0
    fingerprint = hashlib.sha256()
    with tempfile.NamedTemporaryFile(dir=OBJECTS) as tmp:
        while received < length:
            block = request.rfile.read(min(BLOCK, length - received))
            if not block:
                return 400, dict(error="incomplete-upload", received=received)
            received += len(block)
            fingerprint.update(block)
            tmp.write(block)
        if fingerprint.hexdigest() != digest:
            return 422, dict(error="upload-digest", received=received)
        tmp.flush()
        os.fsync(tmp.fileno())
        try:
            os.link(tmp.name, OBJECTS / digest)
        except FileExistsError:
            if (OBJECTS / digest).stat().st_size != length:
                raise Rejected(409, "immutable-source-conflict")
        fd = os.open(OBJECTS, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return 200, dict(received=received, sha256=digest)


def validate_refs(refs, version):
    if not isinstance(refs, list) or len(refs) > 100:
        raise Rejected(422, "reference-list")
    names = set()
    for ref in refs:
        if (set(ref) != {"kind", "name", "revision", "size", "sha256"}
                or ref["kind"] != "attachment" or not IDENTIFIER.fullmatch(ref["name"])
                or ref["name"] in names or type(ref["revision"]) is not int or ref["revision"] != version
                or type(ref["size"]) is not int or ref["size"] < 28 or not DIGEST.fullmatch(ref["sha256"])):
            raise Rejected(422, "attachment-reference")
        names.add(ref["name"])
        file = OBJECTS / ref["sha256"]
        if not file.is_file() or file.stat().st_size != ref["size"]:
            raise Rejected(409, "source-material-incomplete")


def commit(payload):
    item = payload["item"]
    if not IDENTIFIER.fullmatch(item):
        raise Rejected(422, "item-id")
    mutation = Mutation.parse(payload["mutation"])
    refs = payload["attachments"]
    keywrap = base64.b64decode(payload["keywrap"], validate=True)
    if not 0 < len(keywrap) <= 4096:
        raise Rejected(422, "invalid-keywrap")
    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        version = (mutation.expected or 0) + 1
        validate_refs(refs, version)
        committed = ItemStore.write(db, VAULT, "local-attachment-fixture", item, mutation)
        key = (VAULT, item, version)
        prior = db.execute("""SELECT refs_json,keywrap FROM attachment_version_materials
                              WHERE vault_result=? AND item_id=? AND version=?""", key).fetchone()
        materials = (wire(refs), keywrap)
        if prior is not None:
            if prior != materials:
                raise Rejected(409, "operation-material-conflict")
            observation = db.execute("""SELECT boot_id,lower_ns,upper_ns FROM attachment_commit_observations
                                   WHERE vault_result=? AND item_id=? AND version=?""", key).fetchone()
            return 200, dict(receipt=committed, replay=True, commitBootId=observation[0] if observation else None,
                             commitBoundaryNs=list(observation[1:]) if observation else None)
        db.execute("INSERT INTO attachment_version_materials VALUES(?,?,?,?,?)", (*key, *materials))
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        lower = time.monotonic_ns()
        db.commit()
        upper = time.monotonic_ns()
        # This post-commit observation can be lost to a crash. A replay in that gap reports unknown.
        db.execute("INSERT INTO attachment_commit_observations VALUES(?,?,?,?,?,?)", (*key, boot_id, lower, upper))
    return 200, dict(receipt=committed, replay=False, commitBootId=boot_id, commitBoundaryNs=[lower, upper])


def dispatch(request):
    match = re.fullmatch(r"/objects/([a-f0-9]{64})", request.path)
    if request.command == "PUT" and match:
        return stage(request, match[1])
    if request.command == "POST" and request.path == "/commit":
        try:
            return commit(request.payload())
        except ApiError as exc:
            raise Rejected(exc.status, exc.code) from None
        except (ValueError, TypeError, KeyError):
            raise Rejected(422, "invalid-material-request") from None
    raise Rejected(404, "unknown-path")


if __name__ == "__main__":
    initialize()
    serve("/ingest/api.sock", dispatch)
