"""Versioned encrypted file material on the existing authenticated local Gateway."""
import base64
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import sys
import tempfile
import time
from file_limits import ENVELOPE_OVERHEAD_BYTES, MAX_OBJECT_BYTES

sys.path[:0] = ["/", "/persistent"]
from persistent import server as persistent
from session import ApiError, Directory, Denial, Mutation, Refused, check, jwt, rt

OBJECTS = Path("/data/objects")
ROUTE = re.compile(r"/files/([A-Za-z0-9_-]{1,128})/([1-9][0-9]{0,8})(?:/([a-f0-9]{64}))?")
SLOT = re.compile(r"[a-f0-9]{32}")
HASH = re.compile(r"[a-f0-9]{64}")
BLOCK = 256 * 1024


def reject(status, code):
    raise ApiError(status, code)


def stage(handler, digest, check_publication):
    lengths = handler.headers.get_all("Content-Length") or []
    if handler.headers.get("Transfer-Encoding") or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,9}", lengths[0]):
        reject(400, "content-length")
    total = int(lengths[0])
    if not ENVELOPE_OVERHEAD_BYTES <= total <= MAX_OBJECT_BYTES:
        reject(413, "attachment-size")
    fingerprint = hashlib.sha256()
    with tempfile.NamedTemporaryFile(dir=OBJECTS) as tmp:
        remaining = total
        while remaining:
            block = handler.rfile.read(min(remaining, BLOCK))
            if not block:
                reject(400, "incomplete-upload")
            remaining -= len(block)
            tmp.write(block)
            fingerprint.update(block)
        if digest != fingerprint.hexdigest():
            reject(422, "attachment-digest")
        path = OBJECTS / digest
        tmp.flush()
        os.fsync(tmp.fileno())
        with check_publication():
            try:
                os.link(tmp.name, path)
            except FileExistsError:
                if path.stat().st_size != total:
                    reject(409, "immutable-source-conflict")
            fd = os.open(OBJECTS, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    return {"size": total, "sha256": digest}


def commit(app, db, caller, vault, item, version, body):
    if not isinstance(body, dict) or set(body) != {"mutation", "attachment"}:
        reject(422, "file-version")
    mutation = Mutation.parse(body["mutation"])
    ref = body["attachment"]
    if (version != (mutation.expected or 0) + 1 or not isinstance(ref, dict)
            or set(ref) != {"name", "kind", "size", "revision", "sha256"} or ref["kind"] != "attachment"
            or type(ref["revision"]) is not int or ref["revision"] != version
            or not isinstance(ref["name"], str) or not SLOT.fullmatch(ref["name"])
            or not isinstance(ref["sha256"], str) or not HASH.fullmatch(ref["sha256"])
            or type(ref["size"]) is not int or not ENVELOPE_OVERHEAD_BYTES <= ref["size"] <= MAX_OBJECT_BYTES):
        reject(422, "invalid-file-reference")
    path = OBJECTS / ref["sha256"]
    if not path.is_file() or path.stat().st_size != ref["size"]:
        reject(409, "source-material-incomplete")
    if mutation.expected:
        old = db.execute("SELECT refs_json FROM attachment_version_materials WHERE vault_result=? AND item_id=? AND version=?",
                         (vault,item,mutation.expected)).fetchone()
        if old and len(json.loads(old[0]))>1:
            reject(409, "multiple-attachments-require-aware-client")
    result = app.items.apply_in(db, item, mutation, caller, file_commit=True)
    refs = json.dumps([ref], sort_keys=True, separators=(",", ":")).encode()
    key = (vault, item, version)
    prior = db.execute("SELECT refs_json FROM attachment_version_materials WHERE vault_result=? AND item_id=? AND version=?", key).fetchone()
    if prior and prior[0] != refs:
        reject(409, "operation-material-conflict")
    if prior is None:
        keywrap, = db.execute("SELECT envelope FROM vaults WHERE result=?", (vault,)).fetchone()
        db.execute("INSERT INTO attachment_version_materials VALUES(?,?,?,?,?)", (*key, refs, keywrap))
    return result


class FileItems(persistent.RetainedItems):
    def apply_in(self, db, item, mutation, caller, *, file_commit=False, **options):
        if mutation and not file_commit:
            vault=self.vault_for(db,caller)
            replay=db.execute("SELECT 1 FROM item_versions WHERE vault_result=? AND device=? AND operation_id=?",
                              (vault,caller.thumb,mutation.operation)).fetchone()
            current=db.execute("""SELECT m.refs_json FROM item_versions v
                LEFT JOIN attachment_version_materials m USING(vault_result,item_id,version)
                WHERE v.vault_result=? AND v.item_id=? ORDER BY v.version DESC LIMIT 1""",(vault,item)).fetchone()
            # The existing ItemStore checks any replay for identical item, expected version and ciphertext.
            if not replay and current and current[0] and json.loads(current[0]):
                reject(409,"file-commit-required")
        return super().apply_in(db,item,mutation,caller,**options)


class FileApplicationMixin:
    def __enter__(self):
        super().__enter__()
        self.items=FileItems(self.db,self.directory.path)
        OBJECTS.mkdir(exist_ok=True)
        with closing(self.items.connect()) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS attachment_version_materials(
                vault_result TEXT NOT NULL, item_id TEXT NOT NULL, version INTEGER NOT NULL,
                refs_json BLOB NOT NULL, keywrap BLOB NOT NULL, PRIMARY KEY(vault_result,item_id,version),
                FOREIGN KEY(vault_result,item_id,version) REFERENCES item_versions)""")
        return self


class FileRoute:
    def allowed_file_origin(self, origin):
        return origin in (None, rt.ORIGIN)

    def dispatch(self):
        if self.server.control or not self.path.startswith("/files/"):
            return super().dispatch()
        match = ROUTE.fullmatch(self.path)
        if not match:
            return self.send(404, {"error":"unknown-file-route"})
        app = self.server.app
        item, version, digest = match[1], int(match[2]), match[3]
        try:
            with app.tx_lock:
                check(app.gateway.admit("127.0.0.1"), "network-admission")
                check(self.allowed_file_origin(self.headers.get("Origin")), "origin")
                auth = app.authority.authorize(self.command, rt.ORIGIN+self.path, self.headers)
                sid = jwt.decode(self.headers["Authorization"].split()[1], options={"verify_signature":False})["sid"]
            @contextmanager
            def authorized():
                with app.tx_lock, closing(app.items.connect()) as db, db:
                    db.execute("BEGIN IMMEDIATE")
                    who = auth()
                    Directory.check_live(db, who.thumb, "registry")
                    check(app.policy.decide(sid, who.thumb, "per-use", int(time.time()), None, None) == "allow", "daily-session-expired")
                    if self.command != "GET" and (rt.DATA / "recovery-read-only").exists():
                        reject(409, "recovery-history-gap-read-only")
                    yield db, who, app.items.vault_for(db, who)
            if self.command in ("POST","PUT"):
                with authorized():
                    pass
                if self.command == "PUT" and digest:
                    return self.send(200,stage(self,digest,authorized))
                if self.command != "POST" or digest:
                    reject(405, "file-method")
                body=self.payload()
                with authorized() as (db,caller,vault):
                    result=commit(app,db,caller,vault,item,version,body)
                return self.send(200,result)
            with authorized() as (db,_,vault):
                row=db.execute("""SELECT v.ciphertext,m.refs_json FROM item_versions v
                    JOIN attachment_version_materials m USING(vault_result,item_id,version)
                    WHERE v.vault_result=? AND v.item_id=? AND v.version=?""", (vault,item,version)).fetchone()
                if not row:
                    reject(404, "missing-file-version")
                refs=json.loads(row[1])
                if len(refs)!=1:
                    reject(409, "multiple-attachments-require-aware-client")
                if not digest:
                    return self.send(200, {"item":item,"version":version,"packet":base64.b64encode(row[0]).decode(),"ref":refs[0]})
                if refs[0]["sha256"]!=digest:
                    reject(404, "unbound-file")
                stream=(OBJECTS/digest).open("rb")
            with stream:
                self.send_response(200)
                self.send_header("Content-Type","application/octet-stream")
                self.send_header("Cache-Control","no-store")
                self.send_header("Content-Length",str(refs[0]["size"]))
                self.end_headers()
                shutil.copyfileobj(stream,self.wfile,BLOCK)
        except (ApiError, Denial, Refused, KeyError, TypeError, ValueError, sqlite3.Error) as exc:
            code = exc.status if isinstance(exc, ApiError) else 403
            return self.send(code, {"error":exc.code if isinstance(exc, ApiError) else "file-request-refused"})

    do_GET = do_PUT = do_POST = dispatch


class FileApplication(FileApplicationMixin,persistent.Application):
    pass


class FileHandler(FileRoute,persistent.Handler):
    pass


if __name__ == "__main__":
    with persistent.fence.lease():
        persistent.fence.check_source()
        rt.serve(FileApplication, FileHandler)
