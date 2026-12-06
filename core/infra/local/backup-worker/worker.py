"""Deliver an entire committed SQLite item history to the append-only local destination."""
import argparse
import http.client
import json
import os
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from api import BASELINE, VERSION, Connection, request, scope, sha, verify_receipt, wire

PROGRESS = "/progress/delivery.sqlite"
SOURCE = Path(os.environ["SOURCE_DB"])
DELIVERY_ERRORS = (OSError, RuntimeError, ValueError, InvalidSignature, sqlite3.Error, http.client.HTTPException)


def connect(path, *, readonly=False):
    uri = Path(path).as_uri() + ("?mode=ro" if readonly else "?mode=rwc")
    db = sqlite3.connect(uri, uri=True, timeout=5)
    db.row_factory = sqlite3.Row
    if not readonly:
        db.execute("PRAGMA synchronous=FULL")
    return db


def initialize(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS binding (id INTEGER PRIMARY KEY CHECK (id=1), source TEXT, vault TEXT);
        CREATE TABLE IF NOT EXISTS initial_cut (cut INTEGER PRIMARY KEY, receipt_sha TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS delivery (
            seq INTEGER PRIMARY KEY, item TEXT NOT NULL, version INTEGER NOT NULL, op TEXT NOT NULL,
            item_sha TEXT NOT NULL, precommit_utc TEXT, first_seen_ns INTEGER NOT NULL,
            tries INTEGER NOT NULL DEFAULT 0, intended_sha TEXT, receipt_sha TEXT, settled_ns INTEGER,
            UNIQUE(item,version));
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY, seq INTEGER, time_ns INTEGER NOT NULL, event TEXT NOT NULL, detail TEXT);
    """)
    with db:
        expected = (scope()["source"],scope()["vault"])
        db.execute("INSERT OR IGNORE INTO binding VALUES (1,?,?)", expected)
        if tuple(db.execute("SELECT source,vault FROM binding").fetchone()) != expected:
            raise ValueError("progress belongs to another source or vault")


def log(db, seq, event, detail=None):
    db.execute("INSERT INTO history(seq,time_ns,event,detail) VALUES (?,?,?,?)",
               (seq, time.time_ns(), event, detail))


def discover(db, source):
    """Pin the first observation of a committed event. Retries never update either time."""
    with db:
        db.execute("BEGIN IMMEDIATE")
        cut = source.execute("SELECT source_id FROM item_backup_cut").fetchone()
        if not cut or cut[0] != scope()["source"]:
            raise ValueError("source identity mismatch")
        last = db.execute("SELECT coalesce(max(seq),0) FROM delivery").fetchone()[0]
        for row in source.execute("SELECT * FROM item_backup_feed WHERE seq>? ORDER BY seq LIMIT 256", (last,)):
            if row["seq"] != last + 1:
                raise ValueError("source sequence gap")
            db.execute("""INSERT INTO delivery(seq,item,version,op,item_sha,precommit_utc,first_seen_ns)
                          VALUES (?,?,?,?,?,?,?)""", (row["seq"], row["item_id"], row["version"],
                          row["operation_id"], row["ciphertext_sha256"], row["precommit_utc"], time.time_ns()))
            log(db, row["seq"], "pending")
            last = row["seq"]


def materials(source, job):
    source.execute("BEGIN")
    try:
        row = source.execute("""SELECT v.ciphertext,v.vault_result FROM item_backup_feed f JOIN item_versions v
                                USING(vault_result,item_id,version) WHERE f.seq=? AND f.item_id=? AND
                                f.version=? AND f.operation_id=? AND f.source_id=?""",
                             (job["seq"], job["item"], job["version"], job["op"], scope()["source"])).fetchone()
        if not row or sha(row["ciphertext"]) != job["item_sha"]:
            raise ValueError("source event and ciphertext mismatch")
        vault = row["vault_result"]
        has_attachments = source.execute("""SELECT 1 FROM sqlite_master
                    WHERE type='table' AND name='attachment_version_materials'""").fetchone()
        columns = {v["name"] for v in source.execute("PRAGMA table_info(vaults)")}
        if "header" in columns:
            header = source.execute("SELECT header FROM vaults WHERE result=?", (vault,)).fetchone()
            if not header or json.loads(header[0])["vault"] != scope()["vault"]:
                raise ValueError("source vault identity mismatch")
            keywrap, revision = header[0].encode("utf-8"), 1
        else:
            envelope = source.execute("SELECT vault,key_version,envelope FROM vaults WHERE result=?", (vault,)).fetchone()
            if not envelope or envelope["vault"] != scope()["vault"]:
                raise ValueError("source vault identity mismatch")
            keywrap, revision = envelope["envelope"], envelope["key_version"]
        objects = [("item", job["item"], job["version"], row["ciphertext"]), ("keywrap", "owner-slot", revision, keywrap)]
        attachment_row = has_attachments and source.execute("""SELECT refs_json,keywrap FROM attachment_version_materials
                    WHERE vault_result=? AND item_id=? AND version=?""", (vault, job["item"], job["version"])).fetchone()
        refs = []
        if attachment_row:
            if attachment_row["keywrap"] != keywrap:
                raise ValueError("attachment keywrap differs from source vault")
            refs = json.loads(attachment_row["refs_json"])
            if not isinstance(refs, list) or len(refs) > 100:
                raise ValueError("invalid attachment list")
            names = set()
            for ref in refs:
                if (not isinstance(ref, dict) or set(ref) != {"kind","name","revision","sha256","size"}
                        or ref["kind"] != "attachment" or type(ref["revision"]) is not int
                        or ref["revision"] != job["version"] or not isinstance(ref["name"], str)
                        or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", ref["name"]) or ref["name"] in names
                        or not isinstance(ref["sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", ref["sha256"])
                        or type(ref["size"]) is not int or not 28 <= ref["size"] <= 192 * 1024 * 1024):
                    raise ValueError("invalid attachment reference")
                names.add(ref["name"])
        return objects, refs
    finally:
        source.rollback()


def upload(path, data):
    status, body = request("PUT", path, data)
    if status not in (200, 201):
        raise RuntimeError(f"destination HTTP {status}")
    return status, body


def upload_attachment(ref):
    # Stream from the same read-only source volume as the committed version map.
    path = SOURCE.parent / "objects" / ref["sha256"]
    with path.open("rb") as stream:
        if os.fstat(stream.fileno()).st_size != ref["size"]:
            raise ValueError("attachment length differs from committed reference")
        conn = Connection("localhost", timeout=60, blocksize=256 * 1024)
        try:
            conn.request("PUT", "/objects/"+ref["sha256"], stream, headers={
                "Authorization":"Bearer "+Path("/role/token").read_text(), "Content-Length":str(ref["size"])})
            response = conn.getresponse()
            body = response.read()
            if response.status != 200 or json.loads(body).get("sha256") != ref["sha256"]:
                raise ValueError(f"attachment upload refused HTTP {response.status}")
        finally:
            conn.close()


def confirmed_digest(response, expected):
    try:
        digest = verify_receipt(response)["sha256"]
    except (KeyError, TypeError) as err:
        raise ValueError("malformed destination receipt") from err
    if digest != expected:
        raise ValueError("signed receipt is for different material")
    return digest


def initial_baseline(db, source):
    """Seal the source migration cut as soon as all of its versions have durable receipts."""
    cut = source.execute("SELECT baseline_through_seq FROM item_backup_cut").fetchone()[0]
    stored = db.execute("SELECT cut FROM initial_cut").fetchone()
    if stored:
        if stored[0] != cut:
            raise ValueError("source baseline cut changed")
        return
    rows = list(db.execute("SELECT seq,receipt_sha FROM delivery WHERE seq<=? ORDER BY seq",(cut,)))
    if len(rows) != cut or any(not r["receipt_sha"] for r in rows):
        return
    body = wire({"schema":BASELINE,**scope(),"cut":cut,"versions":[r["receipt_sha"] for r in rows]})
    _, response = upload("/baselines/"+str(cut),body)
    digest = confirmed_digest(response,sha(body))
    with db:
        db.execute("INSERT OR IGNORE INTO initial_cut VALUES (?,?)",(cut,digest))


def settle(db, seq, digest, http_status):
    """An old acknowledgement can settle only its original persisted manifest."""
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT intended_sha,receipt_sha FROM delivery WHERE seq=?", (seq,)).fetchone()
        if not row or row["intended_sha"] != digest:
            raise ValueError("acknowledgement does not match intended manifest")
        detail = f"{http_status} {digest}"
        if row["receipt_sha"]:
            if row["receipt_sha"] != digest:
                raise ValueError("receipt changed")
            log(db, seq, "duplicate-ack", detail)
            return
        db.execute("UPDATE delivery SET receipt_sha=?,settled_ns=? WHERE seq=?", (digest,time.time_ns(),seq))
        log(db, seq, "settled", detail)
        if db.execute("SELECT 1 FROM history WHERE seq=? AND event='retry' LIMIT 1", (seq,)).fetchone():
            log(db, seq, "recovered")


def deliver(db, source, job):
    seq = job["seq"]
    previous = None
    if job["version"] > 1:
        parent = db.execute("SELECT receipt_sha FROM delivery WHERE item=? AND version=?",
                            (job["item"],job["version"]-1)).fetchone()
        if not parent or not parent[0]:
            raise ValueError("unsettled predecessor")
        previous = parent[0]
    refs, objects = [], []
    inline, attachments = materials(source, job)
    for kind, name, revision, data in inline:
        digest = sha(data)
        refs.append({"kind":kind,"name":name,"revision":revision,"size":len(data),"sha256":digest})
        objects.append((digest,data))
    manifest = {"schema":VERSION, **scope(), "seq":seq, "item":job["item"], "version":job["version"],
                "operation":job["op"], "previous":previous, "objects":refs+attachments}
    body = wire(manifest)
    wanted = sha(body)
    with db:
        updated = db.execute("""UPDATE delivery SET intended_sha=? WHERE seq=? AND
                             (intended_sha IS NULL OR intended_sha=?)""", (wanted,seq,wanted))
        if updated.rowcount != 1:
            raise ValueError("source materials changed on retry")
    for digest, data in objects:
        upload("/objects/"+digest, data)
    for ref in attachments:
        upload_attachment(ref)
    status, response = upload("/versions/"+str(seq),body)
    confirmed_digest(response,wanted)
    settle(db, seq, wanted, status)


def one(db, source):
    discover(db, source)
    baseline_error = None
    try:
        initial_baseline(db, source)
    except DELIVERY_ERRORS as error:
        baseline_error = f"{type(error).__name__}: {error}"
        with db:
            last = db.execute("SELECT detail FROM history WHERE seq=0 ORDER BY id DESC LIMIT 1").fetchone()
            if not last or last[0] != baseline_error:
                log(db,0,"baseline-retry",baseline_error)
    with db:
        db.execute("BEGIN IMMEDIATE")
        job = db.execute("SELECT * FROM delivery WHERE receipt_sha IS NULL ORDER BY seq LIMIT 1").fetchone()
        if not job:
            return 1 if baseline_error else 0.2
        db.execute("UPDATE delivery SET tries=tries+1 WHERE seq=?", (job["seq"],))
        log(db, job["seq"], "attempt", str(job["tries"]+1))
    try:
        deliver(db, source, job)
        return 0
    except DELIVERY_ERRORS as error:
        with db:
            log(db, job["seq"], "retry", f"{type(error).__name__}: {error}")
        return min(5, 0.25 * 2**min(job["tries"],5))


def status(db):
    db.execute("BEGIN")
    try:
        jobs = [dict(r) for r in db.execute("SELECT * FROM delivery ORDER BY seq")]
        history = [dict(r) for r in db.execute("SELECT * FROM history ORDER BY id")]
        pending = [r for r in jobs if r["receipt_sha"] is None]
        latest = {}
        for job in jobs:
            if job["receipt_sha"]:
                latest[job["item"]] = max(job["version"],latest.get(job["item"],0))
        now = time.time_ns()
        baseline = db.execute("SELECT * FROM initial_cut").fetchone()
        return {"observedNs":now,"initialBaseline":dict(baseline) if baseline else None,
                "pending":len(pending),"settled":len(jobs)-len(pending),
                "oldestPendingObservedAgeNs":max((max(0,now-r["first_seen_ns"]) for r in pending),default=0),
                "latestAcknowledgedByItem":latest,"jobs":jobs,"events":history}
    finally:
        db.rollback()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("serve","status"), nargs="?", default="serve")
    if parser.parse_args().command == "status":
        with closing(connect(PROGRESS,readonly=True)) as db:
            print(json.dumps(status(db)))
        return
    with closing(connect(PROGRESS)) as db:
        initialize(db)
        while True:
            try:
                with closing(connect(SOURCE,readonly=True)) as source:
                    delay = one(db, source)
            except DELIVERY_ERRORS as err:
                print(json.dumps({"event":"worker-unavailable","atNs":time.time_ns(),
                                  "error":f"{type(err).__name__}: {err}"}),flush=True)
                delay = 1
            if delay:
                time.sleep(delay)


if __name__ == "__main__":
    main()
