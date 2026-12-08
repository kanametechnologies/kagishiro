"""Run an explicitly confirmed deletion against one bound local Vault."""
import base64
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import time
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from session import ApiError
from file_server import OBJECTS, persistent

MANUAL = Path("/manual-state")
SNAPSHOTS = MANUAL / "snapshots"
DIGEST = re.compile("[0-9a-f]{64}")
TASKS = """CREATE TABLE IF NOT EXISTS purge_jobs(op TEXT PRIMARY KEY, preview BLOB, expires INTEGER,
    nonce_hash TEXT, state TEXT, device TEXT);
CREATE TABLE IF NOT EXISTS purge_steps(op TEXT, label TEXT, target TEXT, due INTEGER, done INTEGER DEFAULT 0,
    PRIMARY KEY(op,label,target));
CREATE TABLE IF NOT EXISTS purge_block(item TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS purge_file(item TEXT, version INTEGER, PRIMARY KEY(item,version));
CREATE TABLE IF NOT EXISTS purge_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS no_recreate_purged_item BEFORE INSERT ON item_versions
WHEN EXISTS(SELECT 1 FROM purge_meta WHERE key='retired') OR EXISTS(SELECT 1 FROM purge_block WHERE item=NEW.item_id)
BEGIN SELECT RAISE(ABORT,'purged item or retired Vault'); END;"""


def wire(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def need(condition, reason, code=409):
    if not condition:
        raise ApiError(code, reason)


def identifier(value):
    try:
        return isinstance(value, str) and str(UUID(value)) == value
    except ValueError:
        return False


def backups(pins):
    # Copy lifetime starts at the snapshot's atomic publication. It is never reset on restart.
    result = []
    with closing(sqlite3.connect("file:/manual-state/manual.sqlite?mode=ro", uri=True)) as book:
        for op, encoded in book.execute("SELECT op,result FROM jobs ORDER BY op"):
            need(identifier(op), "invalid-backup-id")
            need(encoded, "snapshot-publication-in-progress")
            info = json.loads(encoded)
            directory = SNAPSHOTS / op
            if not directory.exists():
                need(info.get("available") is False and info.get("state")=="permanently-deleted",
                     "managed-snapshot-missing-without-receipt")
                continue
            need(directory.is_dir() and not directory.is_symlink(), "invalid-snapshot-path")
            pub = (directory / "signer.pub").read_bytes()
            need(sha(pub) == pins["archiveSha256"], "backup-signer-changed")
            receipt = json.loads((directory / "baselines" / (str(info["cut"]) + ".json")).read_bytes())
            raw = wire(receipt["manifest"])
            Ed25519PublicKey.from_public_bytes(pub).verify(base64.b64decode(receipt["signature"],validate=True), raw)
            need(receipt["manifest"]["vault"] == pins["vault"] and receipt["manifest"]["source"] == pins["source"]
                 and sha(raw) == receipt["sha256"] == info["baselineSha256"], "backup-cut-mismatch")
            # Round timestamp upwards to avoid shortening the configured minimum.
            published = (directory.stat().st_mtime_ns + 999999999) // 1000000000
            until=published + int(os.environ["COPY_RETENTION"])
            result.append(dict(id=op, cut=info["cut"], digest=info["baselineSha256"],retainUntil=until,
                               retainUntilUTC=datetime.fromtimestamp(until,timezone.utc).isoformat()))
    return result


def heads(db, vault):
    return dict(db.execute("""SELECT item_id,max(version) FROM item_versions WHERE vault_result=?
        AND NOT EXISTS(SELECT 1 FROM purge_block WHERE item=item_id) GROUP BY item_id ORDER BY item_id""",(vault,)))


def references(db, vault, item, version):
    found = db.execute("SELECT refs_json FROM attachment_version_materials WHERE vault_result=? AND item_id=? AND version=?",
                       (vault,item,version)).fetchone()
    return json.loads(found[0]) if found else []


def preview(db, pins, select):
    kind, target, version = select["kind"], select["target"], select["version"]
    need(type(version) is int and version >= (0 if kind in ("backup","vault") else 1) and isinstance(target,str),
         "invalid-selection",400)
    required={"kind","target","version"}
    if kind=="attachment":
        required.update(("slot","replacementSha256"))
    if kind in ("item","vault"):
        required.add("tombstoneSha256")
    need(set(select)==required, "invalid-selection",400)
    vault, public = db.execute("SELECT result,vault FROM vaults").fetchone()
    source, = db.execute("SELECT source_id FROM item_backup_cut").fetchone()
    need(public==pins["vault"] and source==pins["source"], "wrong-bound-vault")
    cut, = db.execute("SELECT coalesce(max(seq),0) FROM item_backup_feed").fetchone()
    live = heads(db,vault)
    copies = backups(pins)
    selected = []
    sequence = None
    if kind in ("item","attachment"):
        need(live.get(target)==version, "item-version-changed")
        if kind=="attachment":
            refs = references(db,vault,target,version)
            need(len(refs)==1 and refs[0]["name"]==select["slot"] and DIGEST.fullmatch(select["replacementSha256"]),
                 "attachment-scope-changed")
        selected = [target]
        sequence, = db.execute("SELECT min(seq) FROM item_backup_feed WHERE item_id=? AND (?='item' OR version=?)",
                               (target,kind,version)).fetchone()
    elif kind=="backup":
        need(any(c["id"]==target and c["cut"]==version for c in copies), "snapshot-not-found")
    elif kind=="vault":
        need(not db.execute("SELECT 1 FROM purge_meta WHERE key='retired'").fetchone(),"vault-retired",410)
        need(target==public and cut==version, "vault-cut-changed")
        selected = list(live)
    else:
        raise ApiError(400,"unknown-scope")
    if kind in ("item","vault"):
        need(isinstance(select["tombstoneSha256"],dict) and set(select["tombstoneSha256"])==set(selected)
             and all(isinstance(v,str) and DIGEST.fullmatch(v) for v in select["tombstoneSha256"].values()),
             "tombstone-inventory-changed")
    versions = []
    for item in selected:
        for v, digest, seq in db.execute("""SELECT version,ciphertext_sha256,seq FROM item_backup_feed
             WHERE item_id=? AND (? !='attachment' OR version=?) ORDER BY version""", (item,kind,version)):
            versions.append(dict(item=item,version=v,seq=seq,ciphertextSha256=digest,
                attachmentSlots=[x["name"] for x in references(db,vault,item,v)]))
    for copy in copies:
        copy["selected"] = kind=="vault" or (kind=="backup" and copy["id"]==target)
        copy["scopeCovered"] = (copy["cut"]>=sequence) if sequence is not None else (kind=="vault" or copy["id"]==target)
    return dict(selection=select,source=source,vault=public,versions=versions,head=dict((i,live[i]) for i in selected),
                managedCopies=copies,incrementalArchive={"selected":False,"mode":"append-only","physicalExpiry":None,
                "scope":"all published versions","readable":"until separate destination retirement"},
                externalCopies={"inventory":"unknown","remoteDeletion":False},cut=cut if kind=="vault" else None)


def verify_delivery(db, versions):
    if not versions:
        return
    with closing(sqlite3.connect("file:/progress/delivery.sqlite?mode=ro",uri=True)) as progress:
        for v in versions:
            row = progress.execute("SELECT item,version,item_sha,receipt_sha,settled_ns FROM delivery WHERE seq=?",(v["seq"],)).fetchone()
            need(row and row[:3]==(v["item"],v["version"],v["ciphertextSha256"]) and row[3] and row[4],
                 "await-verified-incremental-backup")


def queue(db, op, plan, replacement, caller):
    verify_delivery(db, plan["versions"])
    sel = plan["selection"]
    vault, = db.execute("SELECT result FROM vaults").fetchone()
    kind = sel["kind"]
    work = []
    if kind=="attachment":
        raw = base64.b64decode(replacement, validate=True)
        need(0<len(raw)<=256*1024 and sha(raw)==sel["replacementSha256"], "replacement-changed")
        item, version = sel["target"],sel["version"]
        db.execute("INSERT INTO purge_file VALUES(?,?)",(item,version))
        db.execute("""INSERT INTO item_versions(vault_result,item_id,version,device,operation_id,expected_version,ciphertext,sha256)
              VALUES(?,?,?,?,?,?,?,?)""",(vault,item,version+1,caller,op,version,raw,sha(raw)))
        persistent.fence.capture_history(db)
        for ref in references(db,vault,item,version):
            work.append(("source-object",ref["sha256"],0))
    elif kind in ("item","vault"):
        need(isinstance(replacement,dict) and replacement.keys()==plan["head"].keys(),"tombstone-inventory-changed")
        for item,head in plan["head"].items():
            sealed=base64.b64decode(replacement[item],validate=True)
            need(0<len(sealed)<=256*1024 and sha(sealed)==sel["tombstoneSha256"][item],"tombstone-changed")
            mutation_id=sha(wire([op,item]))
            db.execute("""INSERT INTO item_versions(vault_result,item_id,version,device,operation_id,expected_version,ciphertext,sha256)
                    VALUES(?,?,?,?,?,?,?,?)""",(vault,item,head+1,caller,mutation_id,head,sealed,sha(sealed)))
            db.execute("INSERT INTO purge_block VALUES(?)",(item,))
            work.append(("source-item",item,0))
            for row in db.execute("SELECT refs_json FROM attachment_version_materials WHERE item_id=?",(item,)):
                for ref in json.loads(row[0]):
                    work.append(("source-object",ref["sha256"],0))
        persistent.fence.capture_history(db)
    if kind=="vault":
        db.execute("INSERT INTO purge_meta VALUES('retired',?)",(op,))
        db.execute("""CREATE TRIGGER IF NOT EXISTS manual_jobs.no_snapshot_after_vault_retirement
             BEFORE INSERT ON jobs BEGIN SELECT RAISE(ABORT,'retired Vault'); END""")
    for copy in plan["managedCopies"]:
        if copy["selected"]:
            work.append(("managed-snapshot",copy["id"],copy["retainUntil"]))
    for label,target,due in work:
        db.execute("INSERT OR IGNORE INTO purge_steps(op,label,target,due) VALUES(?,?,?,?)",(op,label,target,due))
    db.execute("UPDATE purge_jobs SET state='accepted' WHERE op=?",(op,))


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def clear_snapshot(op, target):
    need(identifier(op) and identifier(target),"invalid-snapshot-locator")
    original = SNAPSHOTS / target
    trash = MANUAL / ("purge-" + op + "-" + target)
    if original.exists():
        need(not original.is_symlink() and not trash.exists(),"invalid-snapshot-path")
        original.rename(trash)
        fsync_dir(SNAPSHOTS)
        fsync_dir(MANUAL)
    if trash.exists():
        need(not trash.is_symlink(),"invalid-staging-path")
        shutil.rmtree(trash)
        fsync_dir(MANUAL)
    with closing(sqlite3.connect(MANUAL/"manual.sqlite")) as book, book:
        row=book.execute("SELECT result FROM jobs WHERE op=?",(target,)).fetchone()
        need(row and row[0],"missing-copy-ledger")
        receipt=json.loads(row[0])
        receipt.update(available=False,state="permanently-deleted",purgeOperation=op)
        book.execute("UPDATE jobs SET result=? WHERE op=?",(wire(receipt),target))


def step(db):
    row = db.execute("""SELECT op,label,target FROM purge_steps WHERE done=0 AND due<=?
                        ORDER BY rowid LIMIT 1""", (int(time.time()),)).fetchone()
    if not row:
        return False
    op,label,target = row
    if label=="source-item":
        # Preserve receipt, original length and immutable chain for later independent checkpoints.
        plan=json.loads(db.execute("SELECT preview FROM purge_jobs WHERE op=?",(op,)).fetchone()[0])
        db.execute("UPDATE item_versions SET ciphertext=zeroblob(length(ciphertext)) WHERE item_id=? AND version<=?",
                   (target,plan["head"][target]))
    elif label=="source-object":
        need(DIGEST.fullmatch(target),"invalid-ciphertext-locator")
        shared = db.execute("""SELECT 1 FROM attachment_version_materials m,json_each(m.refs_json) r
          WHERE json_extract(r.value,'$.sha256')=? AND NOT EXISTS(SELECT 1 FROM purge_block WHERE item=m.item_id)
          AND NOT EXISTS(SELECT 1 FROM purge_file f WHERE f.item=m.item_id AND f.version=m.version) LIMIT 1""",(target,)).fetchone()
        if not shared:
            (OBJECTS/target).unlink(missing_ok=True)
            fsync_dir(OBJECTS)
    elif label=="managed-snapshot":
        clear_snapshot(op,target)
    else:
        raise ValueError("unknown persisted task")
    db.execute("UPDATE purge_steps SET done=1 WHERE op=? AND label=? AND target=?",row)
    return True


def status(db, op):
    row = db.execute("SELECT state,preview FROM purge_jobs WHERE op=?", (op,)).fetchone()
    need(row is not None,"unknown-operation",404)
    plan = json.loads(row[1])
    rows = [dict(kind=label,target=target,eligibleAt=due,processed=count)
            for label,target,due,count in db.execute("SELECT label,target,due,done FROM purge_steps WHERE op=? ORDER BY rowid",(op,))]
    pending = [s for s in rows if not s["processed"]]
    state = ("completed" if not pending else "pending") if row[0]=="accepted" else row[0]
    copies=[]
    for copy in plan["managedCopies"]:
        present=(SNAPSHOTS/copy["id"]).is_dir()
        recorded=db.execute("SELECT 1 FROM purge_steps WHERE label='managed-snapshot' AND target=? AND done=1",
                            (copy["id"],)).fetchone()
        missing="cleared" if recorded else "unavailable-unconfirmed"
        copies.append({**copy,"available":present,"currentState":(missing if not present else
                       "readable-within-retention" if time.time()<copy["retainUntil"] else "readable-eligible")})
    selected=plan["selection"]
    effect={"item":"item-absent","attachment":"parent-kept-selected-file-unavailable",
            "backup":"no-primary-change","vault":"vault-retired"}[selected["kind"]]
    return dict(operation=op,state=state,steps=rows,pending=pending,processed=sum(s["processed"] for s in rows),
                selection=selected,dailyEffect=effect if row[0]=="accepted" else "no-change",
                managedCopies=copies,incrementalArchive=plan["incrementalArchive"],
                externalCopies=plan["externalCopies"])
