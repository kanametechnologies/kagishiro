"""Offline recovery worker. Its mounts separate durable authority, archive and replacement."""
from contextlib import closing
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path[:0] = ["/persistent", "/items"]
from fence import CONTROL, STATE, lease, persist
from store import initialize_items

ORIGINAL = Path("/original")
TARGET = Path("/target")
ARCHIVE = Path("/archive")
CAPSULE = CONTROL / "capsule"
TRUST_FILES = ("identity.json", "persistent-identity.json", "persistent-binding.json", "continuity-id")
TABLES = ("configuration", "grants", "owners", "vaults", "devices", "consumptions", "paired_devices")


def wire(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",",":"), allow_nan=False).encode()


def sha(value):
    return hashlib.sha256(value).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_bytes())


def readonly(path):
    return sqlite3.connect(path.as_uri()+"?mode=ro", uri=True)


def stream_hash(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def prepare(c):
    """Capture service identity and authorization metadata before loss; never copy item rows."""
    state = read(STATE)
    require(state["active"] == c["original"] and state["installation"] == c["installation"],"source not active")
    seal = read(ORIGINAL/"persistent-identity.json")
    require(all(seal[k] == c[k] for k in ("installation","deployment","source","vault")),"scope mismatch")
    with closing(readonly(ORIGINAL/"enrollment.sqlite")) as db:
        db.execute("BEGIN")
        cut = db.execute("SELECT source_id,baseline_through_seq FROM item_backup_cut").fetchone()
        require(cut[0] == c["source"],"source mismatch")
        require(db.execute("SELECT vault FROM vaults").fetchone() == (c["vault"],),"Vault mismatch")
        pin = {k:c[k] for k in ("deployment","installation","vault","source","signer","owner","original")}
        pin.update(sourceBaseline=cut[1], epoch=state["epoch"])
        if (CAPSULE/"binding.json").exists():
            require(read(CAPSULE/"binding.json") == pin,"previous recovery pin differs")
            return {"prepared":True,"source":cut[0],"retainedTables":TABLES,"itemRowsInCapsule":0}
        CAPSULE.mkdir(exist_ok=True)
        tmp = CAPSULE/"seed.new"
        tmp.unlink(missing_ok=True)
        with closing(sqlite3.connect(tmp)) as seed, seed:
            for table in TABLES + ("challenges",):
                ddl, = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
                seed.execute(ddl)
                if table == "challenges":
                    continue
                for row in db.execute("SELECT * FROM "+table):
                    if table == "vaults":
                        row = (*row[:-1], b"")
                    if table == "grants" and row[-1] != "consumed":
                        continue
                    seed.execute("INSERT INTO "+table+" VALUES("+",".join("?"*len(row))+")",row)
        for filename in TRUST_FILES:
            persist(CAPSULE/filename,(ORIGINAL/filename).read_bytes())
        os.replace(tmp,CAPSULE/"seed.sqlite")
    persist(CAPSULE/"binding.json",wire(pin))
    return {"prepared":True,"source":cut[0],"retainedTables":TABLES,"itemRowsInCapsule":0}


def fence_original(c):
    with lease():
        state = read(STATE)
        pin = read(CAPSULE/"binding.json")
        require(pin["installation"]==c["installation"] and state["epoch"]==pin["epoch"],"fence identity mismatch")
        if state["active"] is None and state.get("previous")==c["original"]:
            return {"active":None,"previous":c["original"]}
        require(state["active"]==c["original"]==pin["original"],"unexpected current writer")
        state.update(active=None,previous=c["original"])
        persist(STATE,wire(state))
        return {"active":None,"previous":c["original"]}


def checked_view(c):
    pin = read(CAPSULE/"binding.json")
    require(all(pin[k] == c[k] for k in ("deployment","installation","vault","source","original","owner")),"restore scope mismatch")
    state = read(STATE)
    require(state["active"] in (None,c["replacement"]) and state.get("previous")==pin["original"]
            and state["epoch"]==pin["epoch"],"original writer not fenced")
    cut = c["cut"]
    require(type(cut) is int and cut > 0, "invalid cut")
    key = (ARCHIVE/"signer.pub").read_bytes()
    require(sha(key)==pin["signer"],"wrong archive signer")
    verifier = Ed25519PublicKey.from_public_bytes(key)
    def receipt(path,schema):
        r=read(ARCHIVE/path)
        m=r["manifest"]
        require(m["schema"]==schema and (m["source"],m["vault"])==(pin["source"],pin["vault"]),"manifest scope mismatch")
        require(r["sha256"]==sha(wire(m)),"manifest hash mismatch")
        verifier.verify(base64.b64decode(r["signature"],validate=True),wire(m))
        return m,r["sha256"]
    b,base=receipt(f"baselines/{cut}.json","kagishiro-backup-baseline-v1")
    require(b["cut"]==cut and len(b["versions"])==cut,"cut mismatch")
    rows=[]
    previous={}
    wraps=set()
    with closing(readonly(Path("/registry/devices.sqlite"))) as db:
        db.execute("BEGIN")
        require(db.execute("SELECT live FROM authority_availability WHERE singleton=1").fetchone()==(1,),"authority unavailable")
        require(db.execute("SELECT state FROM devices WHERE id=?",(c["owner"],)).fetchone()==("active",),"Owner not current")
        rev,=db.execute("SELECT coalesce(max(seq),0) FROM events").fetchone()
        history=list(db.execute("SELECT seq,item,version,operation,device,digest FROM source_lineage WHERE source=? ORDER BY seq",(pin["source"],)))
    require(len(history)>=cut and all(r[0]==i for i,r in enumerate(history,1)),"trusted history incomplete")
    for seq,digest in enumerate(b["versions"],1):
        m,h=receipt(f"versions/{seq}.json","kagishiro-backup-version-v1")
        item=m["item"]
        version=m["version"]
        require(h==digest and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",item) and m["seq"]==seq,"bad baseline member")
        require(previous.get(item,(0,None))==(version-1,m["previous"]),"invalid version chain")
        previous[item]=(version,h)
        objects=m["objects"]
        require([r["kind"] for r in objects].count("item")==1 and [r["kind"] for r in objects].count("keywrap")==1,
                "missing required material")
        names=set()
        for ref in objects:
            d=ref["sha256"]
            require(re.fullmatch("[a-f0-9]{64}",d) and ref["kind"] in ("attachment","item","keywrap"),"invalid object")
            path=ARCHIVE/"objects"/d
            require(path.is_file() and path.stat().st_size==ref["size"] and stream_hash(path)==d,"missing or corrupt "+ref["kind"])
            if ref["kind"]=="item":
                require((ref["name"],ref["revision"])==(item,version),"wrong item reference")
                itemref=ref
            elif ref["kind"]=="keywrap":
                require((ref["name"],ref["revision"])==("owner-slot",1),"wrong keywrap generation")
                wraps.add(d)
            else:
                require(isinstance(ref["name"],str) and ref["name"] not in names and ref["revision"]==version,"invalid attachment")
                names.add(ref["name"])
        _, hi, hv, hop, author, hdigest=history[seq-1]
        require((hi,hv,hop,hdigest)==(item,version,m["operation"],itemref["sha256"]),"trusted history diverges")
        rows.append((m,author))
    require(len(wraps)==1,"unsupported key rotation")
    view={"deployment":pin["deployment"],"source":pin["source"],"vault":pin["vault"],"replacement":c["replacement"],
          "recoverableCut":cut,"trustedSourceHead":len(history),"mode":"read-write" if cut==len(history) else "read-only",
          "baselineSha256":base,"signerSha256":pin["signer"],"authorityRevision":rev,"items":dict((k,v[0]) for k,v in previous.items()),
          "versions":[{"seq":m["seq"],"item":m["item"],"version":m["version"],"operation":m["operation"],"objects":m["objects"]} for m,_ in rows]}
    return view,rows,wraps.pop()


def verify_target(view,rows,wrap,confirm):
    require((TARGET/".restore-confirmation").read_text()==confirm, "replacement confirmation mismatch")
    for filename in TRUST_FILES:
        require((TARGET/filename).read_bytes()==(CAPSULE/filename).read_bytes(),"target service trust mismatch")
    require((TARGET/"recovery-read-only").exists()==(view["mode"]=="read-only"),"target write policy mismatch")
    with closing(readonly(TARGET/"enrollment.sqlite")) as db:
        db.execute("BEGIN")
        require(db.execute("SELECT source_id FROM item_backup_cut").fetchone()==(view["source"],),"target source mismatch")
        vault,keywrap=db.execute("SELECT vault,envelope FROM vaults").fetchone()
        require(vault==view["vault"] and sha(keywrap)==wrap,"target keywrap mismatch")
        actual=list(db.execute("""SELECT f.seq,f.item_id,f.version,f.operation_id,f.device,v.ciphertext
                           FROM item_backup_feed f JOIN item_versions v USING(vault_result,item_id,version) ORDER BY f.seq"""))
        require(len(actual)==len(rows),"target row count differs")
        for (m,author),row in zip(rows,actual):
            ref=next(r for r in m["objects"] if r["kind"]=="item")
            require(row[:5]==(m["seq"],m["item"],m["version"],m["operation"],author) and sha(row[5])==ref["sha256"],"target version mismatch")
            refs=[r for r in m["objects"] if r["kind"]=="attachment"]
            attached=db.execute("SELECT refs_json,keywrap FROM attachment_version_materials WHERE item_id=? AND version=?", (m["item"],m["version"])).fetchone()
            require((not refs and attached is None) or
                    (refs and attached and json.loads(attached[0])==refs and sha(attached[1])==wrap),"target attachment map mismatch")
            for a in refs:
                require(stream_hash(TARGET/"objects"/a["sha256"])==a["sha256"],"target attachment mismatch")


def restore(c, confirm, interrupt=0):
    # If the volume commit survived but the host lost its reply, finish the same confirmed
    # switch without copying anything over a potentially running destination.
    state=read(STATE)
    if state["active"]==c["replacement"]:
        require(state.get("confirmation")==confirm,"another cut already committed")
        view,rows,wrap=checked_view(c)
        require(sha(wire(view))==confirm,"authority or history changed since confirmation")
        verify_target(view,rows,wrap,confirm)
        return {**view,"confirmed":confirm,"restoredEvents":len(rows),"alreadyCommitted":True}
    with lease():
        view, rows, wrap = checked_view(c)
        require(sha(wire(view))==confirm,"confirmation differs from current preview")
        state=read(STATE)
        require(state["active"] is None,"replacement already activated")
        marker=TARGET/".restore-confirmation"
        if marker.exists():
            require(marker.read_text()==confirm,"different restore already staged")
        else:
            require(not any(TARGET.iterdir()),"replacement must be empty")
            persist(marker,confirm.encode())
        dbpath=TARGET/"enrollment.build"
        shutil.copyfile(CAPSULE/"seed.sqlite",dbpath)
        (TARGET/"objects").mkdir(exist_ok=True)
        pin=read(CAPSULE/"binding.json")
        keywrap=(ARCHIVE/"objects"/wrap).read_bytes()
        require(sha(keywrap)==wrap,"restored keywrap mismatch")
        with closing(sqlite3.connect(dbpath)) as db:
            db.execute("PRAGMA foreign_keys=ON")
            initialize_items(db)
            with db:
                db.execute("UPDATE item_backup_cut SET source_id=?,baseline_through_seq=?", (pin["source"],pin["sourceBaseline"]))
                db.execute("UPDATE vaults SET envelope=?",(keywrap,))
                result,=db.execute("SELECT result FROM vaults").fetchone()
                db.execute("""CREATE TABLE attachment_version_materials(vault_result TEXT,item_id TEXT,version INTEGER,
                    refs_json BLOB NOT NULL,keywrap BLOB NOT NULL,PRIMARY KEY(vault_result,item_id,version))""")
            for m,author in rows:
                item,version=m["item"],m["version"]
                blob=next(r for r in m["objects"] if r["kind"]=="item")
                refs=[r for r in m["objects"] if r["kind"]=="attachment"]
                for r in refs:
                    dest=TARGET/"objects"/r["sha256"]
                    with (ARCHIVE/"objects"/r["sha256"]).open("rb") as src, dest.open("wb") as out:
                        shutil.copyfileobj(src,out)
                        out.flush()
                        os.fsync(out.fileno())
                    require(stream_hash(dest)==r["sha256"],"restored attachment mismatch")
                with db:
                    raw=(ARCHIVE/"objects"/blob["sha256"]).read_bytes()
                    require(sha(raw)==blob["sha256"],"restored item mismatch")
                    db.execute("INSERT INTO item_versions VALUES(?,?,?,?,?,?,?,?)",
                               (result,item,version,author,m["operation"],version-1 or None,raw,blob["sha256"]))
                    if refs:
                        db.execute("INSERT INTO attachment_version_materials VALUES(?,?,?,?,?)",(result,item,version,wire(refs),keywrap))
                if interrupt==m["seq"]:
                    os._exit(75)
            require(not db.execute("PRAGMA foreign_key_check").fetchall() and db.execute("PRAGMA integrity_check").fetchone()==("ok",),
                    "reconstructed database integrity failed")
            require(db.execute("SELECT count(*) FROM item_backup_feed").fetchone()==(len(rows),),"wrong reconstructed cut")
        for f in TRUST_FILES:
            persist(TARGET/f,(CAPSULE/f).read_bytes())
        os.replace(dbpath,TARGET/"enrollment.sqlite")
        for directory in (TARGET/"objects", TARGET):
            fd=os.open(directory,os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        if view["mode"]=="read-only":
            persist(TARGET/"recovery-read-only",wire(view["trustedSourceHead"]))
        verify_target(view,rows,wrap,confirm)
        # Recheck the current directory/lineage immediately before publishing.
        require(sha(wire(checked_view(c)[0]))==confirm,"authority or history changed")
        state.update(active=c["replacement"],confirmation=confirm)
        persist(STATE,wire(state))
        return {**view,"confirmed":confirm,"restoredEvents":len(rows)}


if __name__=="__main__":
    args=json.load(sys.stdin)
    c=args["config"]
    action=sys.argv[1]
    if action=="prepare": output=prepare(c)
    elif action=="fence": output=fence_original(c)
    elif action=="preview":
        view=checked_view(c)[0]
        output={**view,"confirmSha256":sha(wire(view))}
    elif action=="restore": output=restore(c,args["confirm"],args.get("interrupt",0))
    else: raise ValueError("unknown action")
    print(json.dumps(output))
