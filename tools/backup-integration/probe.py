"""Rancher-only observers and synthetic attachment pre-upload for disposable trial volumes."""
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

from api import checked, request, verify_receipt, wire
from reader import fetch_object

NOW = time.monotonic_ns
BOOT = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
DB = Path(os.environ.get("SOURCE_DB", "/primary/unused"))
OBS = Path("/tmp/samples.jsonl")


def note(data):
    with OBS.open("ab") as stream:
        stream.write(wire(data) + b"\n")


def watch_source():
    with sqlite3.connect(DB.as_uri()+"?mode=ro", uri=True) as db:
        seq = 0
        previous = NOW()
        first = True
        while True:
            start = NOW()
            rows = db.execute("SELECT seq,item_id,version,operation_id,ciphertext_sha256 FROM item_backup_feed WHERE seq>? ORDER BY seq", (seq,)).fetchall()
            end = NOW()
            if first:
                assert not rows
                note(dict(boot=BOOT, ready=True))
                first = False
            for seq,item,version,op,digest in rows:
                note(dict(seq=seq,item=item,version=version,operation=op,sha256=digest,bounds=[previous,end]))
            previous = start
            time.sleep(.02)


def watch_destination():
    # Each negative query is for the next sequential immutable manifest. The absence
    # of n also bounds later n+1 while the ordered worker is the only publisher.
    base = verify_receipt(checked("GET","/baselines/0"))
    assert base["manifest"]["cut"] == 0
    note(dict(boot=BOOT, baseline=base["sha256"],ready=True))
    seq = 1
    previous = {}
    lower = NOW()
    while True:
        start = NOW()
        status, raw = request("GET","/versions/"+str(seq))
        if status == 404:
            lower = start
            time.sleep(.025)
            continue
        if status != 200:
            raise RuntimeError("destination observer HTTP "+str(status))
        receipt = verify_receipt(raw)
        m = receipt["manifest"]
        assert m["seq"] == seq
        prior = previous.get(m["item"], (0,None))
        assert (m["version"],m["previous"]) == (prior[0]+1,prior[1])
        for ref in m["objects"]:
            fetch_object(seq,ref,None)
        previous[m["item"]] = (m["version"],receipt["sha256"])
        note(dict(seq=seq,manifest=receipt["sha256"],body=m,bounds=[lower,NOW()]))
        seq += 1


def setup():
    # This test-only sidecar declares the selection before the ordinary UI sends its
    # PUT. SQLite consumes that exact operation inside the existing item transaction.
    with sqlite3.connect(DB) as db:
        db.executescript("""
        CREATE TABLE test_selection(op TEXT PRIMARY KEY, item TEXT, version INTEGER, vault TEXT,
                                    refs BLOB NOT NULL, keywrap BLOB NOT NULL);
        CREATE TABLE attachment_version_materials(vault_result TEXT, item_id TEXT, version INTEGER,
                refs_json BLOB NOT NULL, keywrap BLOB NOT NULL, PRIMARY KEY(vault_result,item_id,version),
                FOREIGN KEY(vault_result,item_id,version) REFERENCES item_versions);
        CREATE TRIGGER test_attach AFTER INSERT ON item_versions WHEN EXISTS
          (SELECT 1 FROM test_selection WHERE op=NEW.operation_id)
        BEGIN
          SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM test_selection WHERE
             op=NEW.operation_id AND item=NEW.item_id AND version=NEW.version AND vault=NEW.vault_result)
             THEN RAISE(ABORT,'fixture selection mismatch') END;
          INSERT INTO attachment_version_materials SELECT vault,item,version,refs,keywrap
             FROM test_selection WHERE op=NEW.operation_id;
          DELETE FROM test_selection WHERE op=NEW.operation_id;
        END;""")
    (DB.parent/"objects").mkdir(exist_ok=True)


def stage(data):
    ref = data["ref"]
    if ref:
        directory=DB.parent/"objects"
        digest=hashlib.sha256()
        start=NOW()
        with (Path("/stage")/"cipher.bin").open("rb") as source, tempfile.NamedTemporaryFile(dir=directory) as temp:
            for chunk in iter(lambda:source.read(256*1024),b""):
                digest.update(chunk)
                temp.write(chunk)
            assert temp.tell()==ref["size"] and digest.hexdigest()==ref["sha256"]
            temp.flush()
            os.fsync(temp.fileno())
            os.link(temp.name,directory/ref["sha256"])
            handle=os.open(directory,os.O_DIRECTORY)
            try:
                os.fsync(handle)
            finally:
                os.close(handle)
    else:
        start=NOW()
    with sqlite3.connect(DB) as db:
        columns={r[1] for r in db.execute("PRAGMA table_info(vaults)")}
        if "header" in columns:
            vault, header=db.execute("SELECT result,header FROM vaults").fetchone()
            wrap=header.encode()
        else:
            vault,wrap=db.execute("SELECT result,envelope FROM vaults").fetchone()
        db.execute("INSERT INTO test_selection VALUES (?,?,?,?,?,?)",
            (data["op"],data["item"],data["version"],vault,wire([ref] if ref else []),wrap))
    return dict(startNs=start,readyNs=NOW(),bytes=ref["size"] if ref else 0)


if __name__=="__main__":
    task=sys.argv[1]
    if task=="source": watch_source()
    elif task=="destination": watch_destination()
    elif task=="setup": setup()
    elif task=="stage": print(json.dumps(stage(json.load(sys.stdin))))
    elif task=="samples": print(json.dumps([json.loads(line) for line in OBS.read_bytes().splitlines()]))
    elif task=="inventory":
        start=NOW()
        catalog=json.loads(checked("GET","/catalog"))
        print(json.dumps(dict(start=start,end=NOW(),catalog=catalog,boot=BOOT)))
    else: raise ValueError(task)
