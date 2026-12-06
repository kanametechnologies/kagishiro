"""Publish an immutable baseline of the local source catalog at a SQLite read-transaction cut."""
import json
import os
import sqlite3
import sys
import time
from contextlib import closing
from datetime import datetime, timezone

from api import BASELINE, checked, scope, sha, verify_receipt, wire

DB = "/source/catalog.sqlite"


def log(event, **fields):
    print(json.dumps({"event":event,"utc":datetime.now(timezone.utc).isoformat(),**fields}),flush=True)


def backup():
    with closing(sqlite3.connect("file:"+DB+"?mode=ro",uri=True)) as db:
        db.execute("BEGIN")
        cut, = db.execute("SELECT coalesce(max(seq),0) FROM entries").fetchone()
        log("baseline-cut",cut=cut)
        inventory=[]
        for seq, data in db.execute("SELECT seq, manifest FROM entries WHERE seq<=? ORDER BY seq",(cut,)):
            if seq != len(inventory)+1:
                raise ValueError("source cut has a gap")
            manifest=json.loads(data)
            for ref in manifest["objects"]:
                row=db.execute("SELECT body FROM blobs WHERE digest=?",(ref["sha256"],)).fetchone()
                if row is None:
                    raise ValueError("source material absent")
                checked("PUT","/objects/"+ref["sha256"],row[0])
            envelope=verify_receipt(checked("PUT","/versions/"+str(seq),wire(manifest)))
            if envelope["sha256"] != sha(wire(manifest)):
                raise ValueError("unexpected version receipt")
            inventory.append(envelope["sha256"])
        base={"schema":BASELINE,**scope(),"cut":cut,"versions":inventory}
        result=verify_receipt(checked("PUT","/baselines/"+str(cut),wire(base)))
        if result["sha256"] != sha(wire(base)):
            raise ValueError("unexpected baseline receipt")
        log("baseline-complete",cut=cut,sha256=result["sha256"])
        return result["sha256"]


def schedule():
    interval=int(os.environ["BASELINE_SECONDS"])
    if interval < 1:
        raise ValueError("interval must be positive")
    while True:
        time.sleep(interval)
        try:
            backup()
        except (ValueError,RuntimeError,OSError,sqlite3.Error) as err:
            log("baseline-failed",error=type(err).__name__)


if __name__ == "__main__":
    if sys.argv[1:] == ["once"]:
        backup()
    else:
        schedule()
