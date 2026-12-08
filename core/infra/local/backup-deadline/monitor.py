"""Owner-local backup status from the durable source feed and verified worker receipts."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import time

from store import backup_status

STATE = "/monitor/status.sqlite"
BOOT = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
LIMIT = 5_000_000_000


def initialize(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS observed(
          op TEXT PRIMARY KEY, boot TEXT NOT NULL, at INTEGER NOT NULL, alerted INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS latest(id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL);
    """)


def sample(state):
    source_path = Path(os.environ["SOURCE_DB"]).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(source_path, uri=True, timeout=2)) as source:
        source.execute("BEGIN")
        source_id, = source.execute("SELECT source_id FROM item_backup_cut").fetchone()
        vault, public = source.execute("SELECT result,vault FROM vaults").fetchone()
        if (source_id, public) != (os.environ["SOURCE_ID"], os.environ["VAULT_ID"]):
            raise ValueError("source binding mismatch")
        items = {}
        pending = []
        for (item,) in source.execute("SELECT DISTINCT item_id FROM item_versions WHERE vault_result=?", (vault,)):
            row = backup_status(source, vault, public, item, progress_path=Path("/progress/delivery.sqlite"))
            known = row["recoverableVersion"] or 0
            items[item] = dict(primary=row["sourceVersion"], lastVerified=row["recoverableVersion"],
                               observed=row["observed"], state="已備份" if known==row["sourceVersion"] else "已儲存／待備份")
            ops = source.execute("""SELECT seq,version,operation_id FROM item_backup_feed
                       WHERE vault_result=? AND item_id=? AND version>? ORDER BY version""",(vault,item,known))
            pending.extend((seq,item,version,op) for seq,version,op in ops)
    now = time.monotonic_ns()
    oldest = 0
    alerts = []
    with state:
        # A receipt can arrive later than publication. This alert means restore has not yet been confirmed.
        active = {op for _,_,_,op in pending}
        state.executemany("DELETE FROM observed WHERE op=?", [(op,) for op, in state.execute("SELECT op FROM observed") if op not in active])
        for seq,item,version,op in sorted(pending):
            state.execute("INSERT OR IGNORE INTO observed VALUES(?,?,?,0)", (op,BOOT,now))
            state.execute("UPDATE observed SET at=?,boot=?,alerted=0 WHERE op=? AND boot<>?", (now,BOOT,op,BOOT))
            seen, alerted = state.execute("SELECT at,alerted FROM observed WHERE op=?", (op,)).fetchone()
            age = max(0,now-seen)
            oldest = max(oldest,age)
            if age>LIMIT:
                alert = dict(event="backup-unconfirmed-over-5s",seq=seq,item=item,version=version,
                             operation=op,observedAgeNs=age)
                alerts.append(alert)
                if not alerted:
                    print(json.dumps(alert),flush=True)
                    state.execute("UPDATE observed SET alerted=1 WHERE op=?", (op,))
        view = dict(source=source_id,vault=public,items=items,pending=len(pending),oldestObservedAgeNs=oldest,
                    alerts=alerts,observedMonotonicNs=now,boot=BOOT)
        state.execute("INSERT OR REPLACE INTO latest VALUES(1,?)", (json.dumps(view,ensure_ascii=False),))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("serve","status"))
    args=parser.parse_args()
    if args.action=="status":
        with closing(sqlite3.connect("file:"+STATE+"?mode=ro",uri=True)) as db:
            row=db.execute("SELECT value FROM latest WHERE id=1").fetchone()
            if not row:
                raise SystemExit("monitor awaiting first observation")
            value=json.loads(row[0])
            if value["boot"]!=BOOT or time.monotonic_ns()-value["observedMonotonicNs"]>2_000_000_000:
                raise SystemExit("monitor observation stale")
            print(json.dumps(value,ensure_ascii=False))
        return
    with closing(sqlite3.connect(STATE)) as db:
        initialize(db)
        last_error=None
        while True:
            try:
                sample(db)
                last_error=None
            except (sqlite3.Error,ValueError,TypeError) as error:
                if type(error).__name__!=last_error:
                    print(json.dumps(dict(event="backup-status-unavailable",reason=type(error).__name__)),flush=True)
                last_error=type(error).__name__
            time.sleep(.25)


if __name__=="__main__":
    main()
