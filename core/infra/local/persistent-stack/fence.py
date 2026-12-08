"""One local source lease; restored and stale Compose installations share this authority."""
from contextlib import contextmanager, closing
import fcntl
import json
import os
from pathlib import Path
import sqlite3
from uuid import uuid4

CONTROL = Path("/continuity")
STATE = CONTROL / "head.json"
IDENTITY = Path("/data/continuity-id")
LIVE = Path("/registry/devices.sqlite")


def capture_history(db):
    """Persist the source high-water and original operation owner in the same SQLite transaction."""
    db.execute("""CREATE TABLE IF NOT EXISTS registry.source_lineage(
        source TEXT, vault_result TEXT, seq INTEGER, item TEXT, version INTEGER,
        operation TEXT, device TEXT, digest TEXT, PRIMARY KEY(source,seq))""")
    source, = db.execute("SELECT source_id FROM item_backup_cut WHERE singleton=1").fetchone()
    last, = db.execute("SELECT coalesce(max(seq),0) FROM registry.source_lineage WHERE source=?", (source,)).fetchone()
    db.execute("""INSERT INTO registry.source_lineage
        SELECT source_id,vault_result,seq,item_id,version,operation_id,device,ciphertext_sha256
        FROM item_backup_feed WHERE seq>? ORDER BY seq""", (last,))


def persist(path, data):
    pending = path.with_name(path.name + ".pending")
    with pending.open("wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    os.replace(pending, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def lease():
    with (CONTROL / "writer.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def check_source():
    """Called under the exclusive lease before the backend opens any source database."""
    volume = os.environ["KG_VOLUME"]
    install = os.environ["KG_INSTALL"]
    if not STATE.exists():
        if IDENTITY.exists():
            raise ValueError("missing retained continuity authority")
        persist(STATE, json.dumps(dict(epoch=str(uuid4()), installation=install, active=volume)).encode())
    state = json.loads(STATE.read_bytes())
    if state["installation"] != install or state["active"] != volume:
        raise ValueError("source is fenced")
    if IDENTITY.exists() and IDENTITY.read_text() != state["epoch"]:
        raise ValueError("unexpected continuity authority")
    if not IDENTITY.exists():
        persist(IDENTITY, state["epoch"].encode())
    # Older SP06 installations held the live directory on their data volume.
    # The stopped backend is the only writer permitted during adoption.
    original = Path("/data/devices.sqlite")
    if original.is_symlink():
        if original.readlink() != LIVE or not LIVE.is_file():
            raise ValueError("missing live device directory")
        return
    if original.exists():
        if not LIVE.exists():
            stage = LIVE.with_suffix(".migrating")
            with closing(sqlite3.connect(original.as_uri()+"?mode=ro", uri=True)) as old:
                with closing(sqlite3.connect(stage)) as new:
                    old.backup(new)
            os.replace(stage, LIVE)
        # Idempotent if interrupted after publishing the copy.
        with closing(sqlite3.connect(original.as_uri()+"?mode=ro",uri=True)) as old:
            with closing(sqlite3.connect(LIVE.as_uri()+"?mode=ro",uri=True)) as new:
                if list(old.iterdump()) != list(new.iterdump()):
                    raise ValueError("conflicting retained device directory")
    elif not LIVE.exists():
        if (Path("/data") / "enrollment.sqlite").exists():
            raise ValueError("missing live device directory")
        with closing(sqlite3.connect(LIVE)) as db:
            db.execute("PRAGMA user_version=0")
    link = original.with_suffix(".new-link")
    link.unlink(missing_ok=True)
    link.symlink_to(LIVE)
    os.replace(link, original)
