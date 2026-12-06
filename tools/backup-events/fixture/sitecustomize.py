"""Instrumentation mounted only by the SP04-04 disposable Compose override."""
import os
import socket
import sqlite3
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path

CONTROL = Path("/tmp/sp04-event-fault")
OBSERVED = Path("/tmp/sp04-event-observed")
original_connect = sqlite3.connect
original_response = BaseHTTPRequestHandler.send_response


class ObservedConnection(sqlite3.Connection):
    def execute(self, statement, *args):
        try:
            return super().execute(statement, *args)
        except sqlite3.OperationalError as error:
            if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
                OBSERVED.write_text("event-stage:SQLITE_FULL")
            raise


def connect(database, *args, **kwargs):
    if not CONTROL.exists() or not any(p in str(database) for p in ("web.sqlite","enrollment.sqlite")):
        return original_connect(database, *args, **kwargs)
    mode = CONTROL.read_text()
    if mode not in ("crash", "full"):
        return original_connect(database, *args, **kwargs)
    db = original_connect(database, *args, factory=ObservedConnection, **kwargs)
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='item_backup_events'").fetchone():
        return db

    def at_event(vault,item,version):
        # Check the uncommitted version on the writer's own SQLite connection.
        assert db.execute("SELECT count(*) FROM item_versions WHERE vault_result=? AND item_id=? AND version=?",
                          (vault,item,version)).fetchone() == (1,)
        OBSERVED.write_text("version-in-transaction:event-before-insert")
        if mode == "crash":
            while True:
                time.sleep(.1)
        return 1

    db.create_function("observe_event",3,at_event)
    db.execute("""CREATE TEMP TRIGGER test_event_boundary BEFORE INSERT ON main.item_backup_events
                  BEGIN SELECT observe_event(NEW.vault_result,NEW.item_id,NEW.version); END""")
    if mode == "full":
        pages = db.execute("PRAGMA page_count").fetchone()[0]
        db.execute(f"PRAGMA max_page_count={pages}")
        # Require additional persistent pages while inserting the event. SQLite must return SQLITE_FULL.
        db.execute("""CREATE TEMP TRIGGER test_event_capacity AFTER INSERT ON main.item_backup_events
                      BEGIN UPDATE item_backup_events SET test_padding=zeroblob(2097152)
                      WHERE seq=NEW.seq; END""")
    return db


def send_response(handler, status, message=None):
    if (handler.command == "PUT" and status == 200 and CONTROL.exists()
            and CONTROL.read_text() == "drop"):
        CONTROL.unlink()
        OBSERVED.write_text("durable-write:response-withheld")
        handler.close_connection = True
        try:
            handler.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        raise ConnectionAbortedError("disposable test interrupted reply")
    return original_response(handler,status,message)


if os.environ.get("KAGISHIRO_SP04_EVENT_FIXTURE") == "enabled":
    sqlite3.connect = connect
    BaseHTTPRequestHandler.send_response = send_response
