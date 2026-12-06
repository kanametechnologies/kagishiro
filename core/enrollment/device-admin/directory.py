"""Single-Owner device directory, ordered events and notification outbox."""
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import re
import sqlite3
import uuid

PATHS = ("vault-read", "vault-write", "session-renewal", "pair-approval", "disaster-read")
FINGERPRINT = re.compile(r"[A-Za-z0-9_-]{43}")


class Refused(Exception):
    pass


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def request_id(value):
    if not isinstance(value, str) or len(value) != 36:
        raise Refused("invalid-operation")
    try:
        if str(uuid.UUID(value)) != value:
            raise ValueError
    except ValueError:
        raise Refused("invalid-operation") from None


def device_id(value):
    if not isinstance(value, str) or not FINGERPRINT.fullmatch(value):
        raise Refused("invalid-device")


class Directory:
    def __init__(self, path):
        self.path = path
        with closing(self.connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS devices(
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL,
                    registered TEXT, last_used TEXT, state TEXT NOT NULL
                    CHECK(state IN ('active','pending','revoked')));
                CREATE TABLE IF NOT EXISTS events(
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE,
                    kind TEXT NOT NULL, actor TEXT NOT NULL REFERENCES devices(id),
                    target TEXT NOT NULL REFERENCES devices(id), occurred TEXT NOT NULL,
                    delivery TEXT NOT NULL DEFAULT 'pending' CHECK(delivery IN ('pending','delivered')));
                CREATE UNIQUE INDEX IF NOT EXISTS one_revocation ON events(target) WHERE kind='revoked';
                CREATE TABLE IF NOT EXISTS operations(
                    op TEXT PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
                    name TEXT NOT NULL, event_id TEXT REFERENCES events(event_id));
                CREATE TABLE IF NOT EXISTS route_observations(
                    event_id TEXT NOT NULL REFERENCES events(event_id), route TEXT NOT NULL,
                    observed TEXT NOT NULL, PRIMARY KEY(event_id,route));
                CREATE TABLE IF NOT EXISTS protection_order(
                    position INTEGER PRIMARY KEY AUTOINCREMENT, device TEXT NOT NULL,
                    route TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL,
                    revision INTEGER NOT NULL, observed TEXT NOT NULL);
                CREATE TRIGGER IF NOT EXISTS order_revocation AFTER INSERT ON events
                WHEN NEW.kind='revoked' BEGIN
                    INSERT INTO protection_order(device,route,kind,detail,revision,observed)
                    VALUES(NEW.target,'directory','revoked',NEW.event_id,NEW.seq,NEW.occurred);
                END;
                CREATE TABLE IF NOT EXISTS authority_availability(
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), live INTEGER NOT NULL);
                INSERT OR IGNORE INTO authority_availability VALUES(1,1);
            """)

    def connect(self):
        db = sqlite3.connect(self.path, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        return db

    @contextmanager
    def transaction(self):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def check_live(db, actor, schema="main"):
        if schema not in ("main","registry"):
            raise ValueError("unexpected directory schema")
        health = db.execute(f"SELECT live FROM {schema}.authority_availability WHERE singleton=1").fetchone()
        if not health or health[0] != 1:
            raise Refused("authority-unavailable")
        state = db.execute(f"SELECT state FROM {schema}.devices WHERE id=?", (actor,)).fetchone()
        if state and state[0] == "revoked":
            raise Refused("device-revoked")
        if not state or state[0] != "active":
            raise Refused("device-not-active")

    @staticmethod
    def mark_order(db, actor, route, kind, detail="", schema="main"):
        if schema not in ("main","registry"):
            raise ValueError("unexpected directory schema")
        return db.execute(f"""INSERT INTO {schema}.protection_order(device,route,kind,detail,revision,observed)
            VALUES(?,?,?,?,(SELECT COALESCE(MAX(seq),0) FROM {schema}.events),?)""",
                          (actor,route,kind,detail,utc())).lastrowid

    @contextmanager
    def guard(self, actor, route):
        """Keep the live decision and the protected effect in one authority order."""
        try:
            with self.transaction() as db:
                self.check_live(db, actor)
                yield ProtectedOperation(db, actor, route)
        except sqlite3.OperationalError as exc:
            raise Refused("authority-unavailable") from exc

    def seed(self, a, b, c):
        for key in (a, b, c):
            device_id(key)
        if len({a, b, c}) != 3:
            raise Refused("distinct-keys-required")
        with self.transaction() as db:
            if db.execute("SELECT 1 FROM devices LIMIT 1").fetchone():
                raise Refused("already-initialized")
            now = utc()
            db.executemany("INSERT INTO devices VALUES(?,?,?,?,?,?)", [
                (a, "Owner 的電腦", "Chrome", now, now, "active"),
                (b, "旅行筆電", "Firefox", now, now, "active"),
                (c, "旅行筆電", "Firefox", None, None, "pending")])
            return self.event(db, "paired", a, b)

    @staticmethod
    def event(db, kind, actor, target):
        event_id = str(uuid.uuid4())
        db.execute("INSERT INTO events(event_id,kind,actor,target,occurred) VALUES(?,?,?,?,?)",
                   (event_id, kind, actor, target, utc()))
        return event_id

    @staticmethod
    def active(db, actor):
        Directory.check_live(db, actor)

    @staticmethod
    def snapshot(db, actor):
        devices = [dict(row, current=row["id"] == actor)
                   for row in db.execute("SELECT * FROM devices ORDER BY rowid")]
        events = []
        for row in db.execute("SELECT * FROM events ORDER BY seq"):
            event = dict(row)
            if row["kind"] == "revoked":
                observed = dict(db.execute("SELECT route,observed FROM route_observations WHERE event_id=?",
                                           (row["event_id"],)).fetchall())
                event["paths"] = {route: observed.get(route) for route in PATHS}
                event["allConfirmed"] = all(event["paths"].values())
            events.append(event)
        return {"devices": devices, "events": events}

    def apply(self, actor, action, target, name, op):
        """Caller has already verified current Owner session and the exact signed intent."""
        with self.transaction() as db:
            self.active(db, actor)
            db.execute("UPDATE devices SET last_used=? WHERE id=?", (utc(), actor))
            if action == "list":
                return self.snapshot(db, actor)
            request_id(op)
            prior = db.execute("SELECT * FROM operations WHERE op=?", (op,)).fetchone()
            if action == "lookup":
                if not prior or prior["actor"] != actor:
                    raise Refused("operation-not-found")
            elif prior:
                if (actor, action, target, name) != tuple(prior[k] for k in ("actor","action","target","name")):
                    raise Refused("operation-conflict")
            else:
                device_id(target)
                self.active(db, target)
                event_id = None
                if action == "rename" and isinstance(name, str) and 0 < len(name.strip()) <= 80 and name == name.strip():
                    db.execute("UPDATE devices SET name=? WHERE id=?", (name, target))
                elif action == "revoke" and not name:
                    event_id = self.event(db, "revoked", actor, target)
                    db.execute("UPDATE devices SET state='revoked' WHERE id=?", (target,))
                else:
                    raise Refused("invalid-action")
                db.execute("INSERT INTO operations VALUES(?,?,?,?,?,?)", (op, actor, action, target, name, event_id))
                prior = db.execute("SELECT * FROM operations WHERE op=?", (op,)).fetchone()
            revoked_self = prior["action"] == "revoke" and prior["target"] == actor
            result = {} if revoked_self else self.snapshot(db, actor)
            result["receipt"] = dict(prior)
            if prior["event_id"]:
                result["receipt"]["sequence"] = db.execute("SELECT seq FROM events WHERE event_id=?",
                                                           (prior["event_id"],)).fetchone()[0]
            return result

    def pending_notification(self):
        with closing(self.connect()) as db:
            row = db.execute("SELECT event_id,kind FROM events WHERE delivery='pending' ORDER BY seq LIMIT 1").fetchone()
            return dict(row) if row else None

    def delivered(self, event_id):
        with self.transaction() as db:
            db.execute("UPDATE events SET delivery='delivered' WHERE event_id=?", (event_id,))

    def observe_denial(self, event_id, seq, target, route):
        """Internal consuming path records its own confirmed refusal at this revocation revision."""
        with self.transaction() as db:
            exists = db.execute("SELECT 1 FROM events WHERE event_id=? AND seq=? AND target=? AND kind='revoked'",
                                (event_id, seq, target)).fetchone()
            if not exists or route not in PATHS:
                raise Refused("observation-mismatch")
            db.execute("INSERT OR IGNORE INTO route_observations VALUES(?,?,?)", (event_id, route, utc()))


class ProtectedOperation:
    def __init__(self, db, actor, route):
        self.db, self.actor, self.route = db, actor, route

    def mark(self, kind, detail=""):
        return Directory.mark_order(self.db,self.actor,self.route,kind,detail)
