"""Lifecycle binding for the local SP04 enrollment and SP05 live device session."""
from contextlib import closing
import hashlib
import json
import os
import sqlite3
import ssl
import sys

sys.path.insert(0, "/live")
import session
from session import rt, trial, check, Denial
from directory import utc
import fence

FORMAT = "kagishiro-persistent-v1"
MARKER = rt.DATA / "persistent-binding.json"
SEAL = rt.DATA / "persistent-identity.json"


def binding():
    return {"format": FORMAT, "installation": os.environ["KG_INSTALL"], "vault": os.environ["KG_VAULT"]}


def durable_identity():
    conf = json.loads((rt.DATA / "identity.json").read_bytes())
    with closing(sqlite3.connect("file:/data/enrollment.sqlite?mode=ro", uri=True)) as db:
        source, = db.execute("SELECT source_id FROM item_backup_cut WHERE singleton=1").fetchone()
    return {**binding(), "deployment": conf["deployment"], "source": source,
            "caSha256": hashlib.sha256(ssl.PEM_cert_to_DER_cert(conf["ca"])).hexdigest()}


def volume_check(create=False):
    expected = binding()
    if fence.STATE.exists():
        state = json.loads(fence.STATE.read_bytes())
        if state["installation"] != expected["installation"] or state["active"] != os.environ["KG_VOLUME"]:
            raise ValueError("source fencing mismatch")
    if not MARKER.exists() and create:
        if any(rt.DATA.iterdir()):
            raise ValueError("unbound nonempty data volume")
        # Linking a completed file publishes the complete binding atomically.
        tmp = rt.DATA / (".binding-" + os.urandom(8).hex())
        try:
            with tmp.open("x") as out:
                json.dump(expected, out)
                out.flush()
                os.fsync(out.fileno())
            os.link(tmp, MARKER)
        finally:
            tmp.unlink(missing_ok=True)
    if not MARKER.exists() or json.loads(MARKER.read_bytes()) != expected:
        raise ValueError("installation or vault binding mismatch")
    if SEAL.exists() and json.loads(SEAL.read_bytes()) != durable_identity():
        raise ValueError("persistent deployment, CA or source mismatch")


class RetainedItems(session.ItemStore):
    def apply_in(self, db, item, mutation, caller, **options):
        result = super().apply_in(db, item, mutation, caller, **options)
        if mutation:
            fence.capture_history(db)
        return result


class Application(session.Application):
    login_code = trial.Trial.login_code
    login_device_allowed = trial.Trial.login_device_allowed

    def __enter__(self):
        volume_check()
        rt.stack.VAULT = binding()["vault"]
        super().__enter__()
        self.items = RetainedItems(self.db, self.directory.path)
        with closing(self.items.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            fence.capture_history(db)
        if not SEAL.exists():
            tmp = SEAL.with_suffix(".new")
            tmp.write_text(json.dumps(durable_identity()), encoding="utf8")
            os.replace(tmp, SEAL)
        self.connection_code = self.intended = None
        self.record_first_device()
        return self

    def record_first_device(self):
        linked = self.state()["linked"]
        if linked:
            first, = linked
            with self.directory.transaction() as db:
                db.execute("INSERT OR IGNORE INTO devices VALUES (?,?,?,?,?,'active')",
                           (first["publicKeyJkt"], "Owner", "local-test", utc(), utc()))

    def admin(self, op, body):
        if op == "binding":
            with closing(self.items.connect()) as db:
                source, = db.execute("SELECT source_id FROM item_backup_cut WHERE singleton=1").fetchone()
            return {**binding(), **self.descriptor(), "source": source}
        check(op in ("status", "codes", "trust", "state", "reserve", "approve"), "unknown-management-operation")
        return super().admin(op, body)


class Handler(session.Handler):
    def dispatch(self):
        if (rt.DATA / "recovery-read-only").exists() and not self.server.control:
            permitted = self.command == "GET" or (self.command == "POST" and self.path in
                        ("/identity/login", "/session/open", "/session/refresh"))
            if not permitted:
                return self.send(409, {"error":"recovery-history-gap-read-only"})
        if self.path == "/pair/decide" and not self.server.control:
            return self.send(404, {"error":"route-unavailable"})
        if self.path.startswith("/bootstrap/") and not self.server.control:
            app = self.server.app
            try:
                with app.tx_lock:
                    check(self.command == "POST" and app.gateway.admit("127.0.0.1"), "admission")
                    check(self.headers.get("Origin") in (None, rt.ORIGIN), "origin")
                    check(self.headers.get_content_type() == "application/json", "content-type")
                    check(not app.state()["linked"], "already-enrolled")
                    body = self.payload()
                    route = self.path.removeprefix("/bootstrap")
                    if route == "/login":
                        result = app.login_code(body)
                    else:
                        check(route in ("/connect/start", "/connect/approve", "/connect/finish"), "unknown-route")
                        code = self.headers.get("Authorization", "").removeprefix("Connect ")
                        result = trial.Trial.connect(app, route, code, body)
                        if route == "/connect/finish":
                            app.record_first_device()
                            app.connection_code = None
                    return self.send(200, result)
            except (Denial, rt.Refusal, ValueError, KeyError, TypeError):
                return self.send(403, {"error":"enrollment-refused"})
        return super().dispatch()

    do_GET = do_PUT = do_POST = dispatch


if __name__ == "__main__":
    command, = sys.argv[1:]
    if command == "serve":
        with fence.lease():
            fence.check_source()
            rt.serve(Application, Handler)
    elif command in ("prepare", "check"):
        volume_check(create=command == "prepare")
    else:
        sys.exit(rt.management(command))
