"""SP05-03 adapter for the Rancher trial's real Portal, token exchange and item store."""
import hashlib
import os
import re
import sqlite3
import sys
import time

import jwt

sys.path.insert(0, "/app/core/infra/local/rancher")
import trial
from policy import DailyPolicy, Login, MODES
from protocol import Denial, check

rt = trial.rt
FORM = trial.FORM.replace("<button>", '<label>無開機證明時授權下一次操作 <select name="intentMethod">'
    '<option value="GET">讀取</option><option value="PUT">儲存</option></select></label>'
    '<label>限定項目 ID（選填） <input name="intentItem"></label><button>')


def alias(value):
    return hashlib.sha256(value.encode()).hexdigest()[:20]


class Authority(trial.ItemAuthority):
    def __init__(self, app):
        super().__init__(app.gateway, rt.stack.VAULT)
        self.app = app

    def authorize(self, method, uri, headers):
        original = super().authorize(method, uri, headers)
        # Parent already verified issuer, audience, signature, device and freshness.
        token = headers["Authorization"].split()[1]
        sid = jwt.decode(token, options={"verify_signature": False})["sid"]
        def revalidate():
            caller = original()
            app = self.app
            item = uri.removeprefix(rt.ORIGIN)
            operation = (method,uri) if trial.ITEM_PATH.fullmatch(item) else None
            decision = app.daily.decide(sid, caller.thumb, app.mode(caller.thumb),
                                        app.now(), app.boot(caller.thumb), operation)
            app.daily_event("protected-operation", sid, caller.thumb, decision, headers.get("X-Lab-Run"))
            check(decision in ("allow", "allow-once"), decision)
            return caller
        return revalidate


class Application(trial.Trial):
    def __enter__(self):
        super().__enter__()
        self.authority = Authority(self)
        self.daily = DailyPolicy()
        self.pending_login = None
        self.events_daily = []
        self.clock_override = False
        self.test_now = None
        self.test_boots = {}
        self.modes = {}
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE IF NOT EXISTS initial_daily_policy(device TEXT PRIMARY KEY, mode TEXT NOT NULL)")
            self.modes.update(db.execute("SELECT device,mode FROM initial_daily_policy"))
        return self

    def now(self):
        return self.test_now if self.clock_override else int(time.time())

    def mode(self, device):
        return self.modes.get(device, "per-use")

    def boot(self, device):
        # Chrome/Firefox extensions have no enrolled OS attestation provider here.
        return self.test_boots.get(device)

    def daily_event(self, kind, sid, device, result, operation=None):
        self.events_daily.append(dict(sequence=len(self.events_daily)+1, event=kind,
                                      session=alias(sid) if sid else None, device=device,
                                      mode=self.mode(device), authorityTime=self.now(), result=result,
                                      operation=operation))

    def login_code(self, body):
        now = self.now()
        check(now is not None, "authoritative-time-unknown")
        device = body.get("device")
        item, method = body.get("intentItem"), body.get("intentMethod","GET")
        check(not item or isinstance(item,str) and trial.ITEM_PATH.fullmatch("/items/"+item), "invalid-intent")
        check(method in ("GET","PUT"), "invalid-intent")
        intent = (method,rt.ORIGIN+"/items/"+item if item else "")
        result = super().login_code(body)
        completed = self.now()
        check(completed is not None and completed >= now, "authoritative-time-unknown")
        self.pending_login = Login(device, self.mode(device), completed, self.boot(device), intent)
        self.daily_event("interactive-mfa", None, device, "verified")
        return result

    def grant(self):
        login = self.pending_login
        check(login and login.device == self.intended, "daily-mfa-required")
        grant = super().grant()
        sid = self.gateway.grants[grant["grant"]][0]
        self.daily.bind(sid, login)
        self.pending_login = None
        self.daily_event("session-opened", sid, login.device, "verified")
        return grant

    def admin(self, op, body):
        if op == "daily-evidence":
            return {"events": self.events_daily}
        if op == "daily-provision":
            device, mode = body["device"], body["mode"]
            check(isinstance(device, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", device)
                  and mode in MODES, "invalid-provisioning")
            with sqlite3.connect(self.db) as db:
                db.execute("INSERT OR IGNORE INTO initial_daily_policy VALUES (?,?)",(device,mode))
                stored, = db.execute("SELECT mode FROM initial_daily_policy WHERE device=?",(device,)).fetchone()
            check(stored == mode, "initial-mode-already-set")
            self.modes[device] = stored
            return {"provisioned": True}
        if op == "daily-config":
            check(os.getenv("KAGISHIRO_DAILY_ACCEPTANCE") == "1", "test-control-disabled")
            device = body.get("device")
            if "mode" in body or "bootEvidence" in body:
                check(isinstance(device, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", device), "invalid-device")
            if "mode" in body:
                check(body["mode"] in MODES, "invalid-mode")
                self.modes[device] = body["mode"]
            if "clock" in body:
                check(body["clock"] is None or type(body["clock"]) is int, "invalid-clock")
                self.test_now, self.clock_override = body["clock"], True
            if "bootEvidence" in body:
                self.test_boots[device] = body["bootEvidence"]
            return {"configured": True}
        return super().admin(op, body)


class Handler(trial.Handler):
    def dispatch(self):
        if self.server.control:
            return super().dispatch()
        app = self.server.app
        if self.command == "GET" and self.path == "/":
            return self.send(200, FORM.format(deployment=rt.stack.DEPLOYMENT), html=True)
        if self.command == "POST" and self.path in ("/daily/logout", "/daily/renew-check", "/daily/step-up"):
            try:
                with app.tx_lock:
                    check(app.gateway.admit("127.0.0.1"), "network-admission")
                    # A valid sender-bound token is required, including for logout.
                    validate = trial.ItemAuthority.authorize(app.authority,"POST",rt.ORIGIN+self.path,self.headers)
                    caller = validate()
                    token = self.headers["Authorization"].split()[1]
                    sid = jwt.decode(token, options={"verify_signature":False})["sid"]
                    if self.path == "/daily/logout":
                        app.daily.close(sid)
                        app.daily_event("logout", sid, caller.thumb, "closed")
                        return self.send(200, {"closed": True})
                    decision = app.daily.decide(sid, caller.thumb, app.mode(caller.thumb),
                                                app.now(), app.boot(caller.thumb), ("POST",rt.ORIGIN+self.path))
                    app.daily_event(self.path, sid, caller.thumb, decision)
                    check(decision == "allow", decision)
                    if self.path == "/daily/step-up":
                        app.login(self.payload())
                        app.daily_event("other-purpose-mfa", sid, caller.thumb, "verified")
                    return self.send(200, {"authorized":True})
            except (Denial, KeyError, ValueError, TypeError):
                return self.send(403, {"error":"session-or-mfa-required"})
        return super().dispatch()

    do_GET = do_POST = do_PUT = dispatch


if __name__ == "__main__":
    rt.serve(Application, Handler)
