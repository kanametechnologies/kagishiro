"""Local stack joining enrolled device sessions, policy, protected writes and the Owner Portal."""
from contextlib import closing
import json
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import threading
import time
from types import SimpleNamespace
import jwt

from policy_stack import Application as PolicyStack, Handler as PolicyHandler, rt
sys.path.insert(0, "/live")
import session as live
import portal
import pair_approval
from directory import Directory, Refused
from protocol import Denial, check, hash64

class Management(portal.Portal):
    def __init__(self, app):
        self.app = app
        self.directory = app.directory
        self.gateway = app.gateway
        self.tx_lock = app.tx_lock
        self.manager = rt.stack.portal_client.Browser(app.portal.admin_context)
        self.requests = {}
        self.ticket = self.drop_once = None

    def login(self, body):
        claims = self.app.authenticate_owner(body, self.manager)
        self.identity = SimpleNamespace(subject=claims["sub"])
        self.ticket, self.login_until = secrets.token_urlsafe(32), claims["exp"]
        return {"owner": claims["sub"], "mfaVerified": True}

    def apply_proof(self, cookie, actor, body):
        # This volume is writable only by the independent restore verifier.
        for file in Path("/observations").glob("*"):
            if re.fullmatch(r"[0-9a-f-]{36}", file.name):
                receipt = json.loads(file.read_bytes())
                if receipt["route"]=="disaster-read" and receipt["event_id"]==file.name:
                    self.directory.observe_denial(file.name,receipt["seq"],receipt["target"],"disaster-read")
        return super().apply_proof(cookie,actor,body)

    def assert_owner(self, ticket):
        check(ticket and self.ticket and secrets.compare_digest(ticket,self.ticket)
              and time.time() < self.login_until, "owner-session-required")
        return self.app.portal.owner(self.manager.cookies[self.app.portal.cookie_name])


class Application(PolicyStack):
    record_denial = live.Application.record_denial
    renew = live.Application.renew

    def __enter__(self):
        super().__enter__()
        self.management = Management(self)
        stop = threading.Event()
        notifier = threading.Thread(target=portal.dispatch, args=(self.directory,stop), daemon=True)
        notifier.start()
        self.clean.callback(notifier.join)
        self.clean.callback(stop.set)
        self.refreshes = {}
        return self

    def add_refresh(self, value):
        claims = jwt.decode(value["access_token"], options={"verify_signature":False})
        sid, device = claims["sid"], claims["cnf"]["jkt"]
        with self.directory.guard(device,"session-renewal"):
            session = self.gateway.sessions[sid]
            secret = secrets.token_urlsafe(32)
            now = time.time()
            self.refreshes = {k:v for k,v in self.refreshes.items() if v[2]>now}
            self.refreshes[hash64(secret.encode())] = (sid,device,min(session.until,session.mfa_until))
            return {**value,"refresh_token":secret}


class Handler(PolicyHandler):
    asset = portal.Handler.asset

    def send(self, code, value, **opts):
        if self.path == "/token" and code == 200:
            value = self.server.app.add_refresh(value)
        return super().send(code,value,**opts)

    def dispatch(self):
        app = self.server.app
        path = self.path
        if self.server.control:
            return super().dispatch()
        if self.command=="GET" and path=="/manage":
            return self.asset("portal.html")
        if path in ("/prepare","/apply","/portal.js","/portal.css") or (
                path=="/login" and self.headers.get_content_type()=="application/json"):
            server = self.server
            try:
                self.server = SimpleNamespace(control=False, app=app.management)
                return portal.Handler.dispatch(self)
            finally:
                self.server = server
        op = {("POST","/session/refresh"):"refresh",("GET","/items"):"list",
              ("POST","/pair/decide"):"approve"}.get((self.command,path))
        if not op:
            return super().dispatch()
        actor = None
        label = self.headers.get("X-Lab-Run") or secrets.token_hex(12)
        try:
            check(app.gateway.admit("127.0.0.1"),"admission")
            origin=self.headers.get("Origin")
            check(origin is None or re.fullmatch(r"(chrome|moz)-extension://[a-z0-9-]+",origin),"extension-origin")
            check(re.fullmatch(r"[A-Za-z0-9_-]{1,128}",label),"operation-id")
            body = {} if op=="list" else self.payload()
            if op=="refresh":
                with app.tx_lock:
                    actor,sid,digest = app.renew(body["refresh_token"],self.headers.get("DPoP"),path)
                    with app.directory.guard(actor,op) as guard:
                        check(app.daily.decide(sid,actor,app.mode(actor),app.now(),app.boot(actor),None)=="allow",
                              "daily-session-expired")
                        grant = secrets.token_urlsafe(24)
                        # A refresh is itself sender-bound. Mint to the original session/device only.
                        session = app.gateway.sessions[sid]
                        now = int(time.time())
                        boundary = min(session.until,session.mfa_until)
                        check(now<boundary,"expired-refresh")
                        compact = live.issue(app.gateway.idp_key,"at+jwt",live.ISSUER,live.ITEM_AUDIENCE,
                            sub=session.owner,deployment=session.deployment,vault=rt.stack.VAULT,sid=sid,mode="A",
                            cnf={"jkt":actor},scope=live.ITEM_SCOPES,exp=min(now+180,boundary))
                        app.refreshes[hash64(grant.encode())]=(sid,actor,boundary)
                        del app.refreshes[digest]
                        guard.mark("issued",label)
                        return self.send(200,{"token_type":"DPoP","access_token":compact,"refresh_token":grant})
            validate = app.authority.authorize(self.command,rt.ORIGIN+path,self.headers)
            if op=="approve":
                app.check_payload(self.headers,body)
                app.before_effect(label,"approval")
            with closing(app.items.connect() if op=="list" else sqlite3.connect(app.pairdb)) as db, db:
                db.row_factory = sqlite3.Row
                pair_approval.attach_directory(app,db)
                db.execute("BEGIN IMMEDIATE")
                actor = (caller := validate()).thumb
                Directory.check_live(db,actor,"registry")
                if op=="list":
                    vault=app.items.vault_for(db,caller)
                    result={"items":[r[0] for r in db.execute("SELECT DISTINCT item_id FROM item_versions WHERE vault_result=?",(vault,))]}
                else:
                    detail,prior,_=pair_approval.detail(app,db,body["request"])
                    result=pair_approval.record_decision(app,db,actor,body,detail,prior)
                Directory.mark_order(db,actor,op,"delivered" if op=="list" else "approved",label,"registry")
                return self.send(200,result)
        except (Refused,Denial,KeyError,ValueError,TypeError,sqlite3.Error) as err:
            if actor and str(err)=="device-revoked":
                app.record_denial(actor,op,label)
            reason=str(err) if isinstance(err,(Refused,Denial)) else "unavailable"
            return self.send(503 if isinstance(err,sqlite3.Error) else 403,{"error":reason})

    do_GET=do_PUT=do_POST=dispatch


if __name__=="__main__":
    rt.serve(Application, Handler)
