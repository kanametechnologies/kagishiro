"""Owner-hosted local session service using the durable device authority for each protected effect."""
from contextlib import closing
import json
import re
import secrets
import sqlite3
import sys
import time
import jwt

sys.path[:0] = ["/app/core/enrollment/device-admin", "/app/core/infra/local/rancher", "/pair", "/daily"]
import portal
import trial
import pair_approval
from directory import Directory, Refused, utc
from policy import DailyPolicy, Login
from protocol import Denial, ISSUER, check, hash64, issue, verify_proof, verify_signed
from core.server.items.entrypoint import ItemAuthority, ItemHandler, ITEM_PATH, ITEM_AUDIENCE, ITEM_SCOPES
from core.server.items.store import ItemStore, Mutation, ApiError

rt = trial.rt
LOGIN_AUD = "urn:kagishiro:local-device-login"
# Group a signed list/read only after both consumers observed the persisted revocation.
ROUTES = {"list":"vault-read", "read":"vault-read", "write":"vault-write",
          "approve":"pair-approval", "refresh":"session-renewal"}


class Application(portal.Portal):
    def __enter__(self):
        super().__enter__()
        self.items = ItemStore(self.db, self.directory.path)
        self.authority = ItemAuthority(self.gateway, rt.stack.VAULT)
        self.policy = DailyPolicy()
        self.refreshes = {}
        self.logins = {}
        self.identity_events = []
        self.pairdb = rt.DATA / "pair.sqlite"
        self.scope = {"owner":self.gateway.owner, "deployment":self.conf["deployment"],
                      "vault":rt.stack.VAULT, "purpose":"add-device"}
        self.clock_shift = 0
        self.drop = None
        return self

    @staticmethod
    def event(db, req, kind):
        db.execute("INSERT INTO events(at_ns,request,event) VALUES(?,?,?)",(time.time_ns(),req,kind))

    def identity_login(self, body):
        # Device login uses its own IdP cookie jar. It must not replace the Owner's management session.
        manager = rt.stack.portal_client.Browser(self.portal.admin_context)
        claims = self.authenticate_owner(body,manager)
        nonce = secrets.token_urlsafe(24)
        self.logins = {k:v for k,v in self.logins.items() if v > time.time()}
        self.logins[nonce] = min(int(time.time())+60, claims["exp"])
        device = body["device"]
        portal.device_id(device)
        id_token = issue(self.gateway.idp_key, "id+jwt", ISSUER, LOGIN_AUD, sub=claims["sub"],
                         deployment=self.conf["deployment"], device=device, amr=claims["amr"],
                         auth_time=claims["auth_time"], exp=self.logins[nonce], jti=nonce)
        self.identity_events.append({"device":device,"result":"mfa-verified","time":utc()})
        return {"id_token":id_token}

    def identify(self, token, proof, path):
        claims = verify_signed(token, self.gateway.idp_key.public_key(),"id+jwt",ISSUER,LOGIN_AUD,
                               ["sub","deployment","device","amr","auth_time","jti"])
        device = verify_proof(proof, "POST", rt.ORIGIN+path, token, self.gateway.proof_ids)
        check(claims["device"]==device and claims["sub"]==self.gateway.owner and
              claims["deployment"]==self.conf["deployment"] and "mfa" in claims["amr"] and
              self.logins.pop(claims["jti"],0)>time.time(), "identity-session-binding")
        return device,claims

    def issue_pair(self, sid, device):
        session = self.gateway.sessions[sid]
        now = int(time.time())
        boundary = min(session.until, session.mfa_until)
        check(now < boundary and self.policy.decide(sid,device,"per-use",now,None,None)=="allow",
              "daily-session-expired")
        access = issue(self.gateway.idp_key,"at+jwt",ISSUER,ITEM_AUDIENCE,sub=session.owner,
                       deployment=session.deployment,vault=rt.stack.VAULT,sid=sid,mode="A",
                       cnf={"jkt":device},scope=ITEM_SCOPES,exp=min(now+180,boundary),
                       jti=secrets.token_urlsafe(16))
        refresh = secrets.token_urlsafe(32)
        self.refreshes = {k:v for k,v in self.refreshes.items() if v[2]>now}
        self.refreshes[hash64(refresh.encode())]=(sid,device,boundary)
        return {"token_type":"DPoP","access_token":access,"refresh_token":refresh}

    def open_session(self, device, claims):
        now = int(time.time())
        sid = secrets.token_urlsafe(24)
        end = min(claims["auth_time"]+86400,now+300)
        self.gateway.sessions[sid]=rt.stack.Session(claims["sub"],claims["deployment"],"A",device,end,end)
        self.gateway.devices.add(device)
        self.policy.bind(sid,Login(device,"per-use",claims["auth_time"],None))
        return self.issue_pair(sid,device)

    def renew(self, token, proof, path):
        digest = hash64(token.encode())
        device = verify_proof(proof,"POST",rt.ORIGIN+path,token,self.gateway.proof_ids)
        original = self.refreshes.get(digest)
        check(original and original[1]==device and time.time()<original[2], "invalid-refresh")
        return device,original[0],digest

    def record_denial(self, device, operation, label):
        """Only a live durable revocation, observed on this real route, can confirm enforcement."""
        group = ROUTES.get(operation)
        if group is None:
            return
        with self.directory.transaction() as db:
            event = db.execute("SELECT event_id,seq FROM events WHERE kind='revoked' AND target=?", (device,)).fetchone()
            if event is None:
                return
            Directory.mark_order(db,device,operation,"denied",label)
            members = {k for k,v in ROUTES.items() if v==group}
            seen = {r[0] for r in db.execute("""SELECT route FROM protection_order WHERE device=?
                AND kind='denied' AND position>(SELECT position FROM protection_order WHERE kind='revoked' AND detail=?)""",
                                              (device,event["event_id"]))}
            if members <= seen:
                db.execute("INSERT OR IGNORE INTO route_observations VALUES(?,?,?)",(event["event_id"],group,utc()))


class Handler(portal.Handler):
    payload = ItemHandler.payload

    def dispatch(self):
        if self.server.control or self.path in ("/","/portal.js","/portal.css","/login","/prepare","/apply","/health"):
            return super().dispatch()
        app = self.server.app
        item = ITEM_PATH.fullmatch(self.path)
        operation = ({("GET","/items"):"list",("POST","/session/refresh"):"refresh",
                      ("POST","/session/open"):"open",("POST","/pair/decide"):"approve",
                      ("POST","/identity/login"):"identity"}.get((self.command,self.path)))
        if item and self.command in ("GET","PUT"):
            operation = "read" if self.command=="GET" else "write"
        actor = ""
        label = self.headers.get("X-Lab-Run","")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}",label):
            label = secrets.token_hex(8)
        try:
            with app.tx_lock:
                check(app.gateway.admit("127.0.0.1"),"network-admission")
                origin = self.headers.get("Origin")
                check(origin in (None,rt.ORIGIN) or re.fullmatch(r"(chrome|moz)-extension://[a-z0-9-]+",origin),
                      "origin")
                check(operation, "unknown-route")
                body = self.payload() if self.command in ("POST","PUT") else {}
                proof=self.headers.get("DPoP")
                if operation=="identity":
                    return self.send(200,app.identity_login(body))
                if operation in ("open","refresh"):
                    if operation=="open":
                        actor,claims=app.identify(body["id_token"],proof,self.path)
                    else:
                        actor,sid,digest=app.renew(body["refresh_token"],proof,self.path)
                    with app.directory.guard(actor,operation) as guard:
                        if operation=="open":
                            result=app.open_session(actor,claims)
                        else:
                            result=app.issue_pair(sid,actor)
                            del app.refreshes[digest]
                        guard.mark("issued",label)
                        return self.deliver(result,label)
                validate=app.authority.authorize(self.command,rt.ORIGIN+self.path,self.headers)
                caller=validate()
                actor=caller.thumb
                sid=jwt.decode(self.headers["Authorization"].split()[1],
                                              options={"verify_signature":False})["sid"]
                check(app.policy.decide(sid,actor,"per-use",int(time.time()),None,None)=="allow","daily-session-expired")
                if operation=="approve":
                    # The same SP05-02 decision code owns the unique approval row.
                    from server import Application as PairApplication
                    PairApplication.check_payload(self.headers,body)
                    with closing(sqlite3.connect(app.pairdb)) as db, db:
                        db.row_factory=sqlite3.Row
                        pair_approval.attach_directory(app,db)
                        db.execute("BEGIN IMMEDIATE")
                        Directory.check_live(db,actor,"registry")
                        result,prior,_=pair_approval.detail(app,db,body["request"])
                        validate()
                        result=pair_approval.record_decision(app,db,actor,body,result,prior)
                        Directory.mark_order(db,actor,operation,"approved",label,"registry")
                    return self.send(200,result)
                with closing(app.items.connect()) as db, db:
                    db.execute("BEGIN IMMEDIATE")
                    Directory.check_live(db,actor,"registry")
                    caller=validate()
                    if operation=="list":
                        vault=app.items.vault_for(db,caller)
                        result={"items":[r[0] for r in db.execute("SELECT DISTINCT item_id FROM item_versions WHERE vault_result=? ORDER BY item_id",(vault,))]}
                    else:
                        mutation=Mutation.parse(body) if operation=="write" else None
                        result=app.items.apply_in(db,item[1],mutation,caller)
                    Directory.mark_order(db,actor,operation,"committed" if operation=="write" else "delivered",label,"registry")
                    if operation!="write":
                        # Hold the registry writer lock through the socket write.
                        return self.send(200,result)
                return self.send(200,result)
        except (Refused, Denial, ApiError, ValueError, KeyError, TypeError, sqlite3.OperationalError) as err:
            unavailable=isinstance(err,sqlite3.OperationalError) or str(err)=="authority-unavailable"
            reason="authority-unavailable" if unavailable else str(err) if isinstance(err,(Refused,Denial,ApiError)) else "invalid-request"
            if actor and reason=="device-revoked":
                app.record_denial(actor,operation,label)
            if app.drop==label:
                app.drop=None
                self.close_connection=True
                return
            self.send(503 if unavailable else err.status if isinstance(err,ApiError) else 403,{"error":reason})

    def deliver(self, result, label):
        if self.server.app.drop==label:
            self.server.app.drop=None
            self.close_connection=True
            return
        self.send(200,result)

    do_GET=do_PUT=do_POST=dispatch


if __name__=="__main__":
    rt.serve(Application,Handler)
