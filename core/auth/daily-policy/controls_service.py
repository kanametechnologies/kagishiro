"""Local daily-policy adapter for protected password handoff and per-device mode changes."""
import base64
import json
import os
import re
import secrets
import sqlite3
import time
from dataclasses import replace

import jwt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256

if __package__:
    from . import service
else:
    import service
from policy import Login, MODES
from protocol import check, Denial, proof_public, thumbprint

trial, rt = service.trial, service.rt


def verify(public, message, signature):
    check(isinstance(signature,str) and re.fullmatch(r"[A-Za-z0-9_-]{86}",signature), "fresh-master-required")
    raw = base64.urlsafe_b64decode(signature+"==")
    der = encode_dss_signature(int.from_bytes(raw[:32],"big"),int.from_bytes(raw[32:],"big"))
    try:
        public.verify(der,json.dumps(message,separators=(",",":")).encode(),ec.ECDSA(SHA256()))
    except InvalidSignature:
        raise Denial("fresh-master-required") from None


class Application(service.Application):
    def __enter__(self):
        super().__enter__()
        self.requests = {}
        self.unknown_boot_handoffs = set()
        with sqlite3.connect(self.db) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS policy_keys(device TEXT PRIMARY KEY, key_json TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS policy_upgrades(device TEXT, fingerprint TEXT, key_json TEXT,
                                                           PRIMARY KEY(device,fingerprint));
                CREATE TABLE IF NOT EXISTS policy_changes(id TEXT PRIMARY KEY, device TEXT, session TEXT,
                                                          previous TEXT, target TEXT);
            """)
        return self

    def connect(self, route, code, body):
        if route=="/connect/start":
            result=super().connect(route,code,body)
            self.policy_login=["daily-policy-login-v1",rt.stack.DEPLOYMENT,self.intended,secrets.token_urlsafe(24)]
            return {**result,"policyLoginChallenge":self.policy_login}
        if route=="/connect/grant":
            with sqlite3.connect(self.db) as db:
                row=db.execute("SELECT key_json FROM policy_keys WHERE device=?",(self.intended,)).fetchone()
            if row:
                challenge=getattr(self,"policy_login",None)
                check(challenge and challenge[2]==self.intended,"policy-capable-client-required")
                verify(proof_public(json.loads(row[0])),challenge,body.get("policySessionProof"))
            result=super().connect(route,code,body)
            self.policy_login=None
            return result
        if route != "/connect/finish":
            return super().connect(route,code,body)
        if "policyKey" not in body:
            return super().connect(route,code,body)
        check(not self.state()["linked"],"already-enrolled")
        public = body["policyKey"]
        proof_public(public)
        verify(proof_public(self.connection_key),["daily-policy-enroll",body["challenge"],public],body["policyBinding"])
        result = super().connect(route,code,body)
        # Bind only after the authenticated enrollment commit. If the process
        # stops here, the Owner can finish via the explicit legacy upgrade path.
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO policy_keys VALUES (?,?)",(self.intended,json.dumps(public)))
        return result

    def admin(self, op, body):
        if op in ("policy-inbox","policy-authorize-upgrade","policy-fixture","policy-evidence"):
            if op in ("policy-fixture","policy-evidence"):
                check(os.getenv("KAGISHIRO_DAILY_ACCEPTANCE")=="1","test-control-disabled")
            if op=="policy-authorize-upgrade":
                device, fingerprint = body["device"],body["fingerprint"]
                check(device in self.gateway.devices,"active-device-required")
                with sqlite3.connect(self.db) as db:
                    check(not db.execute("SELECT 1 FROM policy_keys WHERE device=?",(device,)).fetchone(),"already-bound")
                    row=db.execute("SELECT key_json FROM policy_upgrades WHERE device=? AND fingerprint=?",
                                   (device,fingerprint)).fetchone()
                    check(row,"owner-fingerprint-mismatch")
                    db.execute("INSERT INTO policy_keys VALUES (?,?)",(device,row[0]))
                    db.execute("DELETE FROM policy_upgrades WHERE device=?",(device,))
                # Existing grants and already-exchanged legacy sessions no longer
                # authorize item access. New sessions must prove the local upgrade.
                for sid,login in self.daily.sessions.items():
                    if login.device==device:
                        self.daily.close(sid)
                return {"bound":True}
            if op=="policy-inbox":
                device = body["device"]
                pending = [r for r in self.requests.values() if r["device"]==device and r.get("factors")]
                check(len(pending)==1,"choose-one-challenge")
                return {k:pending[0]["factors"][k] for k in ("ownerCode","mfaCode")}
            if op=="policy-fixture":
                device = body["device"]
                if body["control"]=="seed-peer":
                    check(device in self.modes and device not in self.gateway.devices,"fresh-fixture-device-required")
                    self.gateway.devices.add(device)
                    grant=self.gateway.grant("A",device)
                    sid=self.gateway.grants[grant][0]
                    self.daily.bind(sid,Login(device,self.mode(device),self.now(),self.boot(device)))
                    return {"grant":grant}
                elif body["control"]=="revoke":
                    self.gateway.devices.discard(device)
                elif body["control"]=="missing-login-mfa":
                    for sid,row in list(self.daily.sessions.items()):
                        if row.device==device:
                            self.daily.sessions.pop(sid)
                else:
                    raise Denial("invalid-control")
                return {"configured":True}
            with sqlite3.connect(self.db) as db:
                return {"modes":dict(db.execute("SELECT device,mode FROM initial_daily_policy")),
                        "changes":[dict(zip(("operation","device","session","previous","target"),r)) for r in
                                   db.execute("SELECT * FROM policy_changes ORDER BY rowid")],
                        "events":self.events_daily}
        return super().admin(op,body)

    def apply_mode(self, op, sid, device, before, after):
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO initial_daily_policy VALUES (?,?) ON CONFLICT(device) DO UPDATE SET mode=excluded.mode",
                       (device,after))
            db.execute("INSERT INTO policy_changes VALUES (?,?,?,?,?)",(op,device,service.alias(sid),before,after))
        self.modes[device] = after
        for old in [k for k,r in self.requests.items() if r["device"]==device]:
            del self.requests[old]
        login = self.daily.sessions.get(sid)
        # Close all other sessions for this device so that a later switch back
        # cannot revive an old session. Preserve the current login MFA timestamp.
        for other,row in self.daily.sessions.items():
            if row.device==device and other!=sid:
                self.daily.close(other)
        if login:
            self.daily.sessions[sid] = replace(login,mode=after,boot=self.boot(device),intent=None)
        self.daily_event("policy-changed",sid,device,before+"->"+after,op)
        return {"mode":after,"operation":op}

    def policy(self, route, caller, sid, body):
        device, now = caller.thumb,self.now()
        mode = self.mode(device)
        check(sid not in self.daily.invalid,"closed-session")
        check(now is not None,"authority-time-unknown")
        for stale in [k for k,r in self.requests.items() if now >= r["expires"]]:
            del self.requests[stale]
        if route in ("status","register"):
            with sqlite3.connect(self.db) as db:
                has_key=bool(db.execute("SELECT 1 FROM policy_keys WHERE device=?",(device,)).fetchone())
                if route=="status":
                    return {"mode":mode,"verifierReady":has_key}
                check(not has_key and self.daily.sessions.get(sid) and sid not in self.daily.invalid,"already-bound-or-invalid")
                key=body["key"]
                fingerprint=thumbprint(proof_public(key))
                db.execute("INSERT OR IGNORE INTO policy_upgrades VALUES (?,?,?)",(device,fingerprint,json.dumps(key)))
            return {"fingerprint":fingerprint}
        op = body.get("id")
        if route=="commit":
            with sqlite3.connect(self.db) as db:
                old = db.execute("SELECT device,session,target FROM policy_changes WHERE id=?",(op,)).fetchone()
            if old:
                check(old[:2]==(device,service.alias(sid)),"wrong-operation")
                return {"mode":mode,"applied":old[2],"operation":op,"duplicate":True}
        if route=="begin":
            kind, target = body["kind"],body["target"]
            check(kind in ("switch","reveal","copy","fill"),"invalid-operation")
            if kind=="switch":
                check(target in MODES and target!=mode,"choose-other-mode")
            else:
                check(re.fullmatch("[a-f0-9-]{36}/"+kind,target) and
                      trial.ITEM_PATH.fullmatch("/items/"+body["item"]) and
                      type(body["version"]) is int and body["version"]>0,"invalid-target")
            op = secrets.token_urlsafe(20)
            if kind=="switch" and target=="per-use":
                return self.apply_mode(op,sid,device,mode,target)
            self.require_policy_session(sid,device,mode,now,kind,body.get("item"))
            signature_needed = kind=="switch" or mode=="per-use"
            message = ["daily-policy-v1",rt.stack.DEPLOYMENT,device,service.alias(sid),op,mode,kind,
                       body.get("item"),body.get("version"),target,now+60]
            self.requests[op] = dict(device=device,sid=sid,mode=mode,kind=kind,target=target,
                                     challenge=message,issued=now,expires=now+60,passwordRequired=signature_needed)
            self.daily_event("policy-begin",sid,device,kind,op)
            return {"id":op,"challenge":message,"passwordRequired":signature_needed,
                    "oneBootRead":mode=="boot" and self.boot(device) is None}
        r = self.requests.get(op)
        check(r and r["device"]==device and r["sid"]==sid and r["mode"]==mode and
              r["issued"]<=now<r["expires"],"operation-no-longer-valid")
        if route=="cancel":
            del self.requests[op]
            return {"canceled":True}
        self.require_policy_session(sid,device,mode,now,r["kind"],r["challenge"][7])
        if route in ("step","release"):
            check((route=="step")==(r["kind"]=="switch") and "factors" not in r,"wrong-purpose")
            if r["passwordRequired"]:
                with sqlite3.connect(self.db) as db:
                    key = db.execute("SELECT key_json FROM policy_keys WHERE device=?",(device,)).fetchone()
                check(key,"policy-verifier-unavailable")
                verify(proof_public(json.loads(key[0])),r["challenge"],body.get("signature"))
                self.daily_event("fresh-master-proof",sid,device,r["kind"],op)
            if route=="release":
                if mode=="boot" and self.boot(device) is None:
                    check(sid in self.daily.used_intents and sid not in self.unknown_boot_handoffs,
                          "fresh-boot-read-required")
                    self.unknown_boot_handoffs.add(sid)
                del self.requests[op]
                self.daily_event("handoff-authorized",sid,device,r["kind"],op)
                return {"authorized":True}
            # The private local test IdP issues factors for this specific pending
            # change only after it has observed the fresh master-key signature.
            r["factors"] = dict(ownerCode=secrets.token_urlsafe(15),mfaCode=secrets.token_urlsafe(8),until=time.time()+60)
            return {"mfaRequired":True}
        check(route=="commit" and r["kind"]=="switch" and "factors" in r,"fresh-bound-mfa-required")
        ordinary_codes,self.codes = self.codes,r.pop("factors")
        try:
            self.login(body)
        except Denial:
            del self.requests[op]
            raise
        finally:
            self.codes=ordinary_codes
        self.daily_event("switch-mfa",sid,device,"verified",op)
        return self.apply_mode(op,sid,device,mode,r["target"])

    def require_policy_session(self,sid,device,mode,now,kind,item):
        decision=self.daily.decide(sid,device,mode,now,self.boot(device),None)
        if decision=="allow":
            return
        login=self.daily.sessions.get(sid)
        check(decision=="boot-mfa-required" and login and sid not in self.daily.invalid and
              self.boot(device) is None and login.boot is None and 0<=now-login.completed_at<60,
              "daily-login-required")
        if kind!="switch":
            check(login.intent and login.intent[0]=="GET" and login.intent[1] in ("",rt.ORIGIN+"/items/"+item),
                  "boot-intent-mismatch")


class Handler(service.Handler):
    def dispatch(self):
        if self.server.control or self.command!="POST" or not self.path.startswith("/policy/"):
            return super().dispatch()
        app = self.server.app
        try:
            with app.tx_lock:
                check(app.gateway.admit("127.0.0.1"),"network-admission")
                check(re.fullmatch(r"(chrome|moz)-extension://[a-z0-9-]+",self.headers.get("Origin","")),"extension-origin")
                caller = trial.ItemAuthority.authorize(app.authority,"POST",rt.ORIGIN+self.path,self.headers)()
                sid=jwt.decode(self.headers["Authorization"].split()[1],options={"verify_signature":False})["sid"]
                return self.send(200,app.policy(self.path[8:],caller,sid,self.payload()))
        except (Denial,KeyError,TypeError,ValueError,trial.ApiError) as exc:
            return self.send(403,{"error":str(exc) if isinstance(exc,Denial) else "invalid-request"})

    do_GET = do_POST = do_PUT = dispatch


if __name__=="__main__":
    rt.serve(Application,Handler)
