"""SP05-01 pending enrollment over the loopback SP04 owner, vault, ingress and item authority."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import time
import jwt

sys.path.insert(0, "/app/core/infra/local/rancher")
import trial
from trial import rt
from protocol import Denial, check, hash64, proof_public, thumbprint, verify_proof
from inbox import rpc
import pair_approval
sys.path.insert(0, "/app/core/enrollment/device-admin")
from directory import Directory, utc


def wire(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def public_key(value):
    check(isinstance(value,dict) and set(value)=={"kty","crv","x","y"}, "public-key-format")
    return proof_public(value)


class Application(trial.Trial):
    def __enter__(self):
        super().__enter__()
        self.scope = {"owner":self.gateway.owner,"deployment":self.conf["deployment"],"vault":rt.stack.VAULT,
                      "purpose":"add-device","contactGeneration":1,"targetDeployment":self.conf["deployment"],"snapshot":""}
        self.clock_shift = 0
        self.epoch = secrets.token_hex(16)
        self.pairdb = rt.DATA / "pair.sqlite"
        self.directory = Directory(Path(os.environ.get("DEVICE_DIRECTORY",rt.DATA)) / "devices.sqlite")
        with sqlite3.connect(self.pairdb) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS requests(
                 id TEXT PRIMARY KEY, tx TEXT NOT NULL, keys TEXT NOT NULL, signing TEXT NOT NULL,
                 recipient TEXT NOT NULL, state TEXT NOT NULL, sms INTEGER DEFAULT 0, email INTEGER DEFAULT 0,
                 expires INTEGER NOT NULL, epoch TEXT NOT NULL, result TEXT UNIQUE
                );
                CREATE TABLE IF NOT EXISTS events(
                 seq INTEGER PRIMARY KEY, at_ns INTEGER NOT NULL, request TEXT, event TEXT NOT NULL);
            """)
            pair_approval.install(db)
        self.verifier = subprocess.Popen(["/pairbin/authority",str(rt.DATA/"pair-verifier.json"),
            json.dumps(self.scope),"sms-registered-fixture","email-registered-fixture"],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE)
        return self

    def __exit__(self,*args):
        try:
            self.verifier.stdin.close()
            self.verifier.wait(timeout=5)
        finally:
            super().__exit__(*args)

    def opaque(self, op, **data):
        self.verifier.stdin.write(wire({"op":op,**data})+b"\n")
        self.verifier.stdin.flush()
        response = json.loads(self.verifier.stdout.readline())
        check("value" in response,"proof-or-channel-refused")
        return response["value"]

    def admin(self, op, body):
        if op == "pair-trust":
            return {"scope":self.scope,"public":self.opaque("public")}
        if op == "pair-observe":
            with sqlite3.connect(self.pairdb) as db:
                db.row_factory = sqlite3.Row
                return {"events":[dict(r) for r in db.execute("SELECT * FROM events ORDER BY seq")],
                        "requests":[dict(r) for r in db.execute("SELECT id,keys,state,sms,email,expires,result FROM requests ORDER BY rowid")],
                        "activeDevices":self.state()["counts"][2]}
        return super().admin(op,body)

    @staticmethod
    def event(db, req, kind):
        db.execute("INSERT INTO events(at_ns,request,event) VALUES(?,?,?)",(time.time_ns(),req,kind))

    def grant(self):
        # The committed first-device record is the migration source for pre-directory deployments.
        linked = self.state()["linked"]
        check(len(linked) == 1, "first-device-not-committed")
        actor = linked[0]["publicKeyJkt"]
        with self.directory.transaction() as db:
            now = utc()
            db.execute("INSERT OR IGNORE INTO devices VALUES(?,?,?,?,?,'active')",
                       (actor, "Owner 的電腦", "瀏覽器", now, now))
            check(db.execute("SELECT 1 FROM devices WHERE id=? AND state='active'", (actor,)).fetchone(),
                  "approver-inactive")
            return super().grant()

    def pairing(self, op, body, headers):
        path = "/pair/" + op
        url = rt.ORIGIN + path
        if op in ("review", "decide", "approval-status"):
            return pair_approval.handle(self, op, body, headers, url)
        if op == "config":
            return {"scope":self.scope,"public":self.opaque("public")}
        if op in ("register","install","material","list"):
            auth=self.authority.authorize("POST",url,headers)()
            self.check_payload(headers,body)
            check(auth.deployment==self.scope["deployment"] and auth.vault==self.scope["vault"],"registration-binding")
            if op=="list":
                with sqlite3.connect(self.pairdb) as db:
                    rows=db.execute("""SELECT id,signing,recipient,result,display_name FROM requests WHERE state='pending' AND expires>?
                                    AND NOT EXISTS(SELECT 1 FROM pair_decisions WHERE request=id) ORDER BY id""",
                                    (int(time.time())+self.clock_shift,))
                    return {"pending":[{"request":i,"signing":json.loads(s),"recipient":json.loads(r),"result":h,"name":n}
                                       for i,s,r,h,n in rows]}
            if op=="material":
                with sqlite3.connect(self.db) as db:
                    row=db.execute("SELECT envelope FROM vaults").fetchone()
                    check(row,"no-envelope")
                    return {"envelope":json.loads(row[0])}
            return {"value":self.opaque(op,registration=body["registration"])}
        with sqlite3.connect(self.pairdb) as db:
            db.row_factory=sqlite3.Row
            db.execute("BEGIN IMMEDIATE")
            if op=="begin":
                name=body.get("deviceName","瀏覽器")
                check(isinstance(name,str) and name==name.strip() and 1<=len(name)<=64 and name.isprintable(),"device-name")
                signer=body["signing"]
                recipient=body["recipient"]
                sign_id=thumbprint(public_key(signer))
                recv_id=thumbprint(public_key(recipient))
                check(sign_id!=recv_id,"independent-keys-required")
                # SP02 signs the complete request. Its temporary device separately signs this pair's resident key digest.
                keys=hashlib.sha256(wire([sign_id,recv_id])).hexdigest()
                challenge=self.opaque("begin",hello=body["hello"])
                tx=challenge["transaction"]
                db.execute("INSERT INTO requests(id,tx,keys,signing,recipient,state,expires,epoch) VALUES(?,?,?,?,?,'proof',?,?)",
                           (tx["request"],wire(tx).decode(),keys,wire(signer).decode(),wire(recipient).decode(),tx["expiresUnix"],self.epoch))
                db.execute("UPDATE requests SET display_name=? WHERE id=?",(name,tx["request"]))
                self.event(db,tx["request"],"proof-start")
                return challenge
            ident=body["request"]
            row=db.execute("SELECT * FROM requests WHERE id=?",(ident,)).fetchone()
            check(row,"unknown-request")
            supplied=verify_proof(headers.get("DPoP"),"POST",url,None,self.gateway.proof_ids)
            self.check_payload(headers,body)
            check(supplied==thumbprint(public_key(json.loads(row["signing"]))),"device-binding")
            state=row["state"]
            now=int(time.time())+self.clock_shift
            check(now<row["expires"] and state!="cancelled","cancelled-or-expired")
            if op=="cancel":
                db.execute("UPDATE requests SET state='cancelled' WHERE id=?",(ident,))
                self.event(db,ident,"cancelled")
                return {"state":"cancelled"}
            if op in ("complete","status") and state=="pending":
                decision=db.execute("SELECT 1 FROM pair_decisions WHERE request=?",(ident,)).fetchone()
                if decision:
                    status,_,_=pair_approval.detail(self,db,ident)
                    return {"request":ident,"result":row["result"],"state":status["state"]}
                self.event(db,ident,"pending-retrieved")
                return {"request":ident,"result":row["result"],"state":"pending"}
            check(row["epoch"]==self.epoch,"incomplete-request-expired")
            if op=="finish":
                check(state=="proof" and wire(body["response"]["transaction"]).decode()==row["tx"],"transaction-mismatch")
                codes=self.opaque("finish",response=body["response"],binding=body["binding"],keys=row["keys"])
                try:
                    for channel in ("sms","email"):
                        sent=rpc("/"+channel+"/send.sock",{"request":ident,"recipient":channel+"-registered-fixture",
                                 "expires":row["expires"],"code":codes.pop(channel)})
                        check(sent.get("delivered") is True,"notification-refused")
                except (OSError,ValueError,Denial):
                    db.execute("UPDATE requests SET state='cancelled' WHERE id=?",(ident,))
                    self.event(db,ident,"delivery-failed-start-again")
                    db.commit()
                    raise Denial("delivery-failed-start-again")
                db.execute("UPDATE requests SET state='channels' WHERE id=?",(ident,))
                self.event(db,ident,"both-dispatched")
                return {"state":"channels"}
            check(state=="channels","challenge-state")
            if op=="confirm":
                ch=body["channel"]
                check(ch in ("sms","email") and row[ch]==0,"channel-consumed")
                self.opaque("confirm",tx=json.loads(row["tx"]),channel=ch,code=body["code"])
                sql="UPDATE requests SET "+ch+"=1 WHERE id=?"
                db.execute(sql,(ident,))
                self.event(db,ident,ch+"-confirmed")
                return {"channel":ch,"verified":True}
            check(op=="complete" and row["sms"] and row["email"],"both-channels-required")
            result=secrets.token_hex(16)
            db.execute("UPDATE requests SET state='pending',result=? WHERE id=?",(result,ident))
            self.event(db,ident,"pending-created")
            return {"request":ident,"result":result,"state":"pending"}

    @staticmethod
    def check_payload(headers,body):
        # Signature, target and freshness have already been checked at the caller.
        claims=jwt.decode(headers["DPoP"],options={"verify_signature":False})
        encoded=json.dumps(body,ensure_ascii=False,separators=(",",":")).encode()
        check(claims.get("payload")==hash64(encoded),"device-payload-binding")


class Handler(trial.Handler):
    def dispatch(self):
        if self.server.control or not self.path.startswith("/pair/"):
            return super().dispatch()
        app=self.server.app
        try:
            op=self.path[6:]
            with app.tx_lock:
                check(self.command=="POST" and app.gateway.admit("127.0.0.1"),"admission")
                origin=self.headers.get("Origin","")
                check(re.fullmatch(r"(chrome|moz)-extension://[a-z0-9-]+",origin),"extension-origin")
                data=self.payload()
                value=app.pairing(op,data,self.headers)
            return self.send(200,value)
        except (Denial,ValueError,KeyError,TypeError,sqlite3.Error,OSError) as e:
            return self.send(403,{"error":str(e) if isinstance(e,Denial) else "pair-request-refused"})
    do_POST=do_GET=do_PUT=dispatch


if __name__=="__main__":
    rt.serve(Application,Handler)
