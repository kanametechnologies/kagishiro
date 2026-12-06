"""Private Unix-socket controls for an isolated two-device SP05-07 fixture."""
from contextlib import closing
import json
import secrets
import sqlite3
import time
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from session import Application, Handler, rt, pair_approval, Directory, ISSUER, check
from protocol import proof_public, thumbprint


class Acceptance(Application):
    def admin(self, op, body):
        if op=="live-seed":
            a,b,c=(proof_public(body[k]) for k in ("a","b","c"))
            ids=[thumbprint(key) for key in (a,b,c)]
            event=self.directory.seed(*ids)
            encoded=lambda key:key.public_bytes(Encoding.X962,PublicFormat.CompressedPoint)
            result=secrets.token_hex(16)
            with closing(self.items.connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("INSERT INTO owners VALUES (1,?,?,?,?)",(result,ISSUER,self.scope["owner"],self.scope["deployment"]))
                db.execute("INSERT INTO vaults VALUES (?,?,?,?)",(result,self.scope["vault"],1,b'{}'))
                db.execute("INSERT INTO devices VALUES (?,?)",(result,encoded(a)))
                db.execute("INSERT INTO paired_devices VALUES (?,?,?,?,?,1)",(ids[1],encoded(b),ids[2],result,"fixture-paired-B"))
            bindings=[]
            with sqlite3.connect(self.pairdb) as db:
                db.execute("""CREATE TABLE requests(id TEXT PRIMARY KEY, tx TEXT NOT NULL, signing TEXT NOT NULL,
                    recipient TEXT NOT NULL, state TEXT NOT NULL, sms INTEGER,email INTEGER,expires INTEGER,result TEXT)""")
                db.execute("CREATE TABLE events(seq INTEGER PRIMARY KEY,at_ns INTEGER,request TEXT,event TEXT)")
                pair_approval.install(db)
                for _ in range(2):
                    req=secrets.token_hex(15)
                    context={**self.scope,"request":req}
                    db.execute("INSERT INTO requests VALUES(?,?,?,?,?,?,?,?,?,?)",(req,json.dumps(context),json.dumps(body["c"]),
                        json.dumps(body["recipient"]),"pending",1,1,int(time.time())+360,secrets.token_hex(20),"旅行筆電"))
                    bindings.append({**context,"signing":ids[2],"recipient":thumbprint(proof_public(body["recipient"]))})
            return {"event":event,"bindings":bindings}
        if op=="live-state":
            with self.directory.transaction() as db:
                return {"order":[dict(r) for r in db.execute("SELECT * FROM protection_order ORDER BY position")],
                        "directory":Directory.snapshot(db,body["actor"]),"idp":self.identity_events}
        if op=="live-effects":
            with closing(self.items.connect()) as db,sqlite3.connect(self.pairdb) as pair:
                return {"versions":db.execute("SELECT version,device,operation_id,sha256 FROM item_versions ORDER BY version").fetchall(),
                        "approvals":pair.execute("SELECT request,actor FROM pair_decisions WHERE decision='approve'").fetchall()}
        if op=="live-cache":
            return {"gatewayActive":sorted(self.gateway.devices),
                    "dailySessions":{device:sum(s.device==device for s in self.policy.sessions.values())
                                     for device in self.gateway.devices}}
        if op=="live-pause":
            with self.directory.transaction() as db:
                # The old device/approval rows remain present throughout the outage.
                db.execute("UPDATE authority_availability SET live=?",(int(not body["paused"]),))
            return {"paused":body["paused"]}
        if op=="live-drop":
            self.drop=body["label"]
            return {"armed":True}
        return super().admin(op,body)


if __name__=="__main__":
    rt.serve(Acceptance,Handler)
