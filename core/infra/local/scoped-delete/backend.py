"""Authenticated source routes, durable confirmation and recovery of scoped deletion work."""
import base64
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import threading
import time
from uuid import uuid4

sys.path.insert(0,"/versioned-files")
import file_server as files
from file_server import ApiError, Directory, Denial, Refused, check, jwt, rt
from engine import TASKS, heads, identifier, need, preview, queue, sha, status, step, wire
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature


def unpack(s):
    return base64.b64decode(s+"="*(-len(s)%4),altchars=b"-_",validate=True)


def check_signature(jwk, challenge, proof):
    need(jwk["kty"]=="EC" and jwk["crv"]=="P-256","confirmation-key",403)
    key = ec.EllipticCurvePublicNumbers(int.from_bytes(unpack(jwk["x"]),"big"),int.from_bytes(unpack(jwk["y"]),"big"),
                                        ec.SECP256R1()).public_key()
    sig = unpack(proof)
    need(len(sig)==64,"confirmation-signature",403)
    key.verify(encode_dss_signature(int.from_bytes(sig[:32],"big"),int.from_bytes(sig[32:],"big")),wire(challenge),
               ec.ECDSA(hashes.SHA256()))


class PurgeItems(files.FileItems):
    file_request = threading.local()

    def vault_for(self, db, caller):
        vault = super().vault_for(db, caller)
        target = getattr(self.file_request, "target", None)
        if target:
            item, version = target
            blocked = db.execute("""SELECT 1 FROM purge_block WHERE item=? UNION ALL
                SELECT 1 FROM purge_file WHERE item=? AND version=? UNION ALL
                SELECT 1 FROM purge_meta WHERE key='retired'""", (item, item, version)).fetchone()
            need(not blocked, "file-version-purged", 410)
        return vault

    def apply_in(self, db, item, mutation, caller, **options):
        self.vault_for(db, caller)
        if db.execute("SELECT 1 FROM purge_block WHERE item=?",(item,)).fetchone():
            raise ApiError(410,"permanently-deleted")
        if mutation and db.execute("SELECT 1 FROM purge_meta WHERE key='retired'").fetchone():
            raise ApiError(410,"vault-retired")
        return super().apply_in(db,item,mutation,caller,**options)


class App(files.FileApplication):
    def __enter__(self):
        super().__enter__()
        self.items = PurgeItems(self.db,self.directory.path)
        self.pins = json.loads(Path("/purge-trust.json").read_bytes())
        self.stopped = threading.Event()
        with closing(self.items.connect()) as db, db:
            db.executescript(TASKS)
            need(1 <= int(os.environ["COPY_RETENTION"]) <= 2**31-1, "invalid-retention")
            need(1 <= int(os.environ.get("PURGE_CONFIRM_TTL","60")) <= 300, "invalid-confirmation-timeout")
            src, = db.execute("SELECT source_id FROM item_backup_cut").fetchone()
            need(self.pins["source"]==src and self.pins["vault"]==os.environ["KG_VAULT"],"wrong-deployment")
            for k,val in (("trust",sha(wire(self.pins))),("copy-minimum",os.environ["COPY_RETENTION"])):
                db.execute("INSERT OR IGNORE INTO purge_meta VALUES(?,?)",(k,val))
                need(db.execute("SELECT value FROM purge_meta WHERE key=?",(k,)).fetchone()[0]==val,"installed-policy-changed")
        self.reaper=threading.Thread(target=self.drain,daemon=True)
        self.reaper.start()
        return self

    def drain(self):
        while not self.stopped.wait(float(os.environ.get("PURGE_INTERVAL","0.25"))):
            try:
                with self.tx_lock, closing(self.items.connect()) as db, db:
                    db.execute("PRAGMA secure_delete=ON")
                    db.execute("BEGIN IMMEDIATE")
                    step(db)
            except (OSError,ValueError,sqlite3.Error,ApiError) as exc:
                print("purge-step-retry", type(exc).__name__,flush=True)

    def __exit__(self,*args):
        self.stopped.set()
        return super().__exit__(*args)


def operation(app, db, caller, verb, body):
    pins=app.pins
    need(caller.thumb==pins["device"],"owner-policy-device-required",403)
    if verb=="inventory":
        return {"heads":heads(db,app.items.vault_for(db,caller)),
                "cut":db.execute("SELECT coalesce(max(seq),0) FROM item_backup_feed").fetchone()[0]}
    if verb=="preview":
        plan=preview(db,pins,body["selection"])
        op=str(uuid4())
        expiry=int(time.time())+int(os.environ.get("PURGE_CONFIRM_TTL","60"))
        nonce=secrets.token_urlsafe(32)
        selection=plan["selection"]
        intent=["kg-sensitive-intent-v1",pins["source"],pins["vault"],caller.thumb,"permanent-delete",
                sha(wire(plan)),selection["version"],op]
        db.execute("INSERT INTO purge_jobs VALUES(?,?,?,?,?,?)",(op,wire(plan),expiry,sha(nonce.encode()),"open",caller.thumb))
        return dict(preview=plan,challenge=["kg-sensitive-confirm-v1",intent,expiry,nonce],operation=op)
    op=body["operation"]
    need(identifier(op),"invalid-operation",400)
    row=db.execute("SELECT state,preview,expires,nonce_hash,device FROM purge_jobs WHERE op=?",(op,)).fetchone()
    need(row and row[4]==caller.thumb,"unknown-operation",404)
    if verb=="status":
        return status(db,op)
    need(row[0]=="open","confirmation-"+row[0])
    if verb=="cancel":
        db.execute("UPDATE purge_jobs SET state='cancelled' WHERE op=?",(op,))
        return status(db,op)
    need(verb=="submit","unknown-action",404)
    need(time.time()<row[2],"confirmation-expired",403)
    old=json.loads(row[1])
    current=preview(db,pins,body["selection"])
    need(wire(current)==row[1],"scope-changed")
    intent=["kg-sensitive-intent-v1",pins["source"],pins["vault"],caller.thumb,"permanent-delete",
            sha(row[1]),old["selection"]["version"],op]
    challenge=body["challenge"]
    need(isinstance(challenge,list) and len(challenge)==4 and challenge[:3]==["kg-sensitive-confirm-v1",intent,row[2]]
         and isinstance(challenge[3],str) and secrets.compare_digest(sha(challenge[3].encode()),row[3]),"confirmation-mismatch",403)
    check_signature(pins["confirmationKey"],challenge,body["proof"])
    queue(db,op,current,body.get("replacement",""),caller.thumb)
    return status(db,op)


class Handler(files.FileHandler):
    def send(self,code,value,**extra):
        if self.path=="/items" and code==200 and isinstance(value,dict) and "items" in value:
            with closing(self.server.app.items.connect()) as db:
                hidden={r[0] for r in db.execute("SELECT item FROM purge_block")}
            value={**value,"items":[i for i in value["items"] if i not in hidden]}
        return super().send(code,value,**extra)

    def dispatch(self):
        app=self.server.app
        if self.server.control:
            return super().dispatch()
        match=files.ROUTE.fullmatch(self.path)
        if match:
            app.items.file_request.target = (match[1],int(match[2]))
            try:
                return super().dispatch()
            finally:
                del app.items.file_request.target
        if not self.path.startswith("/purge/"):
            return super().dispatch()
        try:
            with app.tx_lock:
                check(app.gateway.admit("127.0.0.1") and self.headers.get("Origin") in (None,rt.ORIGIN),"admission")
                validate=app.authority.authorize(self.command,rt.ORIGIN+self.path,self.headers)
                sid=jwt.decode(self.headers["Authorization"].split()[1],options={"verify_signature":False})["sid"]
            body=self.payload()
            with app.tx_lock, closing(app.items.connect()) as db, db:
                if self.path=="/purge/submit":
                    db.execute("ATTACH DATABASE '/manual-state/manual.sqlite' AS manual_jobs")
                db.execute("BEGIN IMMEDIATE")
                caller=validate()
                Directory.check_live(db,caller.thumb,"registry")
                check(app.policy.decide(sid,caller.thumb,"per-use",int(time.time()),None,None)=="allow","daily-session-expired")
                app.items.vault_for(db,caller)
                need(self.command=="POST","unsupported-method",405)
                verb=self.path.removeprefix("/purge/")
                need(verb in ("preview","submit","cancel","status","inventory"),"unknown-action",404)
                if verb not in ("status","cancel"):
                    need(not (rt.DATA/"recovery-read-only").exists(),"recovery-history-gap-read-only")
                result=operation(app,db,caller,verb,body)
            return self.send(200,result)
        except (Denial,Refused,ApiError,KeyError,TypeError,ValueError,InvalidSignature,sqlite3.Error,OSError) as exc:
            return self.send(exc.status if isinstance(exc,ApiError) else 403,
                             {"error":exc.code if isinstance(exc,ApiError) else "purge-request-refused"})
    do_GET=do_PUT=do_POST=dispatch


if __name__=="__main__":
    with files.persistent.fence.lease():
        files.persistent.fence.check_source()
        rt.serve(App,Handler)
