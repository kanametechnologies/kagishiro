"""Serialize protected bytes, version commits and staged pairing with the local Owner directory."""
import base64
from contextlib import closing
import hashlib
import json
import re
import secrets
import sqlite3
import sys

sys.path.insert(0, "/delivery")
from delivery import Delivery, Handler as PairHandler, rt
from directory import Refused
from protocol import Denial, check
from core.server.items.entrypoint import BACKUP_PATH, ITEM_PATH, RECEIPT_PATH
from core.server.items.store import ApiError, IDENTIFIER, Mutation

SEGMENT = re.compile(ITEM_PATH.pattern + r"/segments/([1-9][0-9]{0,12})/(0|[1-9][0-9]{0,8})")
MEMBERSHIP = re.compile(ITEM_PATH.pattern + "/membership")
SEGMENT_SIZE = 128


class Inflight(Delivery):
    staged_receipt = True

    def __enter__(self):
        super().__enter__()
        with closing(self.items.connect()) as db:
            db.execute("CREATE TABLE IF NOT EXISTS delivery_probes(request TEXT PRIMARY KEY, probe TEXT NOT NULL)")
        return self

    def before_effect(self, operation, kind):
        """The acceptance overlay can pause work here, before the final transaction."""

    @staticmethod
    def receipt_probe(db, ctx, packet):
        row = db.execute("SELECT probe FROM delivery_probes WHERE request=?", (ctx[6],)).fetchone()
        check(row, "missing-receipt-probe")
        return {**json.loads(row[0]), "context":ctx, "salt":packet["salt"], "ephemeral":packet["ephemeral"]}

    def completed_claim(self, db, op, body, actor):
        row = db.execute("""SELECT o.packet,c.event FROM delivery_offers o JOIN delivery_completions c USING(request)
            WHERE o.request=?""",(body["request"],)).fetchone()
        if not row:
            return None
        packet=json.loads(row[0])
        ctx=packet["context"]
        check(ctx[8] == actor and body.get("signing")==actor and body.get("recipient")==ctx[9] and
              body.get("approval")==ctx[7], "delivery-binding")
        self.directory.check_live(db,actor,"registry")
        check(db.execute("SELECT 1 FROM paired_devices WHERE signing=? AND request=? AND active=1",
                         (actor,body["request"])).fetchone(),"registration-unavailable")
        if op=="delivery-probe":
            return self.receipt_probe(db,ctx,packet)
        receipt=body.get("receipt")
        check(isinstance(receipt,str) and re.fullmatch("[a-f0-9]{64}",receipt) and
              secrets.compare_digest(hashlib.sha256(bytes.fromhex(receipt)).hexdigest(),packet["commitment"]),
              "receipt-required")
        return {"state":"completed","event":row[1],"context":ctx,"packet":packet}

    def pairing(self, op, body, headers):
        # The older material endpoint is not used by staged recipients.
        check(op!="material","staged-receipt-required")
        return super().pairing(op,body,headers)


class Handler(PairHandler):
    def send(self, code, value, **opts):
        if self.path=="/pair/delivery-claim" and code==200:
            app=self.server.app
            ctx=value["context"]
            try:
                with app.directory.guard(ctx[8],"pair-approval") as guard:
                    super().send(code,value,**opts)
                    self.wfile.flush()
                    guard.mark("key-packet-sent",ctx[6])
                return
            except Refused as error:
                return super().send(403,{"error":str(error)})
        return super().send(code,value,**opts)

    def dispatch(self):
        app=self.server.app
        if self.server.control:
            return super().dispatch()
        if self.path=="/pair/delivery-claim":
            app.before_effect("pair","claim")
        if not self.path.startswith("/items/"):
            try:
                return super().dispatch()
            except Refused as error:
                return self.send(403,{"error":str(error)})
        caller = None
        try:
            check(app.gateway.admit("127.0.0.1"),"network-admission")
            origin=self.headers.get("Origin")
            check(origin is None or re.fullmatch(r"(chrome|moz)-extension://[a-z0-9-]+",origin),"extension-origin")
            get=self.command=="GET"
            seg=SEGMENT.fullmatch(self.path) if get else None
            member=MEMBERSHIP.fullmatch(self.path) if get else None
            lookup=RECEIPT_PATH.fullmatch(self.path) if get else None
            backup=BACKUP_PATH.fullmatch(self.path) if get else None
            match=seg or member or lookup or backup or ITEM_PATH.fullmatch(self.path)
            check(match and (get or self.command=="PUT"),"unknown-route")
            op=self.headers.get("X-Lab-Run","")
            check(IDENTIFIER.fullmatch(op),"operation-id")
            validate=app.authority.authorize(self.command,rt.ORIGIN+self.path,self.headers)
            mutation=None if get else Mutation.parse(self.payload())
            kind="segment" if seg else "write" if mutation else "membership" if member else "metadata" if (lookup or backup) else "read"
            app.before_effect(op,kind)
            with closing(app.items.connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                caller=validate()
                app.directory.check_live(db,caller.thumb,"registry")
                row={"active":True} if member else app.items.apply_in(db,match[1],mutation,caller,
                        operation=lookup[2] if lookup else None,backup=bool(backup))
                if mutation:
                    # Original operation IDs are idempotent. Record each version once.
                    detail=json.dumps([match[1],row["version"],row["operationId"]],separators=(",",":"))
                    if not db.execute("SELECT 1 FROM registry.protection_order WHERE device=? AND kind='version-commit' AND detail=?",
                                      (caller.thumb,detail)).fetchone():
                        app.directory.mark_order(db,caller.thumb,"vault-write","version-commit",detail,"registry")
                else:
                    if seg:
                        rev,index=int(seg[2]),int(seg[3])
                        check(row["version"]==rev,"different-version")
                        blob=base64.b64decode(row["ciphertext"],validate=True)
                        piece=blob[index*SEGMENT_SIZE:(index+1)*SEGMENT_SIZE]
                        check(piece,"invalid-segment")
                        row={"index":index,"version":rev,"size":len(blob),"data":base64.b64encode(piece).decode()}
                    # Keep the shared writer lock through the socket handoff. A
                    # socket timeout bounds a slow receiver. Bytes handed to
                    # the transport can still be in flight when R commits.
                    self.connection.settimeout(3)
                    self.send(200,row)
                    self.wfile.flush()
                    if not (lookup or backup or member):
                        app.directory.mark_order(db,caller.thumb,"vault-read",kind+"-sent",
                            json.dumps([op,match[1],row["version"],row.get("index")]),"registry")
            if mutation:
                self.send(200,row)
        except (Denial,Refused,ApiError,KeyError,ValueError) as e:
            if caller and isinstance(e,Refused) and str(e)=="device-revoked" and hasattr(app,"record_denial"):
                if kind in ("read","write"):
                    app.record_denial(caller.thumb,kind,op)
            return self.send(e.status if isinstance(e,ApiError) else 403,{"error":str(e)})
        except sqlite3.Error:
            return self.send(503,{"error":"authority-unavailable"})

    do_GET=do_PUT=do_POST=dispatch


if __name__=="__main__":
    rt.serve(Inflight,Handler)
