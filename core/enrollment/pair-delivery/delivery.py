"""Loopback pairing delivery on the SP04 SQLite item authority and SP05-02 approvals."""
from contextlib import closing
import hashlib
import json
import re
import secrets
import sqlite3
import sys
import time

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, "/pair")
from server import Application, Handler, public_key, rt
from pair_approval import require_approved
from protocol import check, thumbprint, verify_proof
from directory import utc
from core.server.items.store import ItemStore


def context(row):
    return ["kagishiro-device-delivery", 1, row["owner"], row["deployment"], row["vault"],
            row["purpose"], row["request"], row["approval"], thumbprint(public_key(row["signing"])),
            thumbprint(public_key(row["recipient"])), row["approver"], row["expires"]]


class Delivery(Application):
    staged_receipt = False

    def __enter__(self):
        super().__enter__()
        self.items = ItemStore(self.db, self.directory.path)
        with closing(self.items.connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS delivery_offers(
                    request TEXT PRIMARY KEY, approval TEXT UNIQUE NOT NULL,
                    packet TEXT NOT NULL, commitment TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS delivery_completions(
                    request TEXT PRIMARY KEY REFERENCES delivery_offers(request),
                    event TEXT UNIQUE NOT NULL, at_ns INTEGER NOT NULL);
            """)
        return self

    def login_device_allowed(self, first, intended):
        if super().login_device_allowed(first, intended):
            return True
        with closing(self.items.connect()) as db:
            return db.execute("""SELECT 1 FROM paired_devices p JOIN registry.devices d ON d.id=p.signing
                WHERE p.signing=? AND p.vault_result=? AND p.active=1 AND d.state='active'""",
                (intended, first["result"])).fetchone() is not None

    def grant(self):
        first, = self.state()["linked"]
        if self.intended == first["publicKeyJkt"]:
            return super().grant()
        claims = self.portal.owner(self.manager.cookies[self.portal.cookie_name])
        check(self.login_device_allowed(first, self.intended) and first["subject"] == claims["sub"], "device-not-enrolled")
        sid, code = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        with self.gateway.lock:
            self.gateway.devices.add(self.intended)
            self.gateway.sessions[sid] = rt.stack.Session(claims["sub"], self.conf["deployment"], "A", self.intended,
                claims["exp"], min(claims["exp"], claims["auth_time"] + 300))
            self.gateway.grants[code] = (sid, min(int(time.time()) + 60, claims["exp"]))
            self.identities[sid] = self.identity
        return {"grant": code}

    def pairing(self, op, body, headers):
        if not op.startswith("delivery-"):
            if op == "cancel":
                with closing(self.items.connect()) as db:
                    check(not db.execute("SELECT 1 FROM delivery_completions WHERE request=?",
                                         (body["request"],)).fetchone(), "already-consumed")
            return super().pairing(op, body, headers)
        url = rt.ORIGIN + "/pair/" + op
        actor = (self.authority.authorize("POST", url, headers)().thumb if op in ("delivery-details", "delivery-offer")
                 else verify_proof(headers.get("DPoP"), "POST", url, None, self.gateway.proof_ids))
        self.check_payload(headers, body)
        # One rollback-journal transaction covers approval, Owner directory and storage membership.
        with closing(self.items.connect()) as db, db:
            db.execute("ATTACH DATABASE ? AS pairing", (str(self.pairdb),))
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE")
            if self.staged_receipt and op in ("delivery-fetch","delivery-commit"):
                check(False,"staged-receipt-required")
            # A completed recipient has its own registration. Losing the HTTP
            # acknowledgement must not make its independent grant depend on the sponsor.
            if self.staged_receipt and op in ("delivery-probe","delivery-claim"):
                recovered = self.completed_claim(db, op, body, actor)
                if recovered is not None:
                    return recovered
            row = require_approved(self, db, body["request"])
            if self.staged_receipt:
                self.directory.check_live(db,row["approver"],"registry")
            ctx = context(row)
            if op in ("delivery-details", "delivery-offer"):
                check(actor == row["approver"], "wrong-approver")
            else:
                check(actor == ctx[8], "wrong-device")
            if op == "delivery-details":
                return {"context": ctx, "recipient": row["recipient"]}
            check(body.get("signing") == ctx[8] and body.get("recipient") == ctx[9]
                  and body.get("approval") == row["approval"], "delivery-binding")
            offered = db.execute("SELECT approval, packet, commitment FROM delivery_offers WHERE request=?",
                                 (row["request"],)).fetchone()
            if op == "delivery-offer":
                packet = body["packet"]
                check(isinstance(packet, dict) and set(packet) == {"context","ephemeral","salt","iv","sealed","signer","signature","commitment"}
                      and packet["context"] == ctx and thumbprint(public_key(packet["signer"])) == actor
                      and re.fullmatch("[a-f0-9]{64}", packet["commitment"]), "packet-binding")
                public_key(packet["ephemeral"])
                encoded = json.dumps(packet, separators=(",", ":"))
                check(len(encoded) <= 131072, "packet-size")
                if not offered:
                    db.execute("INSERT INTO delivery_offers VALUES(?,?,?,?)",
                               (row["request"], row["approval"], encoded, packet["commitment"]))
                    if self.staged_receipt:
                        probe = body["probe"]
                        check(isinstance(probe,dict) and set(probe)=={"iv","sealed"} and
                              re.fullmatch("[A-Za-z0-9_-]{16}",probe["iv"]) and
                              re.fullmatch("[A-Za-z0-9_-]{64}",probe["sealed"]),"invalid-receipt-probe")
                        db.execute("INSERT INTO delivery_probes VALUES(?,?)",
                                   (row["request"],json.dumps(probe,separators=(",",":"))))
                return {"approval": row["approval"], "offered": True}
            check(offered and offered[0] == row["approval"], "missing-offer")
            current = db.execute("SELECT request, active FROM paired_devices WHERE signing=?", (actor,)).fetchone()
            directory = db.execute("SELECT state FROM registry.devices WHERE id=?", (actor,)).fetchone()
            check((current is None and not directory) or
                  (current and tuple(current) == (row["request"], 1) and directory and directory[0] == "active"),
                  "different-or-revoked-registration")
            if op == "delivery-fetch":
                return {"context": ctx, "packet": json.loads(offered[1])}
            if self.staged_receipt and op=="delivery-probe":
                return self.receipt_probe(db,ctx,json.loads(offered[1]))
            check(op == ("delivery-claim" if self.staged_receipt else "delivery-commit"), "unknown-delivery-operation")
            proof = body.get("receipt")
            check(isinstance(proof, str) and re.fullmatch("[0-9a-f]{64}", proof)
                  and secrets.compare_digest(hashlib.sha256(bytes.fromhex(proof)).hexdigest(), offered[2]),
                  "receipt-required")
            existing = db.execute("SELECT event FROM delivery_completions WHERE request=?", (row["request"],)).fetchone()
            if existing:
                check(current is not None, "registration-unavailable")
                return {"event": existing[0], "state": "completed"}
            check(current is None, "already-registered")
            owner = db.execute("""SELECT v.result FROM vaults v JOIN owners o USING(result)
                WHERE o.subject=? AND o.deployment=? AND v.vault=?""", tuple(ctx[2:5])).fetchone()
            check(owner, "wrong-vault")
            key = public_key(row["signing"]).public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
            event = secrets.token_hex(16)
            db.execute("INSERT INTO paired_devices VALUES(?,?,?,?,?,1)",
                       (actor, key, ctx[9], owner[0], row["request"]))
            db.execute("INSERT INTO delivery_completions VALUES(?,?,?)", (row["request"], event, time.time_ns()))
            name = db.execute("SELECT display_name FROM pairing.requests WHERE id=?", (row["request"],)).fetchone()[0]
            now = utc()
            db.execute("INSERT INTO registry.devices VALUES(?,?,?,?,?,'active')", (actor, name, "瀏覽器", now, now))
            db.execute("""INSERT INTO registry.events(event_id,kind,actor,target,occurred)
                          VALUES(?,'paired',?,?,?)""", (event, row["approver"], actor, now))
            if self.staged_receipt:
                self.directory.mark_order(db,row["approver"],"pair-approval","recipient-registered",row["request"],"registry")
                return {"event":event,"state":"completed","context":ctx,"packet":json.loads(offered[1])}
            return {"event": event, "state": "completed"}


if __name__ == "__main__":
    rt.serve(Delivery, Handler)
