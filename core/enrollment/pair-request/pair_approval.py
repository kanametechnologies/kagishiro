"""Single-use Owner decisions on durable SP05-01 pending requests."""
import json
import secrets
import sqlite3
import time

from protocol import check, proof_public, thumbprint, verify_proof


def install(db):
    if "display_name" not in {row[1] for row in db.execute("PRAGMA table_info(requests)")}:
        db.execute("ALTER TABLE requests ADD COLUMN display_name TEXT NOT NULL DEFAULT '瀏覽器'")
    db.execute("""CREATE TABLE IF NOT EXISTS pair_decisions(
        request TEXT PRIMARY KEY, decision TEXT NOT NULL CHECK(decision IN ('approve','reject')),
        actor TEXT NOT NULL, approval TEXT UNIQUE, binding TEXT NOT NULL)""")


def attach_directory(app, db):
    if "registry" not in {row[1] for row in db.execute("PRAGMA database_list")}:
        db.execute("ATTACH DATABASE ? AS registry", (str(app.directory.path),))


def active(app, db, actor):
    attach_directory(app, db)
    check(db.execute("SELECT 1 FROM registry.devices WHERE id=? AND state='active'", (actor,)).fetchone(),
          "approver-inactive")


def detail(app, db, request):
    row = db.execute("SELECT * FROM requests WHERE id=?", (request,)).fetchone()
    check(row and row["result"] and row["sms"] and row["email"], "no-pending-request")
    tx = json.loads(row["tx"])
    context = {key: tx[key] for key in ("owner", "deployment", "vault", "purpose")}
    check(all(v == app.scope[k] for k,v in context.items()) and tx["request"] == request, "request-context")
    signing, recipient = (json.loads(row[k]) for k in ("signing","recipient"))
    binding = dict(context, request=request, signing=thumbprint(proof_public(signing)),
                   recipient=thumbprint(proof_public(recipient)))
    decision = db.execute("SELECT * FROM pair_decisions WHERE request=?", (request,)).fetchone()
    if decision:
        check(json.loads(decision["binding"]) == binding, "approval-binding")
    state = row["state"]
    if state == "pending" and decision:
        state = "approved" if decision["decision"] == "approve" else "rejected"
    if state in ("pending","approved") and int(time.time()) + app.clock_shift >= row["expires"]:
        state = "expired"
    if state == "approved":
        attach_directory(app, db)
        if not db.execute("SELECT 1 FROM registry.devices WHERE id=? AND state='active'", (decision["actor"],)).fetchone():
            state = "withdrawn"
    return {"state":state, "binding":binding, "name":row["display_name"],
            "approval":decision["approval"] if state == "approved" else None}, decision, row


def require_approved(app, db, request):
    """Caller holds app.tx_lock and a transaction on app.pairdb using sqlite3.Row."""
    result, decision, row = detail(app, db, request)
    check(result["state"] == "approved", "approval-unavailable")
    return {**result["binding"], "approval":result["approval"], "approver":decision["actor"],
            "signing":json.loads(row["signing"]), "recipient":json.loads(row["recipient"]), "expires":row["expires"]}


def handle(app, op, body, headers, url):
    request = body["request"]
    with sqlite3.connect(app.pairdb) as db:
        db.row_factory = sqlite3.Row
        attach_directory(app, db)
        db.execute("BEGIN IMMEDIATE")
        if op == "approval-status":
            actor = verify_proof(headers.get("DPoP"), "POST", url, None, app.gateway.proof_ids)
            app.check_payload(headers, body)
            result, _, _ = detail(app, db, request)
            check(actor == result["binding"]["signing"], "candidate-binding")
            return result
        verify = app.authority.authorize("POST", url, headers)
        app.check_payload(headers, body)
        actor = verify().thumb
        active(app, db, actor)
        result, prior, _ = detail(app, db, request)
        if op == "review":
            return result
        verify()
        return record_decision(app, db, actor, body, result, prior)


def record_decision(app, db, actor, body, result, prior):
    """Caller holds the registry + pairing transaction and verified the signed intent."""
    request = body["request"]
    action = body["decision"]
    check(action in ("approve", "reject") and body["binding"] == result["binding"], "decision-binding")
    if prior:
        check(prior["actor"] == actor and prior["decision"] == action and
              result["state"] in ("approved", "rejected"), "decision-closed")
        return result
    check(result["state"] == "pending", "decision-closed")
    receipt = secrets.token_hex(16) if action == "approve" else None
    db.execute("INSERT INTO pair_decisions VALUES(?,?,?,?,?)",
               (request, action, actor, receipt, json.dumps(result["binding"], sort_keys=True)))
    app.event(db, request, "owner-approved" if receipt else "owner-rejected")
    return detail(app, db, request)[0]
