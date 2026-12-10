"""Compose the retained Vault, SP05 staged pairing and the installation-only first grant."""
from contextlib import closing
import importlib.util
import re
import secrets
import sqlite3
import sys
import time

sys.path[:0] = ["/inflight", "/delivery", "/pair", "/app/core/enrollment/device-admin"]
from service import Inflight
from delivery import rt
from directory import Directory, Refused
from protocol import Denial, check, proof_public, thumbprint
from core.server.items.store import ApiError

# SP05 and SP06 both ship an entry point named server.py. Load the retained
# entry point by its path; the pairing modules keep their own original imports.
spec = importlib.util.spec_from_file_location("retained_vault", "/persistent/server.py")
retained = importlib.util.module_from_spec(spec)
sys.path[:0] = ["/persistent", "/chrome-binding"]
spec.loader.exec_module(retained)
from handler import BindingRoute


class Application(retained.Application, Inflight):
    def __enter__(self):
        super().__enter__()
        self.scope.update(contactGeneration=1, targetDeployment=self.conf["deployment"], snapshot="")
        self.first_ticket = None
        return self

    def admin(self, op, body):
        if op == "device-pair-trust":
            return {"scope": self.scope, "public": self.opaque("public")}
        if op != "first-authorize":
            return super().admin(op, body)
        check(not self.state()["linked"], "already-enrolled")
        binding = self.admin("binding", {})
        check(body["installationIdentity"] == {key:binding[key] for key in
              ("installation","deployment","caSha256","vault","source")}, "installation-changed")
        signer = thumbprint(proof_public(body["key"]))
        check(signer == body["fingerprint"] and body["owner"] == self.gateway.owner,
              "owner-or-fingerprint-mismatch")
        # The installer must authenticate this Owner with fresh local factors.
        result = self.login_code({**body["codes"], "device": signer})
        check(result["owner"] == body["owner"], "owner-mismatch")
        self.first_ticket = {"until": time.monotonic() + 90, "signer": signer, "start": None}
        return {"grant": result["connectionCode"], "owner": result["owner"], "fingerprint": signer}

    def first(self, step, code, body):
        t = self.first_ticket
        check(t and not self.state()["linked"] and time.monotonic() < t["until"]
              and self.connection_code and secrets.compare_digest(code, self.connection_code), "first-grant-refused")
        if step == "start":
            check(thumbprint(proof_public(body["key"])) == t["signer"], "wrong-device")
            if t["start"] is None:
                t["start"] = retained.trial.Trial.connect(self, "/connect/start", code, body)
            return t["start"]
        check(t["start"] and step in ("approve", "finish"), "first-step")
        if step == "approve":
            # Reuse the approved intent after interruption, but issue a fresh
            # short device challenge. The original grant deadline never moves.
            if "approval" in t:
                check((body["request"], body["digest"], body["proof"]) == t["intent"], "different-approval")
                t["approval"] = self.dispatch({"op":"challenge","action":"first-device","digest":body["digest"]})
                return t["approval"]
            result = retained.trial.Trial.connect(self, "/connect/approve", code, body)
            t.update(approval=result, intent=(body["request"], body["digest"], body["proof"]))
            return result
        check("approval" in t, "missing-approval")
        check(body["envelope"]["vault"] == rt.stack.VAULT, "wrong-vault")
        result = retained.trial.Trial.connect(self, "/connect/finish", code, body)
        self.first_ticket = self.connection_code = None
        self.record_first_device()
        return result


class Handler(BindingRoute, retained.Handler):
    def dispatch(self):
        if self.server.control:
            return super().dispatch()
        if self.path.startswith(("/bootstrap/", "/connect/")):
            return self.send(403, {"error": "installer-grant-required"})
        if not self.path.startswith(("/first/", "/pair/")):
            return super().dispatch()
        app = self.server.app
        try:
            with app.tx_lock:
                check(not (rt.DATA / "recovery-read-only").exists(), "read-only")
                check(self.command == "POST" and app.gateway.admit("127.0.0.1"), "admission")
                check(self.headers.get_content_type() == "application/json", "content-type")
                origin = self.headers.get("Origin", "")
                check(origin == rt.ORIGIN or re.fullmatch(r"chrome-extension://[a-p]{32}", origin), "origin")
                body = self.payload()
                if self.path.startswith("/first/"):
                    result = app.first(self.path[7:], self.headers.get("Authorization", "").removeprefix("Connect "), body)
                else:
                    op = self.path[6:]
                    if op in ("install", "register", "list"):
                        actor = app.authority.authorize("POST", rt.ORIGIN+self.path, self.headers)().thumb
                        with closing(app.directory.connect()) as db:
                            Directory.check_live(db, actor)
                        if op != "list":
                            check(actor == app.state()["linked"][0]["publicKeyJkt"], "first-device-required")
                        app.check_payload(self.headers, body)
                        if op != "list":
                            return self.send(200, {"value": app.opaque(op, registration=body["registration"])})
                        # The existing list procedure consumes the proof itself. List only through review by ID.
                        return self.send(200, self.pending_requests(app))
                    result = app.pairing(op, body, self.headers)
                    if op == "delivery-claim":
                        with app.directory.guard(result["context"][8], "pair-approval") as guard:
                            self.send(200, result)
                            self.wfile.flush()
                            guard.mark("key-packet-sent", body["request"])
                            return
                return self.send(200, result)
        except (ApiError, Denial, rt.Refusal, Refused, ValueError, KeyError, TypeError, OSError, sqlite3.Error):
            return self.send(403, {"error": "device-operation-refused"})

    @staticmethod
    def pending_requests(app):
        with closing(sqlite3.connect(app.pairdb)) as db:
            rows = db.execute("SELECT id,display_name FROM requests WHERE state='pending' AND expires>? "
                              "AND id NOT IN (SELECT request FROM pair_decisions)", (int(time.time()),))
            return {"pending": [{"request": row[0], "name": row[1]} for row in rows]}

    do_GET = do_POST = do_PUT = dispatch


if __name__ == "__main__":
    with retained.fence.lease():
        retained.fence.check_source()
        rt.serve(Application, Handler)
