"""Run the SP04-02 single-card acceptance over real loopback HTTPS and SQLite."""
import argparse
import base64
import hashlib
import http.client
import json
import platform
import secrets
import sqlite3
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "core/enrollment/browser-stack-lab"),
                str(ROOT / "clients/shared/vault-envelope-lab")]
from core.server.items.entrypoint import ItemAuthority, ItemHandler, serve_items
from core.server.items.store import ItemStore
from stack import Application, DEPLOYMENT, VAULT
from device_stack import request_json
from enrollment import device_message, digest, encoded
from protocol import b64, issue, jwk, make_proof, new_key, thumbprint
from writer import SUITE, seal


def bootstrap(app, device, vault_key):
    """Use the SP03 Owner form, grant and atomic commit with an encrypted empty catalog."""
    key = jwk(device.public_key())
    thumb = thumbprint(device.public_key())
    challenge = app.dispatch({"op": "begin", "key": key})
    req = challenge["request"]
    proof = issue(device, "enroll-device+jwt", thumb, challenge["portal"],
                  challenge=challenge["challenge"], context=req, display="SP04-02 test device")
    app.dispatch({"op": "approve", "key": key, "proof": proof, "observedKey": thumb,
                  "observedRequest": req["request"]})
    salt = secrets.token_bytes(16)
    password_key = hashlib.scrypt(secrets.token_bytes(32), salt=salt, n=32768, r=8, p=1,
                                  dklen=32, maxmem=67108864)
    owner = app.identity.subject
    context = ["kagishiro-envelope", 1, SUITE, "A", DEPLOYMENT, owner, VAULT, "empty", 1,
               "scrypt", 32768, 8, 1, b64(salt)]
    envelope = {"format": context[0], "version": 1, "suite": SUITE, "candidate": "A", "deployment": DEPLOYMENT,
                "owner": owner, "vault": VAULT, "snapshot": "empty", "vaultGeneration": 1,
                "kdf": {"name": "scrypt", "N": 32768, "r": 8, "p": 1, "salt": b64(salt)},
                "daily": {"owner": seal(context, "daily-vault-key", "owner", 1,
                                        secrets.token_bytes(32), password_key, vault_key)},
                "objects": {kind: seal(context, kind, label, 1, vault_key, salt, b"[]")
                            for kind, label in (("record", "empty-catalog"), ("attachment", "empty-index"))}}
    c = app.dispatch({"op": "challenge", "action": "first-device", "digest": digest(encoded(envelope))})
    message = device_message(app.identity, "first-device", req["request"], c["challenge"], c["payloadDigest"])
    rs = decode_dss_signature(device.sign(message, ec.ECDSA(hashes.SHA256())))
    committed = app.dispatch({"op": "commit", "challenge": c["challenge"], "envelope": envelope,
                              "signature": b64(b"".join(n.to_bytes(32, "big") for n in rs))})
    assert committed["status"] == 200 and app.state()["counts"] == [1, 1, 1, 1]
    return {"owner": owner, "vault": VAULT, "publicDeviceJkt": thumb, "counts": app.state()["counts"],
            "result": committed["body"]["result"]}


class SqlObserver(ItemStore):
    """Independent race observer. The real service still owns every commit and storage decision."""
    def __init__(self, db):
        self.racing = False
        self.condition = threading.Condition()
        self.arrivals = []
        super().__init__(db)

    def connect(self):
        db = super().connect()

        def trace(statement):
            if self.racing and statement == "BEGIN IMMEDIATE":
                with self.condition:
                    self.arrivals.append({"thread": threading.get_ident(), "attemptNs": time.perf_counter_ns()})
                    self.condition.notify_all()
        db.set_trace_callback(trace)
        return db


def snapshot(db, item):
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
        rows = conn.execute("""SELECT version, operation_id, expected_version, ciphertext, sha256
                               FROM item_versions WHERE item_id=? ORDER BY version""", (item,))
        values = []
        for version, op, expected, data, sha in rows:
            assert digest(data) == sha
            values.append({"version": version, "operationId": op, "expectedVersion": expected,
                           "ciphertextSha256": sha, "bytes": len(data)})
        return values


class TestClient:
    def __init__(self, origin, app, device, item, vault_key, logs):
        self.origin, self.app, self.device, self.item = origin, app, device, item
        self.key = AESGCM(vault_key)
        self.history = []
        self.logs = logs
        grant = app.grant()["grant"]
        status, body = request_json(origin, app.gateway.tls.anonymous, "POST", "/token",
                                    {"DPoP": make_proof(device, "POST", origin + "/token")}, {"grant": grant})
        assert status == 200
        self.token = body["access_token"]

    def make_write(self, expected, fields):
        version = (expected or 0) + 1
        nonce = secrets.token_bytes(12)
        aad = encoded([DEPLOYMENT, VAULT, self.item, version])
        raw = nonce + self.key.encrypt(nonce, encoded(fields), aad)
        return {"operationId": str(uuid4()), "expectedVersion": expected,
                "ciphertext": base64.b64encode(raw).decode("ascii")}

    def call(self, label, method, data=None, device=None):
        path = "/items/" + self.item
        run = label + "-" + uuid4().hex[:10]
        headers = {"Authorization": "DPoP " + self.token, "X-Lab-Run": run,
                   "DPoP": make_proof(device or self.device, method, self.origin + path, self.token)}
        before = time.perf_counter_ns()
        try:
            status, result = request_json(self.origin, self.app.gateway.tls.anonymous, method, path, headers, data)
        except http.client.RemoteDisconnected:
            if label != "lose-reply":
                raise
            status, result = 0, {}
        record = {"case": label, "request": run, "method": method, "startNs": before,
                  "finishNs": time.perf_counter_ns(), "status": status, "responseReceived": status != 0,
                  "ciphertextReceived": int("ciphertext" in result),
                  "storage": snapshot(self.app.db, self.item),
                  "decisions": [entry for entry in self.logs if entry["request"] == run]}
        if data is not None:
            record["sent"] = {k: data[k] for k in ("operationId", "expectedVersion")}
            record["sent"]["ciphertextSha256"] = digest(base64.b64decode(data["ciphertext"]))
        record["response"] = {k: v for k, v in result.items() if k != "ciphertext"}
        self.history.append(record)
        return status, result

    def readback(self, label, body, version, expected):
        status, value = self.call(label, "GET")
        assert status == 200 and value["id"] == self.item and value["version"] == version
        assert value["ciphertext"] == body["ciphertext"]
        raw = base64.b64decode(value["ciphertext"])
        assert value["ciphertextSha256"] == digest(raw)
        contents = json.loads(self.key.decrypt(raw[:12], raw[12:], encoded([DEPLOYMENT, VAULT, self.item, version])))
        assert contents == expected
        self.history[-1]["clientComparison"] = {"exactSubmittedBytes": True, "allFourPlaintextFields": True}


def run():
    started = datetime.now(timezone.utc).isoformat()
    events = []
    def observe(request, layer, decision):
        events.append({"request": request, "layer": layer, "decision": decision})
    class LossHandler(ItemHandler):
        def reply(self, status, value):
            if status == 200 and self.headers.get("X-Lab-Run", "").startswith("lose-reply-"):
                observe(self.headers["X-Lab-Run"], "test-transport", "closed-after-commit-before-headers")
                self.close_connection = True
                return
            super().reply(status, value)

    with Application() as app:
        item, device, key = str(uuid4()), new_key(), AESGCM.generate_key(bit_length=256)
        enrollment = bootstrap(app, device, key)
        store = SqlObserver(app.db)
        assert snapshot(app.db, item) == []
        with serve_items(ItemAuthority(app.gateway, VAULT), store, observe, LossHandler) as origin:
            client = TestClient(origin, app, device, item, key, events)
            fields = {"title": "Test " + secrets.token_hex(5), "website": "https://item.fixture.invalid/",
                      "username": secrets.token_hex(8), "password": secrets.token_urlsafe(20)}
            changed = {**fields, "password": secrets.token_urlsafe(20)}
            first = client.make_write(None, fields)
            assert client.call("empty", "GET") == (404, {"error": "item-not-found"})
            status, created = client.call("create", "PUT", first)
            assert status == 200 and created["id"] == item and created["version"] == 1
            client.readback("read-v1", first, 1, fields)
            second = client.make_write(1, changed)
            status, updated = client.call("update", "PUT", second)
            assert status == 200 and updated["id"] == item and updated["version"] == 2
            client.readback("read-v2", second, 2, changed)

            next_fields = {**changed, "title": "Loss " + secrets.token_hex(5)}
            third = client.make_write(2, next_fields)
            assert client.call("lose-reply", "PUT", third) == (0, {})
            committed = snapshot(app.db, item)
            assert len(committed) == 3
            status, recovered = client.call("retry", "PUT", third)
            original = committed[-1]
            assert status == 200 and recovered == {"id": item, "version": original["version"],
                    "operationId": original["operationId"], "ciphertextSha256": original["ciphertextSha256"]}
            assert client.call("repeat-receipt", "PUT", third) == (200, recovered)
            changed_retry = {**third, "ciphertext": second["ciphertext"]}
            assert client.call("altered-retry", "PUT", changed_retry) == (409, {"error": "operation-id-reused"})
            assert snapshot(app.db, item) == committed

            variants = [{**changed, "title": "Race " + str(n) + secrets.token_hex(4)} for n in (1, 2)]
            contenders = [client.make_write(3, f) for f in variants]
            with ThreadPoolExecutor(max_workers=2) as workers, closing(sqlite3.connect(app.db)) as guard:
                guard.execute("BEGIN IMMEDIATE")
                store.racing = True
                jobs = [workers.submit(client.call, f"race-{i}", "PUT", data) for i, data in enumerate(contenders)]
                with store.condition:
                    assert store.condition.wait_for(lambda: len(store.arrivals) == 2, timeout=6)
                release = time.perf_counter_ns()
                guard.commit()
                outcomes = [job.result(timeout=10) for job in jobs]
                store.racing = False
            assert len(set(x["thread"] for x in store.arrivals)) == 2
            assert all(x["attemptNs"] <= release for x in store.arrivals)
            assert sorted(status for status, _ in outcomes) == [200, 409]
            winner = next(i for i, (status, _) in enumerate(outcomes) if status == 200)
            assert outcomes[1-winner][1] == {"error": "version-conflict"}
            client.readback("race-winner", contenders[winner], 4, variants[winner])
            baseline = snapshot(app.db, item)
            assert [r["version"] for r in baseline] == [1, 2, 3, 4]

            denied_write = client.make_write(4, changed)
            app.dispatch({"op": "session", "active": False})
            for method in ("GET", "PUT"):
                assert client.call("expired-" + method, method, denied_write if method == "PUT" else None) == (
                    403, {"error": "expired-session"})
                assert snapshot(app.db, item) == baseline
            app.dispatch({"op": "session", "active": True})
            client.readback("session-restored", contenders[winner], 4, variants[winner])
            other = new_key()
            for method in ("GET", "PUT"):
                assert client.call("unregistered-" + method, method, denied_write if method == "PUT" else None,
                                   other) == (403, {"error": "session-device-binding"})
                assert snapshot(app.db, item) == baseline
            client.readback("device-restored", contenders[winner], 4, variants[winner])
            assert snapshot(app.db, item) == baseline
            assert all(field.encode() not in app.db.read_bytes() for field in (fields["password"], changed["password"]))
            assert all(rec["decisions"] for rec in client.history)
    return {"story": "SP04-02", "startedUTC": started, "finishedUTC": datetime.now(timezone.utc).isoformat(),
            "platform": platform.platform(), "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
            "origin": origin, "enrollment": enrollment, "unregisteredJkt": thumbprint(other.public_key()),
            "item": item, "initialItemVersions": 0, "clientCipher": "AES-256-GCM; AAD = deployment,vault,id,version",
            "race": {"attempts": store.arrivals, "releaseNs": release, "winningOperation": contenders[winner]["operationId"]},
            "cases": sorted(client.history, key=lambda row: row["startNs"]), "finalVersions": baseline,
            "plaintextPasswordMarkersInDb": 0,
            "sourceSha256LF": {str(p.relative_to(ROOT).as_posix()): digest(p.read_bytes().replace(b"\r\n", b"\n")) for p in
                [HERE / "entrypoint.py", HERE / "store.py", HERE / "verify.py", ROOT / "docs/stories/sprint-04/sp04-02.md",
                 ROOT / "core/enrollment/browser-stack-lab/stack.py", ROOT / "core/enrollment/commit-lab/enrollment.py",
                 ROOT / "core/auth/device-proof-lab/protocol.py", ROOT / "clients/shared/vault-envelope-lab/writer.py"]},
            "verdict": {"AC01": "pass", "AC02": "pass", "AC03": "pass"}}


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    target = parser.parse_args().output
    evidence = run()
    with target.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(evidence, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    print(evidence["verdict"], len(evidence["cases"]), "HTTPS observations")
