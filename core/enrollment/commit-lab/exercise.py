"""Run the isolated SP03-02 SQLite acceptance cases; optionally retain a fresh JSON report."""
import argparse
import hashlib
import json
import os
import platform
import sqlite3
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from datetime import datetime, timezone
from pathlib import Path

import cryptography
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from enrollment import CHALLENGE_TICKS, PURPOSE, Enrollment, Identity, Refusal, device_message, digest
from protocol import new_key, thumbprint


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
VECTOR = ROOT / "docs/reports/sp02-01/run-01/vectors/A-L-daily.json"
VECTOR_SHA = "8db46f7fcfacdde14029609b269111e26bce3ca305627aaa06a4b5937185505d"
DEPLOYMENT, ISSUER, SUBJECT = "deploy-fixture", "https://idp.fixture.invalid", "owner-fixture"
REQUEST = "first-device-request"
VAULT = "vault-fixture"
GRANT_END = 120


def signed_identity(key, subject=SUBJECT):
    ident = Identity(ISSUER, subject, DEPLOYMENT, 90, 190, b"")
    return replace(ident, signature=key.sign(ident.message()))


def observed(fn):
    try:
        return "accepted", fn(), None
    except Refusal as error:
        return str(error), None, error.tick


def normal_read(store, identity, private, vault):
    nonce = store.challenge("vault-read", vault)
    signature = private.sign(device_message(identity, "vault-read", vault, nonce, ""), ec.ECDSA(hashes.SHA256()))
    decision, payload, _ = observed(lambda: store.read(identity, vault, nonce, signature))
    return receipt(decision, payload)


def receipt(decision, payload):
    return {"decision": decision, "deliveries": int(payload is not None),
            "bytes": len(payload) if payload is not None else 0,
            "sha256": digest(payload) if payload is not None else None}


def restart_child(args):
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(args[1]))
    store = Enrollment(args[0], DEPLOYMENT, ISSUER, SUBJECT, public, lambda: 108)
    try:
        nonce = store.challenge("vault-read", VAULT)
        print(json.dumps({"nonce": nonce, "vault": VAULT}), flush=True)
        reply = json.loads(sys.stdin.readline())
        identity = Identity(**{**reply["identity"], "signature": bytes.fromhex(reply["identity"]["signature"])})
        outcome, value, _ = observed(lambda: store.read(identity, VAULT, nonce, bytes.fromhex(reply["proof"])))
        # Present the prior fully signed initialization through the ordinary commit entry.
        again = observed(lambda: store.commit(identity, REQUEST, reply["priorNonce"],
                                              bytes.fromhex(reply["priorProof"]), fixture()))[0]
        print(json.dumps({"pid": os.getpid(), "state": store.audit(), "closed": store.closed(),
                          "submitAgain": again, "read": receipt(outcome, value)}), flush=True)
    finally:
        store.db.close()


def after_restart(db, idp, identity, private, prior_nonce, prior_proof):
    argv = [sys.executable, "-B", str(Path(__file__).resolve()), "--restart-probe", str(db),
            idp.public_key().public_bytes_raw().hex()]
    with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, encoding="utf8") as proc:
        try:
            first = proc.stdout.readline()
            if not first:
                raise RuntimeError("restart worker failed to open database: " + proc.stderr.read())
            header = json.loads(first)
            proof = private.sign(device_message(identity, "vault-read", header["vault"], header["nonce"], ""),
                                 ec.ECDSA(hashes.SHA256()))
            answer = {"identity": {**asdict(identity), "signature": identity.signature.hex()}, "proof": proof.hex(),
                      "priorNonce": prior_nonce, "priorProof": prior_proof.hex()}
            out, err = proc.communicate(json.dumps(answer) + "\n", timeout=15)
            if proc.returncode:
                raise RuntimeError(err)
            return json.loads(out)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def fixture():
    value = VECTOR.read_bytes().replace(b"\r\n", b"\n")
    if digest(value) != VECTOR_SHA:
        raise ValueError("SP02-01 fixture does not match its published digest")
    return value


def wait_until_deadline(path, idp, tick, identity, nonce, proof, envelope):
    # A separate connection performs no initialization. Its held writer lock
    # lets one real client arrive before expiry and enter the transaction after it.
    worker_ready, writer_locked, begin_attempt = (threading.Event() for _ in range(3))
    def attempt():
        store = Enrollment(path, DEPLOYMENT, ISSUER, SUBJECT, idp.public_key(), lambda: tick[0])
        store.db.set_trace_callback(lambda sql: begin_attempt.set() if sql == "BEGIN IMMEDIATE" else None)
        try:
            worker_ready.set()
            if not writer_locked.wait(5):
                raise RuntimeError("writer lock unavailable")
            return observed(lambda: store.commit(identity, REQUEST, nonce, proof, envelope))
        finally:
            store.db.close()

    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(attempt)
        if not worker_ready.wait(5):
            raise RuntimeError("client did not start")
        guard = sqlite3.connect(path, isolation_level=None)
        try:
            guard.execute("BEGIN IMMEDIATE")
            writer_locked.set()
            if not begin_attempt.wait(5):
                raise RuntimeError("client did not reach its write transaction")
            arrival = tick[0]
            tick[0] = GRANT_END
            guard.commit()
        finally:
            guard.close()
        return pending.result(timeout=10), {"arrivedAtTick": arrival, "lockReleasedAtTick": tick[0]}


def trial(base, name, intended, expected):
    path = base / f"{name}.sqlite"
    tick = [100]
    idp, device = Ed25519PrivateKey.generate(), new_key()
    ident = signed_identity(idp, "other-owner" if name == "other-owner" else SUBJECT)
    envelope = fixture()
    store = Enrollment(path, DEPLOYMENT, ISSUER, SUBJECT, idp.public_key(), lambda: tick[0], provision=True)
    try:
        store.authorize(REQUEST, device.public_key(), GRANT_END)
        initial = store.audit()
        if name == "cancelled":
            store.cancel(REQUEST)
        if name == "replaced":
            store.authorize("replacement", device.public_key(), 130, replacing=REQUEST)
        # Challenge freshness has an independent 15-tick window.
        tick[0] = 101 if name == "stale-proof" else min(intended - 1, GRANT_END - 2)
        issued = tick[0]
        nonce = store.challenge(PURPOSE, REQUEST)
        if name == "missing-key-wrap":
            altered = json.loads(envelope)
            altered["daily"] = {}
            envelope = json.dumps(altered).encode()
        signer = new_key() if name == "other-device" else device
        proof = signer.sign(device_message(ident, PURPOSE, REQUEST, nonce, digest(envelope)), ec.ECDSA(hashes.SHA256()))
        tick[0] = intended
        wait = None
        if name == "wait-across-expiry":
            result, wait = wait_until_deadline(path, idp, tick, ident, nonce, proof, envelope)
        else:
            result = observed(lambda: store.commit(ident, REQUEST, nonce, proof, envelope))
        decision, result_id, refused_tick = result
        state = store.audit()
        commit_tick = state["linked"][0]["committed"] if result_id else refused_tick
        result_read = normal_read(store, ident, device, VAULT)
        grant_state = store.db.execute("SELECT state FROM grants WHERE request=?", (REQUEST,)).fetchone()[0]
        out = {"case": name, "initial": initial, "request": REQUEST, "grantIssued": 100, "grantExpires": GRANT_END,
               "ordinaryReadVault": VAULT,
               "challengeIssued": issued, "challengeExpires": issued + CHALLENGE_TICKS,
               "submissionTick": intended, "authorityDecisionTick": commit_tick,
               "approvedPublicKeyJkt": thumbprint(device.public_key()),
               "expected": expected, "decision": decision, "grantState": grant_state, "after": state,
               "ordinaryRead": result_read}
        if wait:
            out["lockObservation"] = wait
        assert initial == {"counts": [0, 0, 0, 0], "linked": []} and decision == expected
        if decision == "accepted":
            assert state["counts"] == [1] * 4 and len(state["linked"]) == 1 and grant_state == "consumed"
            expected_row = {"result": result_id, "request": REQUEST, "issuer": ISSUER, "subject": SUBJECT,
                            "deployment": DEPLOYMENT, "vault": "vault-fixture", "key_version": 1,
                            "publicKeyJkt": out["approvedPublicKeyJkt"], "envelopeSha256": VECTOR_SHA,
                            "committed": intended, "state": "consumed"}
            assert state["linked"][0] == expected_row
            assert result_read == receipt("accepted", envelope)
        else:
            assert state == initial and result_read["deliveries"] == 0 and result_read["bytes"] == 0
            assert grant_state == {"cancelled": "cancelled", "replaced": "replaced"}.get(name, "active")
            assert commit_tick in (None, tick[0])
    finally:
        store.db.close()
    if name == "valid-and-restart":
        restart = after_restart(path, idp, ident, device, nonce, proof)
        assert restart["pid"] != os.getpid() and restart["closed"] and restart["submitAgain"] == "already-initialized"
        assert restart["state"] == state and restart["read"] == result_read
        out["restart"] = restart
    return out


def run():
    cases = [("valid-and-restart", 110, "accepted"), ("one-before", 119, "accepted"),
             ("at-deadline", 120, "grant-expired"), ("after-deadline", 121, "grant-expired"),
             ("cancelled", 110, "grant-cancelled"), ("replaced", 110, "grant-replaced"),
             ("wait-across-expiry", 119, "grant-expired"), ("stale-proof", 116, "device-challenge-expired"),
             ("other-owner", 110, "owner-or-deployment"), ("other-device", 110, "device-proof"),
             ("missing-key-wrap", 110, "missing-or-invalid-key-wrap")]
    started = datetime.now(timezone.utc).isoformat()
    with tempfile.TemporaryDirectory(prefix="sp03-02-", dir=HERE) as directory:
        trials = [trial(Path(directory), *case) for case in cases]
    return {"story": "SP03-02", "startedUTC": started, "finishedUTC": datetime.now(timezone.utc).isoformat(),
            "pid": os.getpid(), "platform": platform.platform(), "python": platform.python_version(),
            "sqlite": sqlite3.sqlite_version, "cryptography": cryptography.__version__, "fixtureSha256": VECTOR_SHA,
            "sourceSha256LF": {p.name: hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
                               for p in sorted(HERE.glob("*.py"))},
            "countOrder": ["boundOwners", "usableVaults", "authorizedFirstDevices", "successfulConsumptions"],
            "trials": trials, "verdict": {"AC01": "pass", "AC02": "pass"}}


if __name__ == "__main__":
    if sys.flags.optimize:
        raise SystemExit("Run without -O to enable acceptance assertions.")
    if sys.argv[1:2] == ["--restart-probe"]:
        restart_child(sys.argv[2:])
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--output", type=Path, help="new file in an existing directory")
        args = parser.parse_args()
        evidence = run()
        if args.output:
            with args.output.open("x", encoding="utf8", newline="\n") as f:
                json.dump(evidence, f, indent=2)
                f.write("\n")
        print(json.dumps({"verdict": evidence["verdict"], "cases": len(evidence["trials"])}))
