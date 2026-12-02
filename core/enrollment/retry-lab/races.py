"""Local acceptance exercise for concurrent first-device commits (SP03-03 AC01)."""
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass
from importlib import import_module
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

COMMIT_LAB = Path(__file__).resolve().parents[1] / "commit-lab"
sys.path[:0] = [str(COMMIT_LAB), str(COMMIT_LAB.parent)]
from enrollment import Enrollment, PURPOSE, RESULT_PURPOSE, device_message, digest, result_binding
from protocol import new_key, thumbprint

fixtures = import_module("commit-lab.exercise")

@dataclass(frozen=True)
class Submission:
    device: str
    request: str
    nonce: str
    signature: bytes


def prepare(store, identity, device, key, envelope):
    request = "first-device-" + device
    store.authorize(request, key.public_key(), fixtures.GRANT_END)
    nonce = store.challenge(PURPOSE, request)
    message = device_message(identity, PURPOSE, request, nonce, digest(envelope))
    return Submission(device, request, nonce, key.sign(message, ec.ECDSA(hashes.SHA256())))


def send(store, identity, submission, envelope):
    decision, result, _ = fixtures.observed(lambda: store.commit(
        identity, submission.request, submission.nonce, submission.signature, envelope))
    return {"device": submission.device, "request": submission.request, "decision": decision, "result": result}


def lookup(store, identity, request, signer, envelope_hash):
    nonce = store.challenge(RESULT_PURPOSE, request)
    binding = result_binding(identity, envelope_hash)
    proof = signer.sign(device_message(identity, RESULT_PURPOSE, request, nonce, binding), ec.ECDSA(hashes.SHA256()))
    decision, result, _ = fixtures.observed(lambda: store.lookup(identity, request, nonce, proof, envelope_hash))
    return {"request": request, "decision": decision, "deliveries": int(result is not None), "result": result}


def overlap(path, public_issuer, identity, submissions, first, envelope):
    """Gate actual BEGIN attempts; admit the other writer while the first owns the lock."""
    second = next(label for label in submissions if label != first)
    reached = {label: threading.Event() for label in submissions}
    release = {label: threading.Event() for label in submissions}
    first_locked, second_entering_sqlite = threading.Event(), threading.Event()
    finish_first = threading.Event()
    timeline, timed_out = [], []
    log_lock = threading.Lock()

    def mark(label, event):
        with log_lock:
            timeline.append({"seq": len(timeline) + 1, "operation": label, "event": event})

    def wait_gate(event, label):
        # sqlite3 suppresses exceptions raised by trace callbacks. Fail in the coordinator.
        if not event.wait(15):
            timed_out.append(label)

    def worker(label):
        store = Enrollment(path, fixtures.DEPLOYMENT, fixtures.ISSUER, fixtures.SUBJECT, public_issuer, lambda: 110)

        def trace(sql):
            if sql == "BEGIN IMMEDIATE":
                mark(label, "begin-attempt")
                reached[label].set()
                wait_gate(release[label], label + ":admission")
                mark(label, "begin-released")
                if label == second:
                    second_entering_sqlite.set()
            elif sql == "SELECT 1 FROM owners WHERE singleton=1":
                # The trace for this first read is only reached after BEGIN IMMEDIATE succeeded.
                mark(label, "writer-lock-acquired")
                if label == first:
                    first_locked.set()
                    wait_gate(finish_first, label + ":finish")
            elif sql in ("COMMIT", "ROLLBACK"):
                mark(label, sql.lower())

        with closing(store.db):
            store.db.set_trace_callback(trace)
            result = send(store, identity, submissions[label], envelope)
            mark(label, "reply")
            return result

    with ThreadPoolExecutor(max_workers=2) as pool:
        tasks = {label: pool.submit(worker, label) for label in submissions}
        try:
            for label, event in reached.items():
                if not event.wait(10):
                    raise RuntimeError(f"{label} did not reach BEGIN")
            release[first].set()
            if not first_locked.wait(10):
                raise RuntimeError("first writer did not acquire the lock")
            release[second].set()
            if not second_entering_sqlite.wait(10):
                raise RuntimeError("second writer did not reach lock admission")
        finally:
            finish_first.set()
            for event in release.values():
                event.set()
        replies = {label: task.result(timeout=10) for label, task in tasks.items()}
    assert not timed_out, timed_out
    position = {(row["operation"], row["event"]): row["seq"] for row in timeline}
    assert max(position[label, "begin-attempt"] for label in submissions) < position[first, "writer-lock-acquired"]
    assert position[first, "writer-lock-acquired"] < position[second, "begin-released"] < position[first, "commit"]
    assert position[first, "commit"] < position[second, "writer-lock-acquired"] < position[second, "rollback"]
    return replies, timeline


def trial(base, case, issuer, identity, keys, mode, first):
    path = base / (case + ".sqlite")
    envelope = fixtures.fixture()
    envelope_hash = digest(envelope)
    store = Enrollment(path, fixtures.DEPLOYMENT, fixtures.ISSUER, fixtures.SUBJECT, issuer, lambda: 110, provision=True)
    with closing(store.db):
        devices = [first] if mode == "control" else (["alpha"] if mode == "duplicate" else list(keys))
        prepared = {d: prepare(store, identity, d, keys[d], envelope) for d in devices}
        initial = store.audit()
        assert initial == {"counts": [0, 0, 0, 0], "linked": []}
        identical = mode == "duplicate"
        if identical:
            submissions = dict.fromkeys(("copy-1", "copy-2"), prepared["alpha"])
        else:
            submissions = prepared
        if mode == "control":
            replies = {first: send(store, identity, submissions[first], envelope)}
            timeline = []
        else:
            replies, timeline = overlap(path, issuer, identity, submissions, first, envelope)
        assert [label for label, reply in replies.items() if reply["decision"] == "accepted"] == [first]
        for label, reply in replies.items():
            if label != first:
                assert reply["decision"] == "already-initialized" and reply["result"] is None

        winner = submissions[first]
        state = store.audit()
        assert state["counts"] == [1, 1, 1, 1] and len(state["linked"]) == 1
        row = state["linked"][0]
        assert row["result"] == replies[first]["result"] and row["request"] == winner.request
        assert row["publicKeyJkt"] == thumbprint(keys[winner.device].public_key())
        assert row["key_version"] == 1 and row["envelopeSha256"] == envelope_hash and row["state"] == "consumed"
        expected_result = {"result": row["result"], "vault": fixtures.VAULT, "key_version": row["key_version"]}
        queries = {"winner": lookup(store, identity, winner.request, keys[winner.device], envelope_hash)}
        reads = {"winner": fixtures.normal_read(store, identity, keys[winner.device], fixtures.VAULT)}
        assert queries["winner"]["result"] == expected_result and queries["winner"]["deliveries"] == 1
        assert reads["winner"] == {"decision": "accepted", "deliveries": 1, "bytes": len(envelope), "sha256": envelope_hash}
        if mode == "different-devices":
            other = next(s for s in submissions.values() if s.device != winner.device)
            for label, request in (("loserOwnRequest", other.request), ("loserWinnerRequest", winner.request)):
                queries[label] = lookup(store, identity, request, keys[other.device], envelope_hash)
                assert queries[label] == {"request": request, "decision": "result-unavailable", "deliveries": 0, "result": None}
            reads["loser"] = fixtures.normal_read(store, identity, keys[other.device], fixtures.VAULT)
            assert reads["loser"]["decision"] != "accepted" and reads["loser"]["deliveries"] == reads["loser"]["bytes"] == 0
        assert store.audit() == state
        return {"case": case, "mode": mode, "first": first, "initial": initial, "after": state,
                "sameSignedSubmission": identical, "submissions": replies, "winner": winner.device,
                "deviceFingerprints": {d: thumbprint(keys[d].public_key()) for d in devices},
                "resultLookup": queries, "ordinaryRead": reads, "timeline": timeline}


def run_races(base: Path) -> list[dict]:
    if not __debug__:
        raise RuntimeError("run without -O to enable acceptance assertions")
    issuer = Ed25519PrivateKey.generate()
    identity = fixtures.signed_identity(issuer)
    keys = {device: new_key() for device in ("alpha", "bravo")}
    cases = (("solo-alpha", "control", "alpha"), ("solo-bravo", "control", "bravo"),
             ("same-request-copy-1-first", "duplicate", "copy-1"), ("same-request-copy-2-first", "duplicate", "copy-2"),
             ("two-devices-alpha-first", "different-devices", "alpha"), ("two-devices-bravo-first", "different-devices", "bravo"))
    return [trial(base, name, issuer.public_key(), identity, keys, mode, first) for name, mode, first in cases]
