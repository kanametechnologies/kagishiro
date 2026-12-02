"""SP03-03 interruption acceptance. Only the disposable service child exits abruptly."""
import multiprocessing
import os
import sys
from contextlib import closing, contextmanager
from dataclasses import replace
from importlib import import_module
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

COMMIT_LAB = Path(__file__).resolve().parents[1] / "commit-lab"
sys.path[:0] = [str(COMMIT_LAB), str(COMMIT_LAB.parent)]
from enrollment import PURPOSE, RESULT_PURPOSE, RESULT_RETENTION_TICKS, Enrollment, Refusal, device_message, result_binding
from protocol import new_key, thumbprint


baseline = import_module("commit-lab.exercise")
DEPLOYMENT, ISSUER, SUBJECT = baseline.DEPLOYMENT, baseline.ISSUER, baseline.SUBJECT
REQUEST, VAULT, GRANT_END, VECTOR_SHA = baseline.REQUEST, baseline.VAULT, baseline.GRANT_END, baseline.VECTOR_SHA
fixture, signed_identity = baseline.fixture, baseline.signed_identity
TIMEOUT = 15
COMMIT_TICK = 110
EXIT_BEFORE, EXIT_AFTER = 41, 42


def open_store(path, issuer, clock, *, provision=False):
    return Enrollment(path, DEPLOYMENT, ISSUER, SUBJECT, issuer, clock, provision=provision)


def serve(path, issuer_bytes, channel, witness):
    """Client commands and privileged test observation travel on separate pipes."""
    now = 100
    issuer = Ed25519PublicKey.from_public_bytes(issuer_bytes)
    store = open_store(path, issuer, lambda: now)
    try:
        channel.send({"ready": os.getpid()})
        while True:
            op, now, args = channel.recv()
            if op == "stop":
                break
            if op == "challenge":
                channel.send(store.challenge(*args))
                continue
            if op == "crash-before":
                def stop_at_commit(sql):
                    if sql == "COMMIT":
                        # SQLite's trace callback runs before COMMIT executes. Here
                        # only this connection sees the four provisional records.
                        store.db.set_trace_callback(None)
                        witness.send({"boundary": "before-sqlite-commit", "inTransaction": store.db.in_transaction,
                                      "provisionalCounts": store.audit()["counts"]})
                        os._exit(EXIT_BEFORE)
                store.db.set_trace_callback(stop_at_commit)
            try:
                if op in ("commit", "crash-before", "crash-after"):
                    value = store.commit(*args, fixture())
                elif op == "lookup":
                    value = store.lookup(*args)
                else:
                    raise ValueError("unknown test operation")
            except Refusal as error:
                channel.send({"decision": str(error), "received": 0})
                continue
            if op == "crash-after":
                witness.send({"boundary": "after-sqlite-commit-before-reply", "inTransaction": store.db.in_transaction})
                os._exit(EXIT_AFTER)
            channel.send({"decision": "accepted", "received": 1, "value": value})
    finally:
        store.db.close()
        channel.close()
        witness.close()


def receive(pipe):
    if not pipe.poll(TIMEOUT):
        raise TimeoutError("service child did not reach the expected step")
    return pipe.recv()


@contextmanager
def worker(path, issuer):
    ctx = multiprocessing.get_context("spawn")
    client, service = ctx.Pipe()
    monitor, witness = ctx.Pipe(duplex=False)
    process = ctx.Process(target=serve, args=(path, issuer.public_bytes_raw(), service, witness))
    with client, monitor, closing(process):
        try:
            process.start()
        finally:
            service.close()
            witness.close()
        try:
            assert receive(client) == {"ready": process.pid}
            yield process, client, monitor
            if process.is_alive():
                client.send(("stop", 0, ()))
                process.join(TIMEOUT)
                if process.exitcode != 0:
                    raise RuntimeError("restarted service did not shut down cleanly")
        finally:
            if process.is_alive():
                process.kill()
            process.join(TIMEOUT)


def rpc(channel, op, tick, args):
    channel.send((op, tick, args))
    return receive(channel)


def signed_call(channel, owner, device, purpose, tick, request=REQUEST, envelope_sha=VECTOR_SHA):
    nonce = rpc(channel, "challenge", tick, (purpose, request))
    binding = result_binding(owner, envelope_sha) if purpose == RESULT_PURPOSE else envelope_sha
    message = device_message(owner, purpose, request, nonce, binding)
    proof = (owner, request, nonce, device.sign(message, ec.ECDSA(hashes.SHA256())))
    return (*proof, envelope_sha) if purpose == RESULT_PURPOSE else proof


def observe(path, issuer):
    store = open_store(path, issuer, lambda: COMMIT_TICK)
    with closing(store.db):
        state = store.audit()
        state["grantState"] = store.db.execute("SELECT state FROM grants WHERE request=?", (REQUEST,)).fetchone()[0]
        return state


def interrupt(path, issuer, owner, device, op):
    with worker(path, issuer) as (process, client, monitor):
        args = signed_call(client, owner, device, PURPOSE, COMMIT_TICK)
        client.send((op, COMMIT_TICK, args))
        phase = receive(monitor)
        # EOF on the client connection is independent of the privileged witness.
        try:
            receive(client)
        except EOFError:
            pass
        else:
            raise AssertionError("interrupted client received a service response")
        process.join(TIMEOUT)
        if op == "crash-before":
            assert phase == {"boundary": "before-sqlite-commit", "inTransaction": True, "provisionalCounts": [1]*4}
            assert process.exitcode == EXIT_BEFORE
        else:
            assert phase == {"boundary": "after-sqlite-commit-before-reply", "inTransaction": False}
            assert process.exitcode == EXIT_AFTER
        return {"pid": process.pid, "exitCode": process.exitcode, "clientReplies": 0, **phase}


def exercise_case(base, before):
    name = "interrupted-before-commit" if before else "lost-reply-after-commit"
    path = base / (name + ".sqlite")
    authority, device = Ed25519PrivateKey.generate(), new_key()
    issuer, owner = authority.public_key(), signed_identity(authority)
    seed = open_store(path, issuer, lambda: 100, provision=True)
    with closing(seed.db):
        seed.authorize(REQUEST, device.public_key(), GRANT_END)
        initial = seed.audit()
        assert initial == {"counts": [0]*4, "linked": []}
    crash = interrupt(path, issuer, owner, device, "crash-before" if before else "crash-after")
    restarted_state = observe(path, issuer)
    out = {"case": name, "initial": initial, "interruption": crash, "afterCrash": restarted_state,
           "originalGrantEnd": GRANT_END, "request": REQUEST, "approvedKeyJkt": thumbprint(device.public_key())}
    denied = {"decision": "result-unavailable", "received": 0}
    with worker(path, issuer) as (process, client, _):
        assert process.pid != crash["pid"]
        out["restartedPid"] = process.pid
        def query(tick, identity=owner, **scope):
            args = signed_call(client, identity, device, RESULT_PURPOSE, tick, **scope)
            return rpc(client, "lookup", tick, args)

        if before:
            assert restarted_state == {**initial, "grantState": "active"}
            out["lookupBeforeRetry"] = query(111)
            assert out["lookupBeforeRetry"] == denied
            args = signed_call(client, owner, device, PURPOSE, 111)
            out["retry"] = rpc(client, "commit", 111, args)
            assert out["retry"]["decision"] == "accepted" and out["retry"]["received"] == 1
            repeat_args = signed_call(client, owner, device, PURPOSE, 112)
            out["repeat"] = rpc(client, "commit", 112, repeat_args)
            assert out["repeat"] == {"decision": "already-initialized", "received": 0}
            committed = observe(path, issuer)
        else:
            committed = restarted_state
        assert committed["counts"] == [1]*4 and committed["grantState"] == "consumed"
        row, = committed["linked"]
        assert (row["request"], row["publicKeyJkt"], row["envelopeSha256"], row["key_version"]) == (
            REQUEST, out["approvedKeyJkt"], VECTOR_SHA, 1)
        assert row["committed"] == (111 if before else COMMIT_TICK)
        if before:
            assert row["result"] == out["retry"]["value"]
        expected = {"decision": "accepted", "received": 1,
                    "value": {"result": row["result"], "vault": VAULT, "key_version": row["key_version"]}}
        first_tick = 113
        original_proof = signed_call(client, owner, device, RESULT_PURPOSE, first_tick)
        out["firstLookup"] = rpc(client, "lookup", first_tick, original_proof)
        out["usedProofLookup"] = rpc(client, "lookup", first_tick, original_proof)
        assert out["firstLookup"] == expected and out["usedProofLookup"] == denied
        if not before:
            different_session = replace(owner, issued=101, signature=b"")
            different_session = replace(different_session, signature=authority.sign(different_session.message()))
            prior = signed_call(client, owner, device, RESULT_PURPOSE, 114)
            controls = {
                "sessionBinding": rpc(client, "lookup", 114, (different_session, *prior[1:])),
                "missingSession": rpc(client, "lookup", 114, (None, *prior[1:])),
                "missingProof": rpc(client, "lookup", 114, (*prior[:3], None, prior[4])),
                "otherOwner": query(114, signed_identity(authority, "other-owner")),
                "otherEnvelope": query(114, envelope_sha="0"*64),
                "unknownRequest": query(114, request="unknown-clean-fixture"),
            }
            assert all(reply == denied for reply in controls.values())
            out["scopeControls"] = controls
            out["freshRenewedSession"] = query(114, different_session)
            assert out["freshRenewedSession"] == expected
        closed = row["committed"] + RESULT_RETENTION_TICKS
        assert GRANT_END < closed < owner.expires
        expired = replace(owner, expires=GRANT_END, signature=b"")
        expired = replace(expired, signature=authority.sign(expired.message()))
        out["expiredOwnerLookup"] = query(GRANT_END, expired)
        out["afterGrantExpiryLookup"] = query(GRANT_END + 1)
        out["lastRetainedLookup"] = query(closed - 1)
        out["retentionCutoffLookup"] = query(closed)
        assert out["expiredOwnerLookup"] == out["retentionCutoffLookup"] == denied
        assert out["afterGrantExpiryLookup"] == out["lastRetainedLookup"] == expected
        out["queryTicks"] = {"first": first_tick, "usedProof": first_tick, "expiredOwner": GRANT_END,
                             "afterGrantExpiry": GRANT_END + 1, "lastRetained": closed - 1, "cutoff": closed}
    out["final"] = observe(path, issuer)
    assert out["final"] == committed
    return out


def run_interruptions(base: Path) -> list[dict]:
    return [exercise_case(base, before) for before in (True, False)]
