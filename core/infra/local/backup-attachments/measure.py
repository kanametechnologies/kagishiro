"""Exercise true local source/destination I/O; emit redacted timing and fixed-version comparisons."""
import base64
import hashlib
import io
import json
import os
import socket
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from api import VERSION, request, scope, sha, verify_receipt, wire
from attachment_format import BLOCK, attachment_aad, derive, encrypt_file
from local_rpc import Connection, rpc


SOURCE = "/ingest/api.sock"
READER = "/inspection/api.sock"
DEST = "/role/api.sock"
DB = "file:/primary/primary.sqlite?mode=ro"
SCRATCH = Path("/scratch")
NOW = time.monotonic_ns
MIB = 1024 ** 2


def sealed(key, data, aad):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, aad)


def b64(data):
    return base64.b64encode(data).decode("ascii")


def send_object(endpoint, ref, stream, send_length=None, digest=None):
    length = ref["size"]
    limit = length if send_length is None else send_length
    sent = 0
    conn = Connection(endpoint)
    try:
        conn.putrequest("PUT", "/objects/" + (digest or ref["sha256"]))
        conn.putheader("Content-Length", str(length))
        if endpoint == DEST:
            conn.putheader("Authorization", "Bearer " + Path("/role/token").read_text())
        conn.endheaders()
        while sent < limit:
            block = stream.read(min(BLOCK, limit - sent))
            if not block:
                raise ValueError("unexpected-fixture-eof")
            conn.send(block)
            sent += len(block)
        if sent < length:
            conn.sock.shutdown(socket.SHUT_WR)
        reply = conn.getresponse()
        return dict(status=reply.status, sentBodyBytes=sent, reply=json.loads(reply.read()))
    finally:
        conn.close()


def source_state(item):
    with closing(sqlite3.connect(DB, uri=True)) as db:
        return {table: db.execute(f"SELECT count(*) FROM {table} WHERE vault_result=? AND item_id=?",
                                  (scope()["vault"], item)).fetchone()[0]
                for table in ("item_versions", "item_backup_events", "attachment_version_materials")}


def stored_row(item, version):
    with closing(sqlite3.connect(DB, uri=True)) as db:
        return db.execute("""SELECT e.seq,e.source_id,e.operation_id,v.ciphertext,a.keywrap,a.refs_json
            FROM item_backup_feed e JOIN item_versions v USING (vault_result,item_id,version)
            JOIN attachment_version_materials a USING (vault_result,item_id,version)
            WHERE e.vault_result=? AND e.item_id=? AND e.version=?""",
                          (scope()["vault"], item, version)).fetchone()


def make_file(length, item, version, key):
    plain, cipher = SCRATCH / "selected", SCRATCH / "encrypted"
    fingerprint = hashlib.sha256()
    with plain.open("wb") as stream:
        remaining = length
        while remaining:
            data = os.urandom(min(BLOCK, remaining))
            stream.write(data)
            fingerprint.update(data)
            remaining -= len(data)
    expected = dict(filename="same-name.bin", bytes=length, sha256=fingerprint.hexdigest())
    aad = attachment_aad(scope()["source"], scope()["vault"], item, version, "file")
    with plain.open("rb") as original, cipher.open("wb") as output:
        size, digest = encrypt_file(original, output, derive(key), aad)
    plain.unlink()
    ref = dict(kind="attachment", name="file", revision=version, size=size, sha256=digest)
    return {**expected, "ref": ref}


def ref_for(kind, name, revision, data):
    return dict(kind=kind, name=name, revision=revision, size=len(data), sha256=sha(data))


class Matrix:
    def __init__(self):
        self.key = os.urandom(32)
        self.unlock = os.urandom(32)
        self.wrap = sealed(self.unlock, self.key, wire(scope()))
        self.previous = {}
        self.oracle = {}
        self.rows = []
        self.failures = []
        self.rereads = []

    def check_reader(self, seq, item, version):
        return rpc(READER, "/inspect", dict(seq=seq, item=item, version=version, testUnlock=b64(self.unlock)))

    def sample(self, item, version, length, fault=None):
        start = NOW()
        chosen = [] if length is None else [make_file(length, item, version, self.key)]
        self.oracle[item, version] = chosen
        refs = [desc["ref"] for desc in chosen]
        locked = sealed(derive(self.key, b"kagishiro-test-item-v1"), wire({"attachments": chosen}),
                        wire({**scope(), "item": item, "version": version}))
        operation = os.urandom(16).hex()
        payload = dict(item=item, keywrap=b64(self.wrap), attachments=refs,
                       mutation=dict(ciphertext=b64(locked), expectedVersion=(version - 1 or None),
                                     operationId=operation))
        preupload = NOW()
        preupload_bytes = 0
        uncompleted = []
        if fault == "source-interruption":
            ref = refs[0]
            before = source_state(item)
            with (SCRATCH / "encrypted").open("rb") as data:
                dropped = send_object(SOURCE, ref, data, ref["size"] // 2)
            preupload_bytes += dropped["sentBodyBytes"]
            rejected, reason = rpc(SOURCE, "/commit", payload)
            after = source_state(item)
            assert before == after and rejected == 409 and reason["error"] == "source-material-incomplete"
            assert dropped["status"] == 400 and dropped["reply"]["received"] == dropped["sentBodyBytes"]
            active = dict(scenario=fault, item=item, version=version, operation=operation,
                          selectedNs=start, preuploadStartNs=preupload, observedNs=NOW(),
                          status="incomplete", commitBoundaryNs=None, destinationReadyNs=None,
                          body=dropped, commitAttemptHttp=rejected, commitAttemptBodyBytes=len(wire(payload)),
                          sourceRowsBefore=before, sourceRowsAfter=after)
            self.failures.append(active)
            uncompleted.append(active["scenario"])
        for ref in refs:
            with (SCRATCH / "encrypted").open("rb") as data:
                uploaded = send_object(SOURCE, ref, data)
            assert uploaded["status"] == 200 and uploaded["reply"]["received"] == ref["size"]
            preupload_bytes += uploaded["sentBodyBytes"]
            (SCRATCH / "encrypted").unlink()
        commit_attempt = NOW()
        status, result = rpc(SOURCE, "/commit", payload)
        commit_returned = NOW()
        assert status == 200 and result["receipt"]["version"] == version
        assert commit_attempt <= result["commitBoundaryNs"][0] <= result["commitBoundaryNs"][1] <= commit_returned
        counts = source_state(item)
        status, replay = rpc(SOURCE, "/commit", payload)
        assert status == 200 and replay["receipt"] == result["receipt"] and source_state(item) == counts
        assert replay["replay"] and not result["replay"] and replay["commitBoundaryNs"] == result["commitBoundaryNs"]
        assert replay["commitBootId"] == result["commitBootId"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        assert set(counts.values()) == {version}
        seq, source, op, item_bytes, keywrap, references = stored_row(item, version)
        assert source == scope()["source"] and references == wire(refs) and op == operation
        metadata = [(ref_for("item", item, version, item_bytes), item_bytes),
                    (ref_for("keywrap", "owner-slot", 1, keywrap), keywrap)]
        manifest = dict(schema=VERSION, **scope(), seq=seq, item=item, version=version, operation=operation,
                        previous=self.previous.get(item), objects=[r for r, _ in metadata] + refs)
        archive_bytes = 0
        for ref, blob in metadata:
            sent = send_object(DEST, ref, io.BytesIO(blob))
            assert sent["status"] == 200
            archive_bytes += sent["sentBodyBytes"]
        if fault == "wrong-reference":
            # Even a correctly signed backup can disagree with the authenticated item attachment map.
            original_ref = self.oracle[item, 1][0]["ref"]
            bad_ref = {**original_ref, "revision": version}
            assert bad_ref["sha256"] != refs[0]["sha256"] and original_ref["revision"] < version
            manifest["objects"][-1] = bad_ref
        for ref in refs:
            obj = Path("/primary/objects") / ref["sha256"]
            if fault == "destination-last-chunk":
                with obj.open("rb") as data:
                    partial = send_object(DEST, ref, data, ref["size"] - BLOCK)
                archive_bytes += partial["sentBodyBytes"]
                assert partial["status"] == 400
                fail_status, raw = request("PUT", "/versions/" + str(seq), wire(manifest))
                hidden_status, hidden = self.check_reader(seq, item, version)
                assert fail_status == 409 and json.loads(raw)["error"] == "materials-incomplete"
                assert hidden_status == 409 and not hidden["complete"] and not hidden["files"]
                self.failures.append(dict(scenario=fault, item=item, version=version, operation=operation,
                    selectedNs=start, preuploadStartNs=preupload, commitBoundaryNs=result["commitBoundaryNs"],
                    destinationReadyNs=None, observedNs=NOW(), status="incomplete", body=partial,
                    publishStatus=fail_status, rejectedManifestBodyBytes=len(wire(manifest)), reader=hidden))
                # Supply the entire object with one altered byte under the claimed digest.
                with obj.open("rb") as data:
                    changed = bytearray(data.read())
                changed[-1] ^= 1
                corrupt = send_object(DEST, ref, io.BytesIO(changed))
                archive_bytes += corrupt["sentBodyBytes"]
                assert corrupt["status"] == 422 and corrupt["reply"]["error"] == "object-digest"
                st, hidden = self.check_reader(seq, item, version)
                assert st == 409 and not hidden["complete"] and not hidden["files"]
                self.failures.append(dict(scenario="wrong-digest", item=item, version=version,
                    operation=operation, selectedNs=start, preuploadStartNs=preupload,
                    commitBoundaryNs=result["commitBoundaryNs"], destinationReadyNs=None, observedNs=NOW(),
                    status="incomplete", body=corrupt, reader=hidden))
                uncompleted.extend([fault, "wrong-digest"])
            with obj.open("rb") as data:
                sent = send_object(DEST, ref, data)
            assert sent["status"] == 200
            archive_bytes += sent["sentBodyBytes"]
        publish_start = NOW()
        status, raw = request("PUT", "/versions/" + str(seq), wire(manifest))
        publish_ack = NOW()
        assert status == 201
        receipt = verify_receipt(raw)
        self.previous[item] = receipt["sha256"]
        status, actual = self.check_reader(seq, item, version)
        verified = NOW()
        if fault == "wrong-reference":
            assert status == 409 and actual == dict(error="item-attachment-binding", files=[], complete=False)
            self.failures.append(dict(scenario=fault, status="incomplete", seq=seq, item=item, version=version,
                operation=operation, selectedNs=start, preuploadStartNs=preupload,
                commitBoundaryNs=result["commitBoundaryNs"], destinationReadyNs=None, observedNs=verified,
                signedReceipt=receipt, correctRef=refs[0], substitutedRef=manifest["objects"][-1],
                actualPriorRevision=original_ref["revision"], sourceItem=item, reader=actual,
                sourceAttachmentBodyBytes=preupload_bytes, destinationObjectsBodyBytes=archive_bytes))
            return
        assert status == 200 and actual["complete"] and actual["files"] == chosen
        row = dict(**scope(), item=item, version=version, operation=operation, seq=seq,
            nominalPlainBytes=length, expectedBeforeSave=chosen, readBack=actual, signedReceipt=receipt,
            sourceReceipt=result["receipt"], sourceRowsAfterReplay=counts,
            replayReturnedOriginal=replay["receipt"] == result["receipt"], replayCommitBoundaryNs=replay["commitBoundaryNs"],
            itemCipherBytes=len(locked),
            selectedNs=start, preuploadStartNs=preupload, commitRequestNs=commit_attempt,
            commitBoundaryNs=result["commitBoundaryNs"], commitReturnedNs=commit_returned,
            destinationPublishStartNs=publish_start, destinationPublishAckNs=publish_ack,
            independentReadVerifiedNs=verified, destinationReadyBoundsNs=[publish_start, verified],
            selectionToReadVerifiedNs=verified-start,
            sourceAttachmentUploadBodyBytes=preupload_bytes, sourceCommitBodyBytes=len(wire(payload)),
            sourceReplayBodyBytes=len(wire(payload)), destinationObjectUploadBodyBytes=archive_bytes,
            destinationManifestBodyBytes=len(wire(manifest)), failureSamples=uncompleted)
        self.rows.append(row)

    def run(self):
        for size in (None, 0, 1, 10, 25, 100):
            item = "matrix-" + ("none" if size is None else str(size))
            for version in (1, 2):
                fault = None
                if (size, version) == (1, 2):
                    fault = "destination-last-chunk"
                if (size, version) == (10, 1):
                    fault = "source-interruption"
                self.sample(item, version, None if size is None else size * MIB, fault)
        self.sample("matrix-1", 3, None)
        for row in (r for r in self.rows if r["item"] == "matrix-1"):
            version = row["version"]
            status, actual = self.check_reader(row["seq"], "matrix-1", version)
            assert status == 200 and actual["files"] == self.oracle["matrix-1", version]
            self.rereads.append(dict(seq=row["seq"], version=version, verified=actual))
        v1, v2, v3 = [r["verified"]["files"] for r in self.rereads]
        assert v1[0]["filename"] == v2[0]["filename"] and v1[0]["sha256"] != v2[0]["sha256"] and v3 == []
        self.sample("matrix-1", 4, BLOCK, "wrong-reference")
        oversized = dict(item="limit-probe", attachments=[], keywrap=b64(self.wrap),
                         mutation=dict(ciphertext=b64(os.urandom(256 * 1024 + 1)),
                                       expectedVersion=None, operationId=os.urandom(16).hex()))
        status, reason = rpc(SOURCE, "/commit", oversized)
        assert status == 400 and reason["error"] == "invalid-ciphertext"
        counts = source_state("limit-probe")
        assert set(counts.values()) == {0}
        # Only the local acceptance client retains its unlock material. This transient ticket is never exported.
        (SCRATCH / "acceptance-ticket.json").write_bytes(wire(dict(testUnlock=b64(self.unlock), rows=[
            dict(seq=r["seq"], item=r["item"], version=r["version"], files=r["expectedBeforeSave"],
                 manifestSha256=r["readBack"]["manifestSha256"]) for r in self.rows])))
        return dict(clock="Linux CLOCK_MONOTONIC, integer ns; common Rancher VM boot",
                    bootId=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                    matrix=self.rows, incompleteSamples=self.failures, fixedVersionRereads=self.rereads,
                    itemBodyLimitProbe=dict(submittedCipherBytes=256*1024+1, http=status, result=reason, rows=counts))


def isolated_reread():
    ticket = json.loads((SCRATCH / "acceptance-ticket.json").read_bytes())
    checked = []
    for row in ticket["rows"]:
        query = {k: row[k] for k in ("seq", "item", "version")}
        status, received = rpc(READER, "/inspect", {**query, "testUnlock": ticket["testUnlock"]})
        assert status == 200 and received["files"] == row["files"] and received["manifestSha256"] == row["manifestSha256"]
        checked.append({**query, **received})
    return checked


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("keep assertions enabled")
    result = isolated_reread() if sys.argv[1:] == ["isolated"] else Matrix().run()
    print(json.dumps(result, separators=(",", ":")))
