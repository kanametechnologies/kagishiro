"""Publish scheduled source cuts and verify them through a separate read-only role."""
import argparse
import json
import os
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

from api import BASELINE, VERSION, checked, scope, sha, verify_receipt, wire
from reader import fetch_object


def readonly(path):
    db = sqlite3.connect(Path(path).as_uri() + "?mode=ro", uri=True, timeout=5)
    db.row_factory = sqlite3.Row
    return db


def positive(value, message):
    if not value:
        raise ValueError(message)


def expected():
    """Read source scope, references, and the complete committed cut in a single transaction."""
    with closing(readonly(os.environ["SOURCE_DB"])) as db:
        db.execute("BEGIN")
        cut = db.execute("SELECT source_id FROM item_backup_cut WHERE singleton=1").fetchone()
        positive(cut and cut[0] == scope()["source"], "source-id-mismatch")
        vaults = db.execute("SELECT * FROM vaults").fetchall()
        positive(len(vaults) == 1, "expected-one-initialized-vault")
        vault = vaults[0]
        if "header" in vault.keys():
            keywrap = vault["header"].encode()
            vault_id = json.loads(keywrap)["vault"]
            revision = 1
        else:
            vault_id, keywrap, revision = vault["vault"], vault["envelope"], vault["key_version"]
        positive(vault_id == scope()["vault"], "vault-id-mismatch")
        has_refs = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='attachment_version_materials'").fetchone()
        versions = []
        previous = {}
        for row in db.execute("SELECT * FROM item_backup_feed ORDER BY seq"):
            seq, item, version = row["seq"], row["item_id"], row["version"]
            positive(seq == len(versions) + 1 and row["vault_result"] == vault["result"], "source-cut-gap-or-foreign-vault")
            stored = db.execute("SELECT length(ciphertext) FROM item_versions WHERE vault_result=? AND item_id=? AND version=?",
                                (vault["result"], item, version)).fetchone()
            refs = [{"kind": "item", "name": item, "revision": version, "size": stored[0], "sha256": row["ciphertext_sha256"]},
                    {"kind": "keywrap", "name": "owner-slot", "revision": revision, "size": len(keywrap), "sha256": sha(keywrap)}]
            if has_refs:
                aux = db.execute("SELECT refs_json,keywrap FROM attachment_version_materials WHERE vault_result=? AND item_id=? AND version=?",
                                 (vault["result"], item, version)).fetchone()
                if aux:
                    positive(aux["keywrap"] == keywrap, "version-keywrap-mismatch")
                    refs.extend(json.loads(aux["refs_json"]))
            manifest = {"schema": VERSION, **scope(), "seq": seq, "item": item, "version": version,
                        "operation": row["operation_id"], "previous": previous.get(item), "objects": refs}
            digest = sha(wire(manifest))
            previous[item] = digest
            versions.append(digest)
        return {"schema": BASELINE, **scope(), "cut": len(versions), "versions": versions}


def keep_cut(cut, digest, trigger):
    now = int(time.time())
    with closing(sqlite3.connect("/retention/checkpoints.sqlite", timeout=10)) as db, db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("""CREATE TABLE IF NOT EXISTS checkpoints
                   (cut INTEGER PRIMARY KEY, digest TEXT NOT NULL, completed INTEGER NOT NULL,
                    retain_until INTEGER NOT NULL, trigger TEXT NOT NULL)""")
        # Repeated snapshots of an unchanged cut extend its minimum retention.
        with db:
            wrote = db.execute("""INSERT INTO checkpoints VALUES(?,?,?,?,?) ON CONFLICT(cut) DO UPDATE SET
                      completed=excluded.completed, retain_until=max(checkpoints.retain_until,excluded.retain_until),
                      trigger=excluded.trigger WHERE checkpoints.digest=excluded.digest""",
                      (cut, digest, now, now + int(os.environ["RETENTION_SECONDS"]), trigger))
            positive(wrote.rowcount == 1, "retained-baseline-digest-changed")
            db.execute("DELETE FROM checkpoints WHERE retain_until <= ? AND cut < (SELECT max(cut) FROM checkpoints)", (now,))


def publish(trigger, manifest):
    # Publishing is idempotent. The destination accepts a baseline only if every version already exists.
    receipt = verify_receipt(checked("PUT", "/baselines/" + str(manifest["cut"]), wire(manifest)))
    positive(receipt["sha256"] == sha(wire(manifest)), "unexpected-baseline-receipt")
    keep_cut(manifest["cut"], receipt["sha256"], trigger)
    return manifest


def verify(manifest):
    positive(all(manifest[k] == v for k, v in scope().items()), "unexpected-scope")
    cut = manifest["cut"]
    positive(cut > 0 and len(manifest["versions"]) == cut, "await-first-committed-version")
    baseline = verify_receipt(checked("GET", "/baselines/" + str(cut)))
    positive(baseline["manifest"] == manifest, "baseline-disagrees-with-source")
    kinds = {}
    for seq, digest in enumerate(manifest["versions"], 1):
        receipt = verify_receipt(checked("GET", "/versions/" + str(seq)))
        version = receipt["manifest"]
        positive(receipt["sha256"] == digest and version["seq"] == seq, "version-disagrees-with-source")
        for ref in version["objects"]:
            fetch_object(seq, ref, None)
            kinds[ref["kind"]] = kinds.get(ref["kind"], 0) + 1
    return {"cut": cut, "baselineSha256": baseline["sha256"], "objectsRead": kinds,
            "signerSha256": sha(Path("/role/trust.pub").read_bytes())}


def schedule():
    interval = int(os.environ["BASELINE_SECONDS"])
    while True:
        time.sleep(interval)
        try:
            result = publish("scheduled", expected())
            print(json.dumps({"scheduledCut": result["cut"], "utcEpoch": int(time.time())}), flush=True)
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
            print(json.dumps({"scheduledError": str(error)[:180]}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["expected", "initial", "verify", "schedule", "policy"])
    action = parser.parse_args().action
    if action == "schedule":
        schedule()
    elif action == "policy":
        with closing(readonly("/retention/checkpoints.sqlite")) as db:
            print(json.dumps([dict(r) for r in db.execute("SELECT * FROM checkpoints ORDER BY cut")]))
    else:
        action_fn = {"expected": expected, "initial": lambda: publish("install", json.load(sys.stdin)),
                     "verify": lambda: verify(json.load(sys.stdin))}
        try:
            print(json.dumps(action_fn[action]()))
        except Exception as error:
            print(str(error)[:240], file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
