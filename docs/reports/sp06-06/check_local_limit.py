"""Check the adopted inclusive 100 MiB boundary on a fresh local Rancher deployment."""
import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import secrets
import sys
import tempfile
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[3]
MODULE = ROOT / "core/infra/local/versioned-files"
sys.path.insert(0, str(MODULE))
from acceptance import Round, enable_overlay, utc
from file_client import commit, headers, open_version, plan, upload
from file_limits import MAX_OBJECT_BYTES, MAX_PLAINTEXT_BYTES


def run(folder, cleanup):
    trial = Round(folder, "limit", cleanup)
    trial.project = "kg-sp06-limit-" + secrets.token_hex(5)
    trial.study["sourceProject"] = trial.project
    trial.prepare()
    enable_overlay(trial)
    owner = trial.owner
    owner.login(trial.stack.admin("codes"))
    record = dict(schema="kagishiro-item-v1", state="active", type="document", fields={"title":"limit check"}, custom={})
    selected, staged = folder / "synthetic.bin", folder / "sealed.bin"
    with selected.open("xb") as f:
        f.truncate(100 * 1024**2 + 1)
    item = str(uuid4())
    try:
        plan(owner, item, None, record, selected, staged)
    except ValueError as exc:
        assert str(exc) == "single file exceeds 100 MiB" and not staged.exists()
    else:
        raise AssertionError("accepted oversized selection")
    with selected.open("r+b") as f:
        f.truncate(100 * 1024**2)
    with selected.open("rb") as f:
        expected_hash = hashlib.file_digest(f, "sha256").hexdigest()
    body, _ = plan(owner, item, None, record, selected, staged)
    limit = body["attachment"]["size"]
    assert selected.stat().st_size == MAX_PLAINTEXT_BYTES and limit == MAX_OBJECT_BYTES == 104857628
    ref = body["attachment"]
    path = f"/files/{item}/1/{ref['sha256']}"
    # A correct server rejects the oversize declaration before asking for body bytes.
    http, reason = owner.request("PUT", path, headers={**headers(owner, "PUT", path), "Content-Length":str(limit+1)})
    assert (http, reason["error"]) == (413, "attachment-size")
    code, invalid = commit(owner, item, 1, {**body, "attachment":{**ref, "size":limit+1}})
    assert (code, invalid["error"]) == (422, "invalid-file-reference")
    empty, _ = owner.item("GET", item)
    assert empty == 404
    upload(owner, item, 1, ref, staged)
    committed, receipt = commit(owner, item, 1, body)
    assert committed == 200 and receipt["version"] == 1
    output = folder / "readback.bin"
    open_version(owner, item, 1, output)
    with output.open("rb") as f:
        read_hash = hashlib.file_digest(f, "sha256").hexdigest()
    assert output.stat().st_size == MAX_PLAINTEXT_BYTES and read_hash == expected_hash
    return dict(project=trial.project, engine=trial.study["engine"], image=trial.study["image"],
                checkedUTC=utc(), limitPlainBytes=MAX_PLAINTEXT_BYTES, limitCipherBytes=limit,
                oneByteAbove=dict(client="rejected-before-staging", httpUpload=http, httpCommit=code,
                                  itemReadAfterRejection=empty),
                atLimit=dict(httpCommit=committed, item=receipt["id"], version=receipt["version"],
                             readBytes=output.stat().st_size, expectedSha256=expected_hash, readSha256=read_hash))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    if not __debug__ or args.evidence.exists():
        raise ValueError("enable assertions and choose a new output path")
    scratch = ROOT / ".trial/sp06-limit"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as folder, ExitStack() as cleanup:
        evidence = run(Path(folder), cleanup)
    with args.evidence.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(evidence, stream, indent=2)
        stream.write("\n")
    print("100 MiB round-trip and 100 MiB + 1 byte rejection passed")
