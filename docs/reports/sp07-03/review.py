"""Offline reconciliation of Chrome/Python receipts against the fixed synthetic inputs."""
import argparse
import base64
import json
from pathlib import Path
import sys
from uuid import UUID

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "clients/shared/chrome-item-format/acceptance"))
from vectors import (VERSION, SCOPE, FIXTURES, ROUTES, PROVIDER, fields_summary, fixture_revision,
                     hash_bytes, item_id, negative_cases, open_record, reference_denial)


def check(path):
    data = json.loads(path.read_bytes())
    assert data["vectorVersion"] == VERSION and data["scope"] == SCOPE
    assert "Chrome/" in data["browser"] and "Rancher Desktop" in data["rancher"] and data["loopback"].startswith("127.0.0.1:")
    assert data["testContainerRemaining"] == 0 and len(data["inputsSha256LF"]) == 10
    for name, digest in data["inputsSha256LF"].items():
        assert hash_bytes((ROOT / name).read_bytes().replace(b"\r\n", b"\n")) == digest, name
    assert len(data["positive"]) == len(FIXTURES)
    ops = set()
    packets = 0
    for index, (actual, (name, _, changes)) in enumerate(zip(data["positive"], FIXTURES, strict=True)):
        ident = item_id(index)
        assert actual["name"] == name and actual["id"] == ident
        observed = actual["chrome"]
        assert observed["id"] == ident and observed["version"] == 1 and observed["route"] == actual["route"] == ROUTES[name]
        versions = actual["versions"]
        assert [v["version"] for v in versions] == ([1, 2] if changes else [1])
        for row in versions:
            operation = UUID(row["operation"])
            assert operation not in ops
            ops.add(operation)
        assert actual["serverPutRequests"] == int(changes is not None)
        if changes is None:
            assert observed["refusal"] == "edit-refused-" + ROUTES[name]
            continue
        expected = fields_summary(fixture_revision(index, 1))
        updated = fields_summary(fixture_revision(index, 2))
        assert observed["fieldsRead"] == actual["expectedV1"] == expected
        assert actual["expectedV2"] == actual["pythonReadV2"] == observed["fieldsReread"] == updated
        receipt = observed["receipt"]
        assert receipt == dict(id=ident, version=2, operationId=versions[1]["operation"],
                               ciphertextSha256=versions[1]["ciphertextSha256"])
        if name == "long-note":
            continue
        for version, text in enumerate(actual["syntheticPackets"], 1):
            raw = base64.b64decode(text, validate=True)
            assert hash_bytes(raw) == versions[version-1]["ciphertextSha256"]
            assert open_record(PROVIDER, ident, version, raw) == fixture_revision(index, version)
            packets += 1
    assert packets == 6 and len(ops) == 14
    first = data["positive"][0]
    initial = dict(id=first["id"], version=1, ciphertext=first["syntheticPackets"][0],
                   ciphertextSha256=first["versions"][0]["ciphertextSha256"])
    chrome_denials = {"other-vault":"OperationError", "wrong-id":"record-context",
                      "wrong-version":"record-context", "tag-changed":"OperationError", "digest-changed":"ciphertext-digest"}
    for (name, target, row, vault), result in zip(negative_cases(initial), data["negative"], strict=True):
        assert name == result["name"] and result["reason"] == result["writeReason"] == chrome_denials[name]
        assert reference_denial(row, target, vault) == result["pythonReason"]
        assert hash_bytes(base64.b64decode(row["ciphertext"])) == result["packetSha256"]
        assert result["sent"] == result["returnedMutation"] == result["delivered"] == 0
    assert data["totals"] == dict(fixtures=10, overwrites=4, negative=5)
    print(data["run"], "10 routes, 4 conditional updates, 6 protected items, 5 denials, 6 packets reopened")
    return data


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("files", type=Path, nargs="*", default=[HERE/"acceptance.json", HERE/"reviewer.json"])
    args = cli.parse_args()
    if not __debug__:
        raise ValueError("enable Python assertions")
    runs = [check(p) for p in args.files]
    assert len({run["run"] for run in runs}) == len(runs)
