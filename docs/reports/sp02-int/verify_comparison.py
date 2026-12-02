"""Compare two independently acquired local runs and write the E01/E02/E03 receipt."""
import argparse
import hashlib
import json
from pathlib import Path


REPORT = Path(__file__).resolve().parent
ROOT = REPORT.parents[2]
POSITIVES = {"positive-read", "network-restored-read", "device-restored", "vault-restored"}
DENIALS = {"missing-device": "missing-device-proof", "network-denied-read": "network-admission"}
DELIVERIES = {"successful-recovery", "password-restored", "network-restored-recovery"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def review(d):
    assert d["story"] == "SP02-INT" and set(d["sourceSha256LF"]) == {
        "SP02-01", "SP02-02", "SP02-03", "SP02-04", "SP02-05", "SP02-06", "SP02-07", "SP02-INT"}
    cfg = d["config"]
    assert cfg["profile"] == "rest-waf" and cfg["mode"] == "A"
    assert all(x["host"] == "127.0.0.1" for x in cfg["listeners"].values())
    assert d["issue"]["tls"]["authorized"] and d["issue"]["status"] == 200
    browsers = d["browsers"]
    assert [(x["browser"], x["isolatedProfile"]) for x in browsers] == [("chrome", True), ("firefox", True)]
    expected = d["expected"]
    assert (expected["id"], expected["revision"], expected["attachmentLength"]) == ("P3", 2, 12)
    assert expected["recordSha256"] == "a77910aba737c025c99405be45a92b74a60783ca5d9a97938c3d2bec5d19bdeb"
    assert expected["attachmentSha256"] == "997e1c3bb93a897334b882b4883a65c4a95cfd2b9666a08d35cb70615d6aaaea"
    assert len(d["reads"]) == 7 and {r["op"] for r in d["reads"]} == POSITIVES | DENIALS.keys() | {"wrong-vault"}
    for row in d["reads"]:
        name = row["op"]
        events = row["events"]
        assert row["countsBefore"] == row["countsAfter"] and all(x["op"] == name for x in events)
        assert row["registeredDevices"] == 1 and row["version"] == 2 and row["tls"]["authorized"]
        deliveries = sum(x["decision"] == "ciphertext-delivered" for x in events)
        assert deliveries == row["backendDeliveries"] == row["ciphertextReceived"]
        if name in DENIALS:
            assert row["status"] == 403 and deliveries == 0 and events[-1]["decision"] == DENIALS[name]
            assert not any(x["layer"] == "backend" for x in events)
        else:
            assert row["status"] == 200 and deliveries == 1 and row["receivedSha256"] == d["freshWireSha256"]
            assert [x["layer"] for x in events] == ["tls", "gateway", "backend"]
            assert events[1]["publicBinding"] == d["deviceKeyThumbprint"] and events[-1]["currentSessionAndMfa"]
            receipt = row["plaintextReceipt"]
            if name == "wrong-vault":
                assert receipt["result"] == "vault-context" and receipt["delivered"] == 0 and "item" not in receipt
            else:
                assert receipt["item"] == expected and receipt["delivered"] == 1
    assert len(d["flows"]) == 5 and {f["op"] for f in d["flows"]} == DELIVERIES | {"wrong-password", "network-denied-recovery"}
    for flow in d["flows"]:
        name = flow["op"]
        assert flow["cleanDeviceReadStatus"] == 403 and flow["registeredDevices"] == 1 and flow["version"] == 2
        assert not any(e["decision"] == "ciphertext-delivered" for e in flow["events"])
        for k in ("permits", "sms", "email", "continued"):
            assert flow["after"][k] - flow["before"][k] == flow["delta"][k] == int(name in DELIVERIES)
        if name in DELIVERIES:
            assert flow["singleChannelContinue"] == 403 and flow["status"] == 200 and flow["sameRequest"]
        else:
            assert flow["status"] == 403
            if name == "network-denied-recovery":
                assert flow["reason"] == "network-admission" and not any(e["layer"] == "verifier" for e in flow["events"])
            else:
                assert flow["reason"] == "client-authentication-failed"
    return {"reads": len(d["reads"]), "recoveryFlows": len(d["flows"]), "positivePlaintextReceipts": len(POSITIVES),
            "finalCounters": d["final"]["counts"], "finalVersion": d["final"]["version"]}


def main():
    if not __debug__:
        raise SystemExit("use normal Python assertion mode")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("formal", type=Path)
    parser.add_argument("reviewer", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    raw = [p.read_bytes() for p in (args.formal, args.reviewer)]
    a, b = map(json.loads, raw)
    left, right = review(a), review(b)
    assert left == right and a["sourceSha256LF"] == b["sourceSha256LF"]
    assert a["browsers"] == b["browsers"] and a["expected"] == b["expected"]
    assert a["config"]["configurationSha256"] == b["config"]["configurationSha256"]
    assert a["deviceKeyThumbprint"] != b["deviceKeyThumbprint"] and a["freshWireSha256"] != b["freshWireSha256"]
    assert a["issue"]["tls"]["leafSha256"] != b["issue"]["tls"]["leafSha256"]
    accepted = json.loads((REPORT.parent / "sp02-07/reviewer-02.json").read_bytes())
    baseline = accepted["matrix"][0]["resolved"]
    assert all(baseline[k] == a["config"][k] for k in ("profile", "mode", "configurationSha256", "planSha256", "routes"))
    assert all(accepted["sourceSha256LF"][p] == h for p, h in a["sourceSha256LF"]["SP02-07"].items())
    receipts = [{"file": name.name, "sha256": sha(data)} for name, data in zip((args.formal, args.reviewer), raw)]
    record = {"story": "SP02-INT", "verdict": dict.fromkeys(("AC01", "AC02", "AC03"), "pass"), "runs": receipts,
              "sharedObservations": left, "expectedItem": a["expected"], "profile": baseline["profile"],
              "configurationSha256": baseline["configurationSha256"], "planSha256": baseline["planSha256"],
              "independentInputs": [{"browserDeviceJkt": r["deviceKeyThumbprint"], "freshWireSha256": r["freshWireSha256"],
                                     "tlsLeaf": r["issue"]["tls"]["leafSha256"]} for r in (a, b)]}
    with args.output.open("x", encoding="utf8", newline="\n") as out:
        json.dump(record, out, ensure_ascii=False, indent=2)
        out.write("\n")
    print(json.dumps(record["verdict"]))


if __name__ == "__main__":
    main()
