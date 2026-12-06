"""Compare the normal JSON CLI to an independent fixed oracle, then check ledger reconciliation."""
import csv
import hashlib
import json
from pathlib import Path
import platform
import random
import subprocess
import sys

from samples import fixture, S


HERE = Path(__file__).resolve().parent


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def cli(observations):
    args = [sys.executable, "-B", str(HERE / "judge.py"), "-"]
    return json.loads(subprocess.run(args, input=canonical(observations), stdout=subprocess.PIPE, check=True).stdout)


def main(seed):
    if not __debug__:
        raise SystemExit("Assertions are required for verification")
    source_files = ["judge.py", "samples.py", "known-answers.csv", "verify.py", "run.py"]
    fingerprints = {p: sha((HERE / p).read_bytes()) for p in source_files}
    source = fixture()
    reference_hash = sha(canonical(source))
    rng = random.Random(seed)
    for collection in ("durableLedger", "destinationObservations", "isolatedRestores", "attempts"):
        rng.shuffle(source[collection])
    outcome = cli(source)
    rows = {v["key"][-1]: v for v in outcome["rows"]}
    with (HERE / "known-answers.csv").open(encoding="utf-8", newline="") as stream:
        expected = list(csv.DictReader(stream))
    assert len(rows) == len(outcome["rows"]) == len(expected) == 29
    assert len({r["operation"] for r in expected}) == len(expected)
    compared = []
    for answer in expected:
        op = answer["operation"]
        actual = rows[op]
        interval = [int(answer["lowerNs"]), int(answer["upperNs"])] if answer["lowerNs"] else None
        assert actual["status"] == answer["status"], (op, actual["status"], answer)
        assert actual["delayBoundsNs"] == interval, (op, actual["delayBoundsNs"], answer)
        reasons = actual["reasons"] + [i["issue"] for i in outcome["inventoryDiagnostics"] if i.get("key") == actual["key"]]
        assert not answer["requiredReason"] or answer["requiredReason"] in reasons, (op, reasons)
        compared.append({"operation": op, "status": actual["status"], "expectedStatus": answer["status"],
                         "boundsNs": interval, "matched": True})
    groups = outcome["groups"]
    for group, counts in [("normal", [6, 6, 0, 0]), ("fault", [23, 0, 7, 16])]:
        assert [groups[group][k] for k in ("total", "pass", "fail", "insufficient")] == counts
    assert groups["normal"]["slowestBoundedVersions"] == [rows["exact"]["key"]]
    assert groups["fault"]["slowestBoundedVersions"] == [rows["late-recovered"]["key"]]
    assert rows["late-recovered"]["fixedVersionRestored"] and len(rows["late-recovered"]["retries"]) == 1
    assert rows["late-recovered"]["t0BoundsNs"] == [10*S, 10*S]
    assert rows["calibrated"]["t0BoundsNs"] == [10001*1_000_000, 10005*1_000_000]
    assert rows["calibrated"]["t1BoundsNs"] == [14976*1_000_000, 14982*1_000_000]
    assert rows["late-ack"]["ackObservation"]["loNs"] - rows["late-ack"]["t0BoundsNs"][0] == 8*S
    assert rows["late-ack"]["restoreElapsedNs"] == 20*S and rows["late-ack"]["fixedVersionRestored"]
    assert len(rows["exact"]["retries"]) == 1 and rows["exact"]["t0BoundsNs"] == [40*S, 40*S]
    assert {event["outcome"] for event in outcome["uncommitted"]} == {"conflict", "not-committed"}
    assert len(outcome["uncommitted"]) == 2
    assert {r["key"][3] for r in rows.values() if r["key"][2] == "updated-item"} == {1, 2, 3}
    assert any(d["issue"] == "orphan-restore" and d["key"][-1] == "some-other-operation"
               for d in outcome["inventoryDiagnostics"])

    # Remove all observations for the intermediate version, including the source line.
    altered = fixture()
    for name in ("durableLedger", "destinationObservations", "isolatedRestores"):
        altered[name] = [r for r in altered[name] if r["key"][-1] != "exact"]
    gap = cli(altered)
    assert any(d["issue"] == "gap-in-durable-sequence" and d["missingVersionRange"] == [2, 2]
               for d in gap["inventoryDiagnostics"])
    assert gap["groups"]["normal"]["total"] == 5
    # A poll before the deadline cannot establish a miss after the deadline.
    altered = fixture()
    queued = next(d for d in altered["destinationObservations"] if d["key"][-1] == "queue-only")
    queued["missing"]["observed"].update(loNs=12*S, hiNs=12*S)
    pending = next(r for r in cli(altered)["rows"] if r["key"][-1] == "queue-only")
    assert pending["status"] == "insufficient" and pending["t1BoundsNs"] is None
    return {"suite": "SP04-10", "scope": "synthetic-known-answer", "python": platform.python_version(),
            "shuffleSeed": seed, "sourceSha256": fingerprints, "canonicalInputSha256": reference_hash,
            "shuffledInputSha256": sha(canonical(source)), "caseComparisons": compared,
            "gapCheck": [d for d in gap["inventoryDiagnostics"] if d["issue"] == "gap-in-durable-sequence"],
            "queuedBeforeDeadlineCheck": pending, "results": outcome}


if __name__ == "__main__":
    print(json.dumps(main(int(sys.argv[1])), ensure_ascii=False))
