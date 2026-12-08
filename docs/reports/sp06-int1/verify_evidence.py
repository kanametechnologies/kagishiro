"""Recompute the INT1 report from its published observation ledger. No stack access."""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools/backup-timing"))
from judge import evaluate


def verify(path):
    raw = path.read_bytes()
    record = json.loads(raw)
    lifecycle, normal, outage, switch = [record[key] for key in ("AC01", "AC02", "AC03", "AC04")]
    study = record["timingStudy"]
    verdict = evaluate(study["timing"]["input"])
    assert verdict == study["timing"]["verdict"] and not verdict["inventoryDiagnostics"]
    assert set(record["verdicts"].values()) == {"pass"}

    original = lifecycle["before"]
    for state in (lifecycle["after"], outage["originalRestored"], switch["retainedStatus"]):
        for key in ("project", "deployment", "vault", "source", "caSha256", "url"):
            assert state[key] == original[key]
    before = {s["role"]: s for s in original["topology"]}
    after = {s["role"]: s for s in lifecycle["after"]["topology"]}
    assert before.keys() == after.keys()
    for role in before:
        assert before[role]["container"] != after[role]["container"]
        assert before[role]["mounts"] == after[role]["mounts"] and after[role]["health"] == "healthy"
    assert lifecycle["firstBackup"]["cut"] == 1 and lifecycle["firstBackup"]["objectsRead"]["item"] == 1
    writes = study["writes"]
    assert lifecycle["terminalRead"]["fieldsSha256"] == writes[1]["expected"]["fields"]

    rows = {r["key"][-1]: r for r in verdict["rows"]}
    ops = [w["operation"] for w in writes]
    assert len(rows) == len(set(ops)) == len(writes) == 15
    samples = []
    for seq, (w, read, src, dst) in enumerate(zip(
        writes, study["isolatedReads"], study["sourceClock"][1:], study["archiveClock"][1:], strict=True
    ), 1):
        row = rows[w["operation"]]
        assert seq == w["seq"] == src["seq"] == dst["seq"] == read["seq"]
        assert w["item"] == read["item"] == src["item"] == dst["body"]["item"]
        assert w["version"] == read["version"] == src["version"] == dst["body"]["version"]
        assert w["operation"] == src["operation"] == dst["body"]["operation"]
        assert row["manifest"] == read["manifest"] == dst["manifest"] and row["fixedVersionRestored"]
        assert read["fieldHashes"] == w["expected"]["fields"] and read["attachments"] == w["expected"]["attachments"]
        assert [event["action"] for event in read["authority"]] == ["restore-challenge", "allowed", "read-complete"]
        if seq > 12:
            continue
        size = (None, 0, 1, 10, 25, 100)[(seq - 1) // 2]
        assert w["sizeMiB"] == size and w["version"] == (1 if seq % 2 else 2)
        assert row["status"] == "pass" and row["delayBoundsNs"][1] <= 5_000_000_000
        duration = None
        if size is None:
            assert not read["attachments"] and w["preupload"] is None
        else:
            upload = w["preupload"]
            assert upload["bytes"] == size * 1024**2 + 28 and read["attachments"][0]["length"] == size * 1024**2
            assert upload["startNs"] <= upload["readyNs"] <= row["t0BoundsNs"][1]
            duration = upload["readyNs"] - upload["startNs"]
        samples.append(dict(seq=seq, sizeMiB=size, item=w["item"], version=w["version"], operation=w["operation"],
                            preuploadDurationNs=duration, delayBoundsNs=row["delayBoundsNs"], status=row["status"]))
    assert len({s["item"] for s in samples}) == 6
    assert all(a["item"] == b["item"] for a, b in zip(samples[::2], samples[1::2], strict=True))
    maximum = max(s["delayBoundsNs"][1] for s in samples)
    assert normal["slowestUpperNs"] == maximum and normal["counts"] == {"pass": 12, "fail": 0, "insufficient": 0}

    assert outage["beforeWorker"] != outage["afterWorker"] and outage["whileDisconnected"]["pending"] == 2
    assert outage["pendingAfterReconnect"]["pending"] == outage["backupStatus"]["pending"] == 0
    assert outage["originalRead"]["fieldsSha256"] == writes[-1]["expected"]["fields"]
    assert outage["lastCatalog"]["catalog"]["versions"] == list(range(1, 14))
    assert {alert["operation"] for alert in outage["alerts"]} == set(ops[-2:])
    assert [rows[op]["status"] for op in ops[-3:]] == ["pass", "fail", "fail"]
    for case, reason in (("wrongPassword", "local-unlock"), ("revokedDevice", "device-revoked")):
        assert outage[case] == {"reason": reason, "fieldsDelivered": 0, "attachmentsDelivered": 0}
    assert study["isolation"]["activeSourceMounts"] == switch["originalMountsAfter"] == switch["replacementMountsDuringFinalRead"] == 0
    assert switch["originalVolume"] == original["volume"] != switch["replacement"] == switch["retainedStatus"]["volume"]
    assert switch["originalUnchanged"] and switch["cut"] == 15 and switch["checkpoint"]["cut"] == 16
    selected, continued = switch["expectedV2"], switch["postSwitchV3"]
    assert selected["item"] == continued["item"] == switch["backupReadV3"]["item"]
    assert selected["expected"]["fields"] == switch["restoredV2"]["fieldsSha256"] == switch["backupReadV2"]["fieldHashes"]
    assert selected["expected"]["attachments"] == switch["backupReadV2"]["attachments"]
    assert continued["expected"]["fields"] == switch["backupReadV3"]["fieldHashes"]
    assert switch["revoked"]["status"] == 403 and switch["revoked"]["reason"] == "device-revoked"
    assert switch["retainedBackup"]["pending"] == 0
    return dict(story=record["story"], project=record["project"], reviewer=record["reviewer"],
                evidenceSha256=hashlib.sha256(raw).hexdigest(), normalSamples=samples, normalCount=len(samples),
                slowestUpperNs=maximum, faultRows=[{k: rows[op][k] for k in ("key", "delayBoundsNs", "status")} for op in ops[-3:]],
                finalRetainedVersion=switch["backupReadV3"]["version"], totalUniqueIsolatedVersions=len(writes) + 1)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without Python optimization to enable evidence checks.")
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "acceptance.json"
    print(json.dumps(verify(path), indent=2))
