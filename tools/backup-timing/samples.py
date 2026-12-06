"""Synthetic source, destination and E07 receipts. No production timing or credentials."""
from copy import deepcopy
from hashlib import sha256
import json


S = 1_000_000_000
MS = 1_000_000


def stamp(identifier, lo, hi=None, clock="mono"):
    return {"id": identifier, "clock": clock, "loNs": lo, "hiNs": lo if hi is None else hi}


def fixture():
    aliases = [
        "initial", "exact", "late-ack", "calibrated", "minus-one-ns", "late-one-ns",
        "borderline", "missing-t0", "wrong-content", "wrong-version", "confirmed-loss",
        "queue-only", "late-recovered", "missing-row", "duplicate-destination", "borrowed-read",
        "other-timebase", "reversed-order", "precommit-only", "reversed-bracket", "moved-manifest",
        "wrong-target", "overlap-zero", "incomplete-materials", "duplicate-source",
        "duplicate-restore", "unknown-clock-error", "confirmed-absent", "contradictory-probe",
    ]
    clocks = {}
    for clock, offset, error, interval in [
        ("mono", 0, 0, 0), ("src", 2 * MS, MS, 2 * MS),
        ("reader", -2 * MS, 2 * MS, 2 * MS), ("unrelated", 0, 0, 0),
    ]:
        clocks[clock] = {"source": clock, "referenceClock": "other-boot" if clock == "unrelated" else "run-mono",
                         "calibrationId": "cal-" + clock, "referenceMinusLocalNs": offset,
                         "maxErrorNs": error, "sampleIntervalNs": interval}
    clocks["uncalibrated"] = {**clocks["reader"], "maxErrorNs": None}
    run = {"schema": "kagishiro/backup-timing/1", "runId": "synthetic-known-answer-v1",
           "referenceClock": "run-mono", "target": "recovery-files", "clocks": clocks,
           "durableLedger": [], "destinationObservations": [], "isolatedRestores": [], "attempts": []}
    for pos, alias in enumerate(aliases):
        item = "updated-item" if pos < 3 else "item-" + alias
        key = ["deployment-test", "vault-test", item, pos + 1 if pos < 3 else 1, alias]
        # The successive versions of the same item have different absolute commit times.
        start = (10 + 30 * pos) * S if pos < 3 else 10 * S
        end = start + 4 * S
        signature = sha256((item + " / " + alias + " / all-fields+attachment+delete-state").encode()).hexdigest()
        materials = ["base:S0", "wrapped-key:1", "delta:" + alias, "attachment:" + alias]
        commit = {"key": key, "group": "normal" if pos < 5 or alias == "overlap-zero" else "fault",
                  "expectedContentSha256": signature, "requiredMaterials": materials,
                  "durableCommit": dict(stamp("commit-" + alias, start), basis="commit-bracket")}
        manifest = "immutable-" + alias
        published = {"manifest": manifest, "materials": materials.copy(), "basis": "durable-first-publication",
                     "observed": stamp("ready-" + alias, end)}
        dest = {"key": key, "target": run["target"], "independentReader": True, "complete": published}
        read = {"key": key, "result": "read", "actualKey": key.copy(), "target": run["target"],
                "manifest": manifest, "isolated": True, "isolationId": "isolate-" + alias,
                "id": "restore-" + alias, "elapsedNs": 20 * S, "contentSha256": signature}
        when = lambda lo, hi=None: stamp("ready-" + alias, lo, hi)
        if alias == "exact":
            published["observed"] = when(start + 5 * S)
        elif alias == "late-ack":
            dest["ack"] = stamp("late-response", start + 8 * S)
        elif alias == "calibrated":
            commit["durableCommit"] = dict(stamp("source-bracket", 10 * S, 10 * S + 2 * MS, "src"),
                                           basis="commit-bracket")
            published.update(basis="last-missing-to-first-complete",
                             observed=stamp("reader-bracket", 14980 * MS, 14982 * MS, "reader"))
        elif alias in {"minus-one-ns", "late-one-ns"}:
            published["observed"] = when(start + 5 * S + (1 if alias == "late-one-ns" else -1))
        elif alias == "borderline":
            commit["durableCommit"]["hiNs"] += 20
            published["observed"] = when(start + 5 * S, start + 5 * S + 10)
        elif alias == "missing-t0":
            commit.pop("durableCommit")
        elif alias == "wrong-content":
            read["contentSha256"] = sha256(b"different attachment").hexdigest()
        elif alias == "wrong-version":
            read["actualKey"][3] += 1
        elif alias == "confirmed-loss":
            read.update(result="confirmed-missing", missingMaterial=materials[-1])
        elif alias in {"queue-only", "late-recovered", "contradictory-probe"}:
            dest["queued"] = stamp("queue-" + alias, start + MS)
            dest["missing"] = {"material": materials[-1], "observed": stamp("probe-" + alias, start + 6 * S)}
            if alias == "late-recovered":
                published["observed"] = when(start + 9 * S)
                run["attempts"].append({"outcome": "replay", "key": key, "at": stamp("retry", start + 8 * S)})
            elif alias == "queue-only":
                dest.pop("complete")
        elif alias == "borrowed-read":
            read["key"] = [*key[:4], "some-other-operation"]
        elif alias == "other-timebase":
            published["observed"]["clock"] = "unrelated"
        elif alias == "reversed-order":
            published["observed"] = when(start - 200)
        elif alias == "precommit-only":
            commit["durableCommit"]["basis"] = "precommit-only"
        elif alias == "reversed-bracket":
            published["observed"] = when(end, end - MS)
        elif alias == "moved-manifest":
            read["manifest"] = "different-manifest"
        elif alias == "wrong-target":
            dest["target"] = "nearby-copy"
        elif alias == "overlap-zero":
            commit["durableCommit"]["hiNs"] += MS
            published["observed"] = when(start + 1000, start + 2 * MS)
        elif alias == "incomplete-materials":
            published["materials"].pop()
        elif alias == "unknown-clock-error":
            published["observed"]["clock"] = "uncalibrated"
        elif alias == "confirmed-absent":
            dest.pop("complete")
            read.update(result="confirmed-missing-version", inventorySnapshot="verified-destination-index")
            read.pop("manifest")
        run["durableLedger"].append(commit)
        if alias != "missing-row":
            run["destinationObservations"].append(dest)
        if alias not in {"queue-only", "missing-row"}:
            run["isolatedRestores"].append(read)
        if alias == "duplicate-source":
            run["durableLedger"].append(deepcopy(commit))
        if alias == "duplicate-restore":
            run["isolatedRestores"].append(deepcopy(read))
        if alias == "duplicate-destination":
            run["destinationObservations"].append(deepcopy(dest))
    chain = run["durableLedger"][1]["key"]
    run["attempts"] += [{"outcome": "replay", "key": chain, "at": stamp("original-receipt-retry", 55 * S)},
                        {"outcome": "conflict", "key": [*chain[:4], "lost-race"]},
                        {"outcome": "not-committed", "key": [*chain[:3], 4, "unwritten"]}]
    return run


if __name__ == "__main__":
    print(json.dumps(fixture(), indent=2))
