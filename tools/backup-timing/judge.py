"""Join a durable source ledger to fixed destination observations and isolated restore receipts."""
import argparse
from collections import Counter, defaultdict
import json
import re
import sys


LIMIT_NS = 5_000_000_000
SCHEMA = "kagishiro/backup-timing/1"


def natural(value):
    return type(value) is int and value >= 0


def label(value):
    return isinstance(value, str) and bool(value.strip())


def valid_digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def key_of(row):
    key = row["key"]
    if (not isinstance(key, list) or len(key) != 5 or not all(label(v) for v in key[:3])
            or not natural(key[3]) or key[3] == 0 or not label(key[4])):
        raise ValueError("key requires [deployment, vault, item, positive version, operation]")
    return tuple(key)


def indexed(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[key_of(row)].append(row)
    return groups


def bounds(observation, run):
    """The interval already brackets sampling. Add only the clock calibration error."""
    if not observation or not label(observation.get("id")):
        return None
    clock = run["clocks"].get(observation.get("clock"), {})
    left, right = observation.get("loNs"), observation.get("hiNs")
    offset, error = clock.get("referenceMinusLocalNs"), clock.get("maxErrorNs")
    if (clock.get("referenceClock") != run["referenceClock"] or not label(clock.get("calibrationId"))
            or not natural(clock.get("sampleIntervalNs"))
            or type(left) is not int or type(right) is not int or left > right
            or type(offset) is not int or not natural(error)):
        return None
    return [left + offset - error, right + offset + error]


def material_set(values):
    if not isinstance(values, list) or not values or not all(label(v) for v in values):
        return None
    unique = set(values)
    return unique if len(unique) == len(values) else None


def judge_version(source, dest, read, run, ambiguity):
    key = source["key"]
    problems = list(ambiguity)
    failures = []
    t0_event = source.get("durableCommit")
    t0 = None
    if (t0_event or {}).get("basis") in {"durable-record", "commit-bracket"}:
        t0 = bounds(t0_event, run)
    if not t0:
        problems.append("missing-or-invalid-durable-commit-time")
    required = material_set(source.get("requiredMaterials"))
    if not required:
        problems.append("missing-or-invalid-required-materials")
    dest_ok = bool(dest and dest.get("target") == run["target"] and dest.get("independentReader") is True)
    if not dest_ok:
        problems.append("missing-independent-destination")
    published = (dest or {}).get("complete") or {}
    manifest = published.get("manifest")
    observed = material_set(published.get("materials"))
    fixed = bool(dest_ok and label(manifest) and required and observed == required)
    t1_event = published.get("observed")
    t1 = None
    if fixed and published.get("basis") in {"durable-first-publication", "last-missing-to-first-complete"}:
        t1 = bounds(t1_event, run)
    if not t1:
        problems.append("missing-or-invalid-complete-time")

    interval = None
    if t0 and t1:
        if t1[1] < t0[0]:
            problems.append("completion-before-commit")
        else:
            interval = [max(0, t1[0] - t0[1]), t1[1] - t0[0]]

    # A destination receipt may include both the earlier shortfall and eventual completion.
    missing = (dest or {}).get("missing") or {}
    missing_at = bounds(missing.get("observed"), run)
    confirmed_missing = bool(dest_ok and required and missing.get("material") in required and missing_at)
    contradiction = bool(confirmed_missing and t1 and missing_at[0] > t1[1])
    if contradiction:
        problems.append("required-material-missing-after-immutable-publication")
        interval = None
    if confirmed_missing and t0 and not contradiction and missing_at[0] - t0[1] > LIMIT_NS:
        failures.append("confirmed-missing-after-deadline")
    if interval:
        if interval[0] > LIMIT_NS:
            failures.append("confirmed-late")
        elif interval[1] > LIMIT_NS:
            problems.append("deadline-overlap")

    read = read or {}
    restore_authentic = bool(read.get("target") == run["target"] and read.get("isolated") is True
                         and label(read.get("id")) and label(read.get("isolationId"))
                         and natural(read.get("elapsedNs")))
    restore_bound = bool(dest_ok and restore_authentic and label(manifest) and read.get("manifest") == manifest)
    restore_ok = False
    if (restore_authentic and read.get("result") == "confirmed-missing-version" and
            label(read.get("inventorySnapshot")) and not manifest):
        failures.append("isolated-inventory-confirmed-version-missing")
    elif not restore_bound:
        problems.append("missing-correlated-isolated-restore")
    elif read.get("result") == "confirmed-missing" and required and read.get("missingMaterial") in required:
        failures.append("isolated-read-confirmed-missing")
    elif (read.get("result") != "read" or not valid_digest(source.get("expectedContentSha256"))
          or not valid_digest(read.get("contentSha256")) or not read.get("actualKey")):
        problems.append("incomplete-restore-comparison")
    elif read["actualKey"] != key:
        failures.append("isolated-read-wrong-version")
    elif read["contentSha256"] != source["expectedContentSha256"]:
        failures.append("isolated-read-wrong-content")
    else:
        restore_ok = fixed
    # Ambiguous ledger entries have no unique provenance for either a pass or a failure.
    status = "insufficient" if problems else "pass"
    if failures and not ambiguity:
        status = "fail"
    return {"key": key, "group": source["group"], "status": status, "reasons": problems + failures,
            "commitId": (t0_event or {}).get("id"), "t0BoundsNs": t0,
            "destinationId": (t1_event or {}).get("id"), "target": run["target"], "manifest": manifest,
            "missingObservationId": (missing.get("observed") or {}).get("id"), "t1BoundsNs": t1,
            "delayBoundsNs": interval, "restoreId": read.get("id"), "isolationId": read.get("isolationId"),
            "restoreElapsedNs": read.get("elapsedNs"), "fixedVersionRestored": restore_ok and not ambiguity,
            "ackObservation": (dest or {}).get("ack")}


def evaluate(run):
    if run["schema"] != SCHEMA or not label(run["referenceClock"]) or not label(run["target"]):
        raise ValueError("unknown schema or missing common clock/target")
    sources = indexed(run["durableLedger"])
    destinations = indexed(run["destinationObservations"])
    restores = indexed(run["isolatedRestores"])
    versions = defaultdict(list)
    for key in sources:
        versions[key[:4]].append(key)

    diagnostics = []
    by_item = defaultdict(list)
    for version in versions:
        by_item[version[:3]].append(version[3])
    for item, numbers in sorted(by_item.items()):
        ordered = sorted(numbers)
        for before, after in zip(ordered, ordered[1:]):
            if after > before + 1:
                diagnostics.append({"issue": "gap-in-durable-sequence", "item": list(item),
                                    "missingVersionRange": [before + 1, after - 1]})
    for collection, entries in [("destination", destinations), ("restore", restores)]:
        for key in sorted(entries.keys() - sources.keys()):
            diagnostics.append({"issue": "orphan-" + collection, "key": list(key)})
    retries = defaultdict(list)
    uncommitted = []
    for event in run["attempts"]:
        key = key_of(event)
        if event["outcome"] == "replay" and key in sources:
            retries[key].append(event)
        elif event["outcome"] in {"conflict", "not-committed"} and key not in sources:
            uncommitted.append(event)
        else:
            diagnostics.append({"issue": "unreconciled-attempt", "key": list(key)})

    rows = []
    for version, keys in sorted(versions.items()):
        key = keys[0]
        source = sources[key][0]
        if source["group"] not in {"normal", "fault"}:
            raise ValueError("unknown workload group")
        ambiguity = []
        if len(keys) > 1 or len(sources[key]) > 1:
            ambiguity.append("duplicate-durable-version")
        for name, entries in [("destination", destinations), ("restore", restores)]:
            if len(entries[key]) != 1:
                issue = ("duplicate-" if entries[key] else "missing-") + name + "-row"
                diagnostics.append({"issue": issue, "key": list(key)})
                if entries[key]:
                    ambiguity.append(issue)
        if "duplicate-durable-version" in ambiguity:
            diagnostics.append({"issue": "duplicate-durable-version", "version": list(version),
                                "sourceKeys": [list(k) for k in keys for _ in sources[k]]})
        dest = destinations[key][0] if len(destinations[key]) == 1 else None
        read = restores[key][0] if len(restores[key]) == 1 else None
        result = judge_version(source, dest, read, run, ambiguity)
        result["retries"] = retries[key]
        rows.append(result)
    summaries = {}
    for group in ["normal", "fault"]:
        group_rows = [row for row in rows if row["group"] == group]
        counts = Counter(row["status"] for row in group_rows)
        timed = [row for row in group_rows if row["delayBoundsNs"] and
                 not any(r.startswith("duplicate-") for r in row["reasons"])]
        max_upper = max((row["delayBoundsNs"][1] for row in timed), default=None)
        summaries[group] = {"total": len(group_rows), **{s: counts[s] for s in ("pass", "fail", "insufficient")},
                            "boundedVersions": len(timed), "maxObservedUpperNs": max_upper,
                            "slowestBoundedVersions": [row["key"] for row in timed if row["delayBoundsNs"][1] == max_upper]}
    return {"schema": SCHEMA, "runId": run["runId"], "referenceClock": run["referenceClock"],
            "clocks": run["clocks"], "thresholdNs": LIMIT_NS, "rows": rows, "uncommitted": uncommitted,
            "inventoryDiagnostics": diagnostics, "groups": summaries}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("observations", help="JSON observation file, or - for stdin")
    args = p.parse_args()
    if args.observations == "-":
        data = json.load(sys.stdin)
    else:
        with open(args.observations, encoding="utf-8") as stream:
            data = json.load(stream)
    json.dump(evaluate(data), sys.stdout, ensure_ascii=False, indent=2)
    print()
