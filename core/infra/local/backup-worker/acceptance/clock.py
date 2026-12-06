"""Check each deliberately late version against SP04-10 using its original commit bracket."""
import json
import sys

from judge import SCHEMA, evaluate


def check(evidence):
    case = evidence["outageAndLateAck"]
    probe = case["independentMissing"]
    clock = "linux-monotonic-"+probe["bootID"]
    target = evidence["project"]+"/destination"
    run = {"schema":SCHEMA,"runId":evidence["project"],"referenceClock":clock,"target":target,
           "clocks":{clock:{"referenceClock":clock,"calibrationId":"same-boot-and-clock-at-both-probes",
                           "referenceMinusLocalNs":0,"maxErrorNs":1,"sampleIntervalNs":1}},
           "durableLedger":[],"destinationObservations":[],"isolatedRestores":[],"attempts":[]}
    # Only the outage cohort is scored. Each denial below is independently established
    # even though this backup-worker story does not perform full plaintext disaster recovery.
    for commit in case["commits"]:
        row=next(r for r in case["reconciled"]["source"] if r["operation_id"]==commit["operationId"])
        if commit["bootID"]!=probe["bootID"] or row["seq"] in probe["versions"]:
            raise ValueError("missing-version timing observation has wrong boot or locator")
        key=[row["source_id"],row["vault_result"],row["item_id"],row["version"],row["operation_id"]]
        material="version-manifest-"+str(row["seq"])
        t0={"id":"source-commit-"+key[4],"basis":"commit-bracket","clock":clock,
            "loNs":commit["commitLoMonoNs"],"hiNs":commit["commitHiMonoNs"]}
        refs=case["reconciled"]["destinationRead"]["versions"][str(row["seq"])]["objects"]
        run["durableLedger"].append({"key":key,"group":"fault","durableCommit":t0,
                                     "requiredMaterials":[material]+[r["kind"]+"-"+r["sha256"] for r in refs]})
        run["destinationObservations"].append({"key":key,"target":target,"independentReader":True,
            "missing":{"material":material,"observed":{"id":"offline-catalog-"+str(row["seq"]),
                       "clock":clock,"loNs":probe["startMonoNs"],"hiNs":probe["endMonoNs"]}}})
        for event in case["afterLateResponse"]["events"]:
            if event["seq"]==row["seq"] and event["event"]=="attempt" and int(event["detail"])>1:
                run["attempts"].append({"key":key,"outcome":"replay","attempt":int(event["detail"])})
    report=evaluate(run)
    assert report["groups"]["fault"]["fail"]==3
    assert all("confirmed-missing-after-deadline" in r["reasons"] for r in report["rows"])
    return {"inputs":run,"judgements":report}


if __name__=="__main__":
    print(json.dumps(check(json.load(sys.stdin))))
