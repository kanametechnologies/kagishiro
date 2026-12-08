"""Recompute both local acquisition, backup-deadline and readback reports without Rancher."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import sys
from zipfile import ZipFile

HERE=Path(__file__).resolve().parent


def review(path):
    record=json.loads(path.read_bytes())
    rows=record["versions"]
    src,dst=[record["observedClock"][k] for k in ("source","destination")]
    assert len(rows)==10 and len({r["operation"] for r in rows})==10
    assert record["activeSourceMounts"]==0 and record["workerStopped"] and record["originalLoginStopped"]
    assert record["devices"][0]!=record["devices"][1] and record["sourceVolume"]!=record["archiveVolume"]
    assert src[0]["boot"]==dst[0]["boot"]==record["clockBoot"] and record["clockErrorAllowanceNs"]==2
    assert [r["bytes"] for r in rows[::2]]==[0,4096,10*1024**2,25*1024**2,100*1024**2]
    for earlier,later in zip(rows[::2],rows[1::2],strict=True):
        assert (earlier["version"],later["version"])==(1,2)
        assert earlier["item"]==later["item"] and earlier["filenameSha256"]==later["filenameSha256"]
        if earlier["bytes"]:
            assert earlier["plaintextSha256"]!=later["plaintextSha256"]
    assert {"identity","document"}=={r["role"] for r in rows}
    for q in record["rejectedReads"].values():
        assert q["filesDelivered"]==0 and q["error"] in {"object-integrity","version-chain","missing-attachment"}
    intr=record["interruption"]
    assert intr["declared"]>intr["sent"] and intr["commitHttp"]==409 and intr["reason"]=="source-material-incomplete"
    assert intr["recoverableSeqsBeforeRetry"]==[1,2] and intr["retryHttp"]==200 and intr["receiptEqual"]
    assert intr["versionRowsForRetriedOperation"]==1
    assert all(record["markerScan"][k]["hits"]==0 for k in ("source","wire","archive","logs"))
    if path.name in {"verification.json","final.json"}:
        assert intr["genericWriteWithoutFileReferenceHttp"]==409
    if path.name=="final.json":
        with ZipFile(HERE / "accepted-sources.zip") as sources:
            assert record["codeSha256LF"] == {
                name: hashlib.sha256(sources.read(name)).hexdigest() for name in sources.namelist()
            }
        compat=record["legacyCompatibility"]
        assert [compat[k]["version"] for k in ("legacyV3","newLoginV4","fileV5")]==[3,4,5]
        assert compat["finalVersion"]==5 and compat["replayHttp"]==200 and compat["identicalReceipt"]
        assert compat["changedReplayHttp"]==compat["omitCurrentFileRefHttp"]==409
    verified=[]
    for n,(row,s,d) in enumerate(zip(rows,src[1:],dst[1:],strict=True),1):
        obs=row["timing"]
        read=row["isolatedRead"]
        body=d["body"]
        assert s["seq"]==d["seq"]==body["seq"]==read["seq"]==row["seq"]==n
        assert s["operation"]==body["operation"]==row["operation"]
        assert s["item"]==body["item"]==row["item"]==read["item"]
        assert s["version"]==body["version"]==row["version"]==read["version"]
        assert body["vault"]==record["scope"]["vault"] and body["source"]==record["scope"]["source"]
        refs={v["kind"]:v for v in body["objects"]}
        assert set(refs)=={"attachment","keywrap","item"}
        assert refs["item"]["sha256"]==s["sha256"]==row["itemCipherSha256"]
        assert refs["attachment"]==dict(kind="attachment",name=row["slot"],revision=row["version"],
                                        size=row["bytes"]+28,sha256=row["ciphertextSha256"])
        assert d["manifest"]==read["manifest"] and read["authority"]==["restore-challenge","allowed","read-complete"]
        assert row["primaryRead"]["matchedAllPrivateFields"] and row["primaryRead"]["sha256"]==row["plaintextSha256"]==read["sha256"]
        assert read["length"]==row["primaryRead"]["length"]==row["bytes"] and read["filenameSha256"]==row["filenameSha256"]
        assert read["type"]==row["role"]
        bounds=[max(0,d["bounds"][0]-s["bounds"][1]-2),d["bounds"][1]-s["bounds"][0]+2]
        assert obs["sourceNs"]==s["bounds"] and obs["readyNs"]==d["bounds"] and obs["commitToBackupBoundsNs"]==bounds
        status="pass" if bounds[1]<=5_000_000_000 else "fail" if bounds[0]>5_000_000_000 else "insufficient"
        assert row["status"]==status
        verified.append([path.stem,n,row["bytes"],row["version"],row["operation"],obs["selectToReadyNs"],
                         *bounds,obs["primaryOpenNs"],obs["isolatedOpenNs"],status])
    return verified


if __name__=="__main__":
    if not __debug__:
        raise SystemExit("enable assertions")
    parser=argparse.ArgumentParser()
    parser.add_argument("paths",nargs="*",type=Path,default=[HERE/n for n in ("run.json","verification.json","final.json")])
    args=parser.parse_args()
    writer=csv.writer(sys.stdout,lineterminator="\n")
    writer.writerow(["run","seq","bytes","version","operation","select_to_ready_ns","commit_to_backup_lower_ns",
                     "commit_to_backup_upper_ns","primary_open_ns","isolated_open_ns","five_second_status"])
    for path in args.paths:
        writer.writerows(review(path))
