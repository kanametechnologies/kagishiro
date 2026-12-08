"""Cross-check the independently observed SP06-09 evidence without installing a stack."""
import hashlib
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parents[2]/"clients/shared/vault-export"


def review(path):
    row=json.loads(path.read_bytes())
    a,b,c=[row[key] for key in ("AC01","AC02","AC03")]
    expected=row["expected"]
    assert len(expected)==len({r["id"] for r in expected})==11 and len({r["type"] for r in expected})==8
    assert row["excludedTombstone"] not in {r["id"] for r in expected}
    assert a["preview"]["scope"]["active"]==len(expected) and a["preview"]["scope"]["deleted"]==1
    assert a["selectedPathMatched"] and a["preview"]["format"]=="kagishiro-encrypted-export-v1"
    assert {r["case"]:r["reason"] for r in a["denied"]}=={
        "cancelled":"cancelled","wrong-password":"original-master-password-required","expired":"expired-confirmation",
        "substituted-policy-and-password":"original-master-password-required"}
    assert all(not r["outputExists"] for r in a["denied"]+[a["concurrent"]])
    assert a["concurrent"]["reason"]=="vault-changed-preview-again"
    assert b["network"]=="none" and b["sourceVolumeMounts"]==b["sourceContainers"]==b["devicesSecretsMounted"]==0
    assert b["valid"]==expected and b["retry"]==c["retryExpected"]
    assert [r["id"] for r in b["retry"]]==[r["id"] for r in expected]
    changes=[(x,y) for x,y in zip(expected,b["retry"],strict=True) if x!=y]
    assert len(changes)==1 and changes[0][0]["type"]=="secure-note" and (changes[0][0]["version"],changes[0][1]["version"])==(2,3)
    files={(r["id"],r["version"],f["slot"],f["bytes"],f["sha256"]) for r in expected for f in r["files"]}
    assert files=={(v["item"],v["version"],v["slot"],v["bytes"],v["sha256"]) for v in b["bytesFromReader"]}
    assert sorted(f[3] for f in files)==[4096,4096,104857600] and len({f[-1] for f in files})==3
    assert len({f["name"] for r in expected for f in r["files"]})==1
    assert {r["reason"] for r in b["refusals"].values()}=={
        "invalid-device-signature","wrong-password-or-record-authentication","untrusted-export-device"}
    assert len(b["refusals"])==4 and all(not r["delivered"] for r in b["refusals"].values())
    assert c["enospc"]["errno"]==28 and not c["enospc"]["finalPathExists"] and c["enospc"]["partialFilesAfterError"]==0
    digest=a["sha256"]
    assert c["existingSha256"]==c["enospc"]["priorSha256"]==digest and c["retrySha256"]!=digest
    assert [r["processExitCode"] for r in c["crashes"]]==[82,83]
    for crash in c["crashes"]:
        assert crash["partialBytes"]>0 and crash["publicRead"]=="unpublished-export"
        assert crash["partialMarkerHits"]==0 and not crash["finalPathExists"] and crash["previousSha256"]==digest
    assert c["afterRetryFiles"]==["existing.kgx","retry.kgx"] and not any(c["publishedMarkerHits"].values())
    if path.name=="final.json":
        assert a["expiredAtPublish"]["reason"]=="expired-confirmation" and not a["expiredAtPublish"]["outputExists"]
        assert a["expiredAtPublish"]["completedSourceScans"]==3 and a["expiredAtPublish"]["temporaryFilesAfter"]==0
        observed=c["localWriteScope"]
        assert observed["preexistingFilesOutsideDestination"]>0
        assert observed["changedOrAddedOutsideDestination"]==observed["cwdEntriesAfter"]==observed["tempEntriesAfter"]==0
        assert row["sourceSha256LF"]=={p.name:hashlib.sha256(p.read_bytes().replace(b"\r\n",b"\n")).hexdigest() for p in SOURCE.glob("*.py")}
    return dict(project=row["project"],items=len(expected),types=8,fields=sum(len(r["fields"]) for r in expected),
                customFields=sum(len(r["custom"]) for r in expected),attachments=len(files),readRefusals=len(b["refusals"]),
                crashCases=len(c["crashes"]),approvedSha256=digest,existingSha256AfterRetry=c["existingSha256"])


if __name__=="__main__":
    if not __debug__:
        raise ValueError("enable assertions")
    for filename in ("acceptance.json","write-scope.json","final.json"):
        print(json.dumps(review(HERE/filename)))
