"""Cross-check the published SP06-08 evidence without accessing any Vault."""
import argparse
from datetime import datetime
import json
from pathlib import Path


def verify(main,empty):
    assert main["project"]!=empty["project"] and main["source"]!=empty["source"]
    assert main["engine"].startswith("Rancher Desktop") and main["image"]==empty["image"]
    assert all(value=="pass" for value in main["verdicts"].values())
    fx=main["fixture"]
    assert fx["deviceA"]!=fx["deviceB"]
    assert fx["copyA"]!=fx["copyB"]
    assert len(main["negatives"])==4
    assert [n["processed"] for n in main["negatives"]]==[0]*4
    assert all(n["inventory"]==main["negatives"][0]["inventory"] for n in main["negatives"])
    assert main["negatives"][0]["inventory"]["managedCopyCount"]==2
    before,after=main["backupScope"]["immediate"],main["backupScope"]["afterExpiry"]
    due=next(c["retainUntil"] for c in before["managedCopies"] if c["selected"])
    timestamp=lambda key:datetime.fromisoformat(main["backupScope"][key]).timestamp()
    assert timestamp("beforeExpiryUTC")<due<=timestamp("afterExpiryUTC")
    assert before["pending"] and after["processed"]==1 and not after["pending"]
    assert main["backupScope"]["unselectedCopyOpened"] and not main["backupScope"]["directoryStillExists"]
    assert main["backupScope"]["original07Status"]["available"] is False
    assert main["itemScope"]["reconnectedRead"]["http"]==410 and main["itemScope"]["controlMatched"]
    assert [r["overwritten"] for r in main["itemScope"]["sourceBytes"]]==[True,True,False]
    assert main["attachmentScope"]["originalRoute"]["http"]==410 and not main["attachmentScope"]["fileOnPrimary"]
    assert main["attachmentScope"]["parentFieldsEqual"] and main["attachmentScope"]["parentVersion"]==2
    v=main["vaultScope"]
    cuts=[fx["original"],main["afterPartial"]["verifiedLatest"],v["restoredLatest"]]
    assert [c["cut"] for c in cuts]==[4,7,10] and [len(c["active"]) for c in cuts]==[3,3,0]
    for old,new in zip(cuts,cuts[1:]):
        assert new["history"][:old["cut"]]==old["history"]
    for file in (main["backupScope"]["beforeExpiryRead"],main["afterPartial"]["incrementalHistoricalAttachment"],
                 v["historicalArchiveFile"],v["offlineCopyFile"]):
        assert file["sha256"]==fx["initialFileSha256"] and file["length"]==4096
    assert v["previousBackend"]!=v["replacementBackend"] and v["requeryEqual"] and v["droppedFirstCompletedBody"]
    assert 0<v["partial"]["processed"]<v["result"]["processed"]==len(v["result"]["steps"])
    assert not v["result"]["pending"] and all(s["processed"]==1 for s in v["result"]["steps"])
    assert len(v["dailyAfterReconnect"])==4 and set(v["dailyAfterReconnect"].values())=={410}
    for scope in ["backupScope","attachmentScope","itemScope","vaultScope"]:
        plan=main[scope]["preview"]
        assert plan["incrementalArchive"]["physicalExpiry"] is None and plan["externalCopies"]["inventory"]=="unknown"
    extra=empty["emptyVault"]
    assert extra["preview"]["head"]=={} and extra["final"]["processed"]==2
    assert extra["bothManualCopiesRemoved"] and extra["secondRetirement"][0]==410
    return {"verdicts":main["verdicts"],"signedCuts":[c["cut"] for c in cuts],"emptyRetirement":"pass"}


if __name__=="__main__":
    args=argparse.ArgumentParser(description=__doc__)
    args.add_argument("main",type=Path)
    args.add_argument("empty",type=Path)
    opts=args.parse_args()
    if not __debug__:
        raise ValueError("assertions required")
    print(json.dumps(verify(json.loads(opts.main.read_bytes()), json.loads(opts.empty.read_bytes())),indent=2))
