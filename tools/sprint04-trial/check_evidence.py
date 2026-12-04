"""Independently join the two browser traces to the server events, durable rows and packaged bytes."""
import hashlib
import json
from pathlib import Path
import sys
import zipfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def correlate(run):
    item=run["itemId"]
    assert run["epochs"][0]["state"]["counts"]==[0,0,0,0]
    assert run["before"]["state"]==run["after"]["state"]
    assert run["pages"][0]["deviceJkt"]==run["pages"][1]["deviceJkt"]==run["deviceAfter"]["publicDeviceJkt"]
    assert run["before"]["state"]["linked"][0]["publicKeyJkt"]==run["deviceAfter"]["publicDeviceJkt"]
    view={v["label"]:v for v in run["views"]}
    wrong=view["wrong master after rebuild"]
    assert wrong["requestsSent"]==0 and not wrong["populated"] and not wrong["unlocked"]
    for label,version in (("v1 read","v1"),("v2 read","v2"),("recreated v2","v2"),("winner v3","v3")):
        assert view[label]["item-id"]==item and view[label]["version"]==version
        assert view[label]["fieldsSha256"]==run["expectedFieldsSha256"][version]
    operations=[]
    browser={e["op"]:e for tab in run["browserTraffic"] for e in tab["events"] if e["op"]}
    rows=run["after"]["rows"]
    assert [r[1] for r in rows]==[1,2,3] and rows[:2]==run["before"]["rows"]
    for period in ("before","after"):
        for r in run[period]["receipts"]:
            if r["op"] not in browser:
                continue
            req=browser[r["op"]]
            assert r["status"]==req["status"] and r["method"]==req["method"]
            if r["status"]==200:
                dbrow=rows[r["version"]-1]
                assert dbrow[0]==r["id"]==item and dbrow[3]==r["ciphertextSha256"]==req["sha256"]
                if r["method"]=="PUT": assert r["operationId"]==dbrow[2]==r["op"]
                layers={e["layer"] for e in run[period]["events"] if e["op"]==r["op"]}
                assert {"gateway","item-store"}<=layers
            operations.append({**r,"period":period,"ciphertextReceived":req["ciphertextReceived"]})
        assert run[period]["markerScan"]["logHits"]==run[period]["markerScan"]["sqliteHits"]==0
    assert len(operations)==len(browser)
    assert sum(e["status"]==403 for e in operations)==6
    assert sum(e["status"]==409 for e in operations)==1
    assert all(e["ciphertextReceived"]==0 for e in operations if e["status"]!=200)
    return {"project":run["project"],"item":item,"expectedFieldDigests":run["expectedFieldsSha256"],
            "volumeRows":rows,"joinedOperations":operations}


def main(directory):
    with zipfile.ZipFile(directory/"kagishiro-local-trial.zip") as bundle:
        assert bundle.testzip() is None
        for line in bundle.read("SHA256SUMS").decode().splitlines():
            fingerprint,filename=line.split("  ",1)
            assert sha(bundle.read(filename))==fingerprint
        summary={"story":"SP04-INT1","kitSha256":sha((directory/"kagishiro-local-trial.zip").read_bytes()),
                 "image":bundle.read("IMAGE-ID").decode().strip(),"runs":{}}
        for name,package in (("chrome","chromium"),("firefox","firefox"),("firefox-kit-review","firefox")):
            data=json.loads((directory/(name+".json")).read_bytes())
            assert data["packageSha256"]==sha(bundle.read("packages/"+package+".zip"))
            assert all(epoch["topology"]["backend"]["image"]==summary["image"] for epoch in data["epochs"])
            summary["runs"][name]=correlate(data)
    for name in ("web","web-review"):
        web=json.loads((directory/(name+".json")).read_bytes())
        assert web["before"]["volume"]==web["after"]["volume"] and web["before"]["rows"]==web["after"]["rows"]
        assert web["before"]["container"]!=web["after"]["container"] and web["v1DetailMatches"] and web["v2DetailMatches"]
        summary["runs"][name]={"project":web["project"],"item":web["after"]["rows"][0][0],"volumeRows":web["after"]["rows"]}
    assert len({r["project"] for r in summary["runs"].values()})==5
    target=directory/"operation-index.json"
    target.write_text(json.dumps(summary,indent=2)+"\n",encoding="utf-8")
    print("Joined all operations and verified packaged bytes:",target)


if __name__=="__main__":
    if not __debug__: raise SystemExit("enable assertions")
    main(Path(sys.argv[1]))
