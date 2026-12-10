"""Review the published SP07-07 receipts without starting Rancher or Chrome."""
import argparse
import hashlib
import json
from pathlib import Path
from verify_signatures import verify

HERE=Path(__file__).resolve().parent


def review(path):
    r=json.loads(path.read_bytes())
    a=r["answers"]
    if "oracleSha256" in r:
        oracle=path.with_name("expected-files.json").read_bytes()
        assert hashlib.sha256(oracle).hexdigest()==r["oracleSha256"]
        expected=json.loads(oracle)
        assert (expected["run"],expected["prepared"],expected["answers"])==(r["run"],r["started"],a)
    one,two,three=[r[k] for k in ("AC01","AC02","AC03")]
    writes=one["writes"]
    item=writes[0]["id"]
    def check_file(observed,wanted):
        assert all(observed[key]==wanted[key] for key in ("name","length","sha256"))
    assert a[0]["name"]==a[1]["name"] and a[0]["sha256"]!=a[1]["sha256"]
    assert one["independentDevice"]!=r["device"]["signing"] and not r["device"]["signExtractable"]
    for i,row in enumerate(writes,1):
        assert (row["id"],row["version"])==(item,i)
        check_file(row["file"],a[i-1])
        reading=one["independent"][i-1]
        assert (reading["item"],reading["version"])==(item,i)
        check_file(reading,a[i-1])
    assert (one["current"]["item"],one["current"]["version"])==(item,2)
    check_file(one["download"],a[1])
    assert (two["accepted"]["id"],two["accepted"]["version"])==(item,3)
    assert [x["length"] for x in a[2:]]==[100*1024**2,100*1024**2+1]
    check_file(two["download"],a[2])
    assert two["fileMutationsBefore"]==6
    assert len(two["before"])==3 and [(x[0],x[1],x[2]) for x in two["before"]]==[(i,item,i) for i in (1,2,3)]
    for case,response in zip(two["cases"],[{"error":"單檔上限為 100 MiB"},{"state":"cancelled"},{"state":"locked"}],strict=True):
        assert case["result"]==response and case["feed"]==two["before"] and case["fileMutations"]==6
    assert three["activePrimaryMountsBefore"]==three["activePrimaryMountsAfter"]==[]
    assert three["registry"]["status"]=="active" and three["pins"]["cut"]==3
    assert three["pins"]["baseline"]==three["verifiedCut"]["baselineSha256"]
    for i,row in enumerate(three["reads"],1):
        res=row["result"]
        assert row["operationId"]==writes[i-1]["operationId"]==two["before"][i-1][3]
        assert res["extractable"] is False and res["version"]==res["seq"]==i and res["item"]==item
        check_file(row["download"],a[i-1])
    verify(r)
    scan=three["sourceScan"];assert scan["source"]["files"] and scan["archive"]["files"]
    assert all(scan[k]["hits"]==0 for k in ("source","archive","logs"))
    for kind in ("gatewayWire","readerWire"):
        wire=three[kind];assert wire["markerSha256"]==scan["markerDigests"] and wire["requests"]
        for req in wire["requests"]:
            assert req["hits"]==req["inHits"]==req["outHits"]==0
    requests=three["gatewayWire"]["requests"]
    assert any(x["method"]=="PUT" and x["inBytes"]>a[2]["length"] and x["status"]==200 for x in requests)
    assert any(x["method"]=="GET" and x["outBytes"]>a[2]["length"] and x["status"]==200 for x in requests)
    assert all(not rows for rows in r["cleanup"].values())
    print("SP07-07 AC01, AC02, AC03 verified. Two device approvals and six signed reader receipts matched.")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("run",nargs="?",type=Path,default=HERE/"run.json")
    review(p.parse_args().run)
