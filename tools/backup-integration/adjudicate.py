"""Join UI receipts, durable events, independent signed reads and isolated plaintext oracles."""
import argparse
import hashlib
import json
import sys
from decimal import Decimal
from pathlib import Path

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"backup-timing"))
from judge import evaluate


def sha(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()).hexdigest()


def assess(data):
    src=data["sourceClock"]
    arc=data["archiveClock"]
    boot=src[0]["boot"]
    assert arc[0]["boot"]==boot and arc[0]["baseline"]==data["archive"]["baselines"]["0"]["sha256"]
    assert data["cleaned"] and data["isolation"]["before"]==data["isolation"]["after"]
    assert data["isolation"]["sourceContainers"]==data["isolation"]["originalRequests"]==data["isolation"]["runningMounts"]==0
    target=data["project"]+"/archive"
    clock="linux-monotonic-"+boot
    def obs(label, interval):
        return {"id":label,"clock":clock,"loNs":interval[0],"hiNs":interval[1]}
    run=dict(schema="kagishiro/backup-timing/1",referenceClock=clock,target=target,runId=data["project"],
        clocks={clock:dict(referenceClock=clock,referenceMinusLocalNs=0,maxErrorNs=1,calibrationId=boot,sampleIntervalNs=25_000_000)},
        durableLedger=[],destinationObservations=[],isolatedRestores=[],attempts=[])
    reads={r["operation"]:r for r in data["reads"]}
    samples={r["seq"]:r for r in arc[1:]}
    archive=data["archive"]["versions"]
    jobs=data["progress"]["jobs"]
    events=data["sourceEvents"]["events"]
    writes=data["writes"]
    assert len(reads)==len(jobs)==len(events)==len(writes)==len(src)-1
    assert len(archive)==len(samples)
    prefix=["baseline/"+arc[0]["baseline"]]
    rows=[]
    for w,s,e,job in zip(writes,src[1:],events,jobs,strict=True):
        seq,op=s["seq"],s["operation"]
        key=[data["scope"]["source"],data["scope"]["vault"],w["item"],w["version"],op]
        assert key[0]==e["source_id"] and w["operation"]==e["operation_id"]==job["op"]==op
        assert (w["item"],w["version"],seq)==(s["item"],s["version"],e["seq"])==(job["item"],job["version"],job["seq"])
        assert e["ciphertext_sha256"]==s["sha256"]==job["item_sha"]==w["receipt"]["ciphertextSha256"]
        r=reads[op]; assert (r["seq"],r["item"],r["version"])==(seq,*key[2:4])
        source={"key":key,"group":w["group"],"durableCommit":{**obs("commit-"+op,s["bounds"]),"basis":"commit-bracket"},
                "expectedContentSha256":sha(w["expected"])}
        dest={"key":key,"target":target,"independentReader":True}
        restored={"key":key,"target":target,"isolated":True,"isolationId":data["sourceProject"]+"-removed",
                  "id":"browser-"+op,"elapsedNs":r["restoreNs"]}
        material="version/"+str(seq)
        prefix.append(material)
        required=[*prefix,"item/"+s["sha256"],"keywrap/owner-slot/1"]
        if w["size"] is not None: required.append("attachment/file/"+str(w["version"]))
        source["requiredMaterials"]=required
        if str(seq) in archive:
            seen=samples[seq]; m=seen["body"]
            a=archive[str(seq)]
            assert m["schema"]=="kagishiro-backup-version-v1" and m["source"]==key[0] and m["vault"]==key[1]
            assert [m["item"],m["version"],m["operation"]]==key[2:] and sha(m)==a["sha256"]==seen["manifest"]==r["manifest"]==job["intended_sha"]==job["receipt_sha"]
            assert a["objects"]==m["objects"]
            refs={o["kind"]:o for o in a["objects"]}
            assert len(refs)==len(a["objects"]) and refs["item"]["sha256"]==s["sha256"] and refs["item"]["revision"]==key[3]
            assert refs["keywrap"]["name"]=="owner-slot" and refs["keywrap"]["revision"]==1
            assert ("attachment" in refs)==(w["size"] is not None)
            if "attachment" in refs:
                att=refs["attachment"]
                assert att["name"]=="file" and att["revision"]==key[3] and att["size"]==w["size"]+28
            dest["complete"]=dict(manifest=seen["manifest"],materials=required,basis="last-missing-to-first-complete",
                                  observed=obs("archive-"+op,seen["bounds"]))
            if data["mode"]=="capacity":
                # Its object subtree is a deliberately bounded tmpfs. Retain the real
                # read times but leave durable T1 unknown, even after the space is freed.
                dest["complete"]["basis"]="bounded-tmpfs-read"
            assert r["visible"] and r["fieldsDelivered"]==4
            got={"fields":r["fieldHashes"],"attachments":r["attachments"]}
            restored.update(actualKey=[m["source"],m["vault"],m["item"],m["version"],m["operation"]],
                            contentSha256=sha(got),result="read",manifest=r["manifest"])
        else:
            assert data["mode"]=="before" and not r["visible"] and not r["fieldsDelivered"] and not r["attachments"]
            restored.update(result="confirmed-missing-version",inventorySnapshot=sha(archive))
        absent=(data.get("outageCatalog") if w["group"]=="fault" and data["mode"] in ("before","after","capacity")
                else data.get("missingFinal",{}).get("observed") if w.get("scenario")=="last-required-manifest" else None)
        if absent:
            assert seq not in absent["catalog"]["versions"] and absent["boot"]==boot
            dest["missing"]=dict(material=material,observed=obs("catalog-missing-"+op,[absent["start"],absent["end"]]))
            if "complete" in dest:
                dest["complete"]["observed"]["loNs"]=max(dest["complete"]["observed"]["loNs"],absent["start"])
        run["durableLedger"].append(source)
        run["destinationObservations"].append(dest)
        run["isolatedRestores"].append(restored)
        rows.append(dict(seq=seq,operation=op,matrixRound=w.get("matrixRound"),sizeBytes=w["size"],
                         scenario=w.get("scenario",data["mode"]),preuploadToSaveReadyNs=w.get("selectionToSaveReadyNs"),
                         selectToPrimaryReplyNs=w.get("selectionToWriteReplyNs")))
    if race:=data.get("competition"):
        losers=[r for r in race if r["status"]==409]
        assert len(losers)==1 and losers[0]["operation"] not in reads
        winner=next(w for w in writes if w.get("scenario")=="concurrent-winner")
        run["attempts"]=[{"key":[data["scope"]["source"],data["scope"]["vault"],winner["item"],winner["version"],losers[0]["operation"]],
                          "outcome":"conflict"}]
    verdict=evaluate(run)
    assert not verdict["inventoryDiagnostics"]
    return {"sourceProject":data["sourceProject"],"mode":data["mode"],"format":data["format"],
            "input":run,"verdict":verdict,"versionIndex":rows}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder",type=Path)
    args=parser.parse_args()
    outputs={}
    for tag in ("web-matrix","extension-matrix","web-before","web-after","capacity-ui"):
        file=args.folder/(tag+".json")
        outputs[tag]=assess(json.loads(file.read_bytes()))
    path=args.folder/"timing.json"
    with path.open("x",encoding="utf-8") as stream:
        json.dump(outputs,stream,ensure_ascii=False,indent=2)
    with (args.folder/"versions.md").open("x",encoding="utf-8") as stream:
        stream.write("# 逐版驗收清冊\n\n由原操作 ID 對照 UI、來源事件、目的清單與隔離讀回。[判讀器輸入與結果](./timing.json)\n")
        for tag,run in outputs.items():
            verdicts={r["key"][-1]:r for r in run["verdict"]["rows"]}
            stream.write(f"\n## {tag}\n\n[此輪原始觀測](./{tag}.json)\n\n")
            stream.write("| 序位 | 版本 | 情境 | 附件 | 原操作 ID | 延遲下界（秒） | 延遲上界（秒） | 固定版讀回 | 五秒判定 |\n")
            stream.write("| ---: | ---: | --- | --- | --- | ---: | ---: | --- | --- |\n")
            for i in run["versionIndex"]:
                r=verdicts[i["operation"]]
                duration=r["delayBoundsNs"]
                times=("—","—") if duration is None else tuple(str(Decimal(v)/Decimal(10**9)) for v in duration)
                if duration is None and r["missingObservationId"]:
                    dest=next(x for x in run["input"]["destinationObservations"] if x["key"]==r["key"])
                    lo=dest["missing"]["observed"]["loNs"]-1-r["t0BoundsNs"][1]
                    times=(str(Decimal(lo)/Decimal(10**9))+"（仍缺）","—")
                size="無" if i["sizeBytes"] is None else str(i["sizeBytes"]//(1024**2))+" MiB"
                scenario="矩陣 "+str(i["matrixRound"]) if i["matrixRound"] else {
                    "matrix":"連續修改","concurrent-winner":"競爭勝方","last-required-manifest":"最後清單晚到",
                    "before":"補傳前隔離","after":"補傳後隔離","capacity":"限容目的地"}[i["scenario"]]
                fixed="內容吻合" if r["fixedVersionRestored"] else "切點缺版"
                status={"pass":"通過","fail":"失敗","insufficient":"證據不足"}[r["status"]]
                stream.write(f"| {i['seq']} | v{r['key'][3]} | {scenario} | {size} | `{i['operation']}` | {times[0]} | {times[1]} | {fixed} | {status} |\n")
    for k,run in outputs.items():
        print(k,{g:[row[s] for s in ("pass","fail","insufficient")] for g,row in run["verdict"]["groups"].items()})

if __name__=="__main__":
    main()
