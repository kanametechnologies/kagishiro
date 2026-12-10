"""Exercise the real file page, restore authority and exact same-name download bytes."""
import json

from sp0707_runner import (action,audit,cd,doc_page,documents,download_dir,downloaded,open_version,
                 ObservedVerifier,privacy_scan,same,select,sha,verify)
from reader_host import checkpoint,descriptor


def verify_files(t,folder,markers,vectors,binary,profile,target,extension,der,clean,e):
    inputs=lambda:cd.inputs(t.stack,t.secret)
    ext=(target/"chromium").resolve()
    a,b,limit,over=vectors
    br=doc_page(binary,profile,ext,True);clean.callback(lambda:br.__exit__() if br.proc.poll() is None else None)
    def save(vec,title=None):
        select(br,vec[0]);fields=inputs()
        if title:fields["title"]=title
        r=action(br,"save",fields);assert "error" not in r,r
        same(r["file"],vec[1]);return r
    v1=save(a,"合成文件");v2=save(b)
    item=v1["id"];assert v2["id"]==item and [v1["version"],v2["version"]]==[1,2]
    d=folder/"current";download_dir(br,d)
    current=action(br,"read",inputs());assert current.get("item")==item and current["version"]==2,current
    same(current["file"],b[1]);downloaded(d,b[1])
    reader=t.login();reads=[]
    for i,vec in enumerate((a,b),1):
        path=folder/("native-reader-"+str(i));row=open_version(reader,item,i,path)
        same(row["attachments"][0],vec[1]);assert sha(path)==vec[1]["sha256"]
        reads.append({"item":item,"version":i,"name":row["attachments"][0]["name"],"length":path.stat().st_size,"sha256":sha(path)})
    e["AC01"]={"writes":[v1,v2],"current":current,"download":downloaded(d,b[1]),"independent":reads,
               "independentDevice":reader.device}
    assert reader.device!=e["device"]["signing"]
    print("AC01 Chrome and independent reader verified both versions",flush=True)
    v3=save(limit);assert v3["id"]==item and v3["version"]==3,v3
    d=folder/"large";download_dir(br,d)
    got=action(br,"read",inputs());assert got.get("version")==3,got
    same(got["file"],limit[1])
    def gateway_wire():
        return json.loads(t.stack.compose("exec","-T","backend",verify.PY,"-Bc",
                          "from pathlib import Path;print(Path('/tmp/file-wire.json').read_text())"))
    def mutations():
        rows=gateway_wire()["requests"]
        return sum(r["method"] in ("PUT","POST") and r["path"].startswith("/files/") for r in rows)
    e["AC02"]={"accepted":v3,"download":downloaded(d,limit[1]),"before":audit(t),
               "fileMutationsBefore":mutations(),"cases":[]}
    for label,vec,btn,expected in [("over",over,"save",{"error":"單檔上限為 100 MiB"}),("cancel",a,"cancel",{"state":"cancelled"}),
                                  ("lock",b,"lock",{"state":"locked"})]:
        select(br,vec[0]);row=action(br,btn)
        assert row==expected,row
        after=audit(t);assert after==e["AC02"]["before"]
        count=mutations();assert count==e["AC02"]["fileMutationsBefore"]
        e["AC02"]["cases"].append({"case":label,"selectedBytes":vec[1]["length"],"result":row,"feed":after,
                                  "fileMutations":count})
    print("AC02 full 100 MiB download and negative cases verified",flush=True)
    br.__exit__()
    # Ask the source for the cut, then have the independent reader verify every member against that fixed cut.
    verified,archive_public,receipt=checkpoint(t.backup)
    assert verified["cut"]==3 and archive_public==t.public
    v=ObservedVerifier(folder/"verifier-chrome",t.project+"-chrome-dr",t.study["directory"]["liveVolume"],der,
                       t.study["scope"]["source"],t.c["vault"],t.study["directory"]["revision"],valid_seconds=900,
                       extension_origin=extension,wire_markers=markers)
    pins=clean.enter_context(v)
    registry=v.refresh();assert registry["status"]=="active" and v.device==e["device"]["signing"]
    trust=descriptor(pins,{**t.study["scope"],"deployment":t.c["identity"]["deployment"]},
                     v.device,verified,archive_public,receipt)
    e["readerPackage"]=documents.package(target,trust)["chromium.zip"]
    br=doc_page(binary,profile,ext,True)
    try:
        pinned=action(br,"pin",{**inputs(),"item":item});assert pinned.get("baseline")==receipt["sha256"],pinned
    finally:br.__exit__()
    manifest,archive=t.archive("portable")
    rows=[json.loads((archive/"versions"/(str(i)+".json")).read_bytes()) for i in (1,2)]
    database=audit(t)
    marks=[m.encode() for m in markers]
    scan=privacy_scan(t,archive,marks)
    wire=gateway_wire()
    assert wire["requests"] and sum(r["hits"] for r in wire["requests"])==0
    primary=t.c["volume"]
    def mounts():
        return verify.command(verify.DOCKER+["ps","-q","--filter","volume="+primary]).splitlines()
    t.cc("stop","-t","1","worker","snapshot","source-clock","archive-clock")
    source_containers=verify.command(verify.DOCKER+["ps","-q","--filter","label=com.docker.compose.project="+t.project]).splitlines()
    assert source_containers
    verify.command(verify.DOCKER+["stop","-t","1",*source_containers])
    before=mounts();assert not before,before
    e["AC03"]={"pins":pinned,"registry":registry,"verifiedCut":verified,"scope":t.study["scope"],
               "primary":primary,"activePrimaryMountsBefore":before,"sourceScan":scan,
               "gatewayWire":wire,"archiveInventory":manifest,"reads":[]}
    print("AC03 source stopped; zero live primary mounts",flush=True)
    br=doc_page(binary,profile,ext,False)
    try:
        select_mode=br.attach_dir(archive)
        e["AC03"]["archiveSelection"]=select_mode
        for i,(vec,receipt) in enumerate(zip((a,b),rows),1):
            d=folder/("recovered-"+str(i));download_dir(br,d)
            r=action(br,"restore",{"item":item,"version":i,"seq":i,"master":t.secret})
            assert r.get("version")==i and r["item"]==item and r["device"]==v.device and not r["extractable"],r
            assert r["manifest"]==receipt["sha256"] and r["finish"]["action"]=="read-complete"
            same(r["file"],vec[1])
            _,db_item,version,op,_=database[i-1]
            assert db_item==item and version==i and op==e["AC01"]["writes"][i-1]["operationId"]
            assert receipt["manifest"]["operation"]==op,receipt["manifest"].keys()
            e["AC03"]["reads"].append({"operationId":op,"result":r,"download":downloaded(d,vec[1])})
        e["AC03"]["activePrimaryMountsAfter"]=mounts();assert not e["AC03"]["activePrimaryMountsAfter"]
        events=v.wire_receipt()
        assert events["requests"] and sum(r["hits"] for r in events["requests"])==0
        assert {r["path"] for r in events["requests"]}>={"/challenge","/approve","/finish"}
        e["AC03"]["readerWire"]=events
        e["AC03"]["signedReceipts"]=v.signed_receipts()
    finally:br.__exit__()
    print("AC03 fixed v1 and v2 downloads and read-complete receipts verified",flush=True)

