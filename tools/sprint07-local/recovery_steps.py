"""Complete the online denial checks and recover each committed version with only the backup."""
import json
import shutil
from browser_steps import canonical, devices, digest, files, item, management_api, management_login, newtab, page, revoke, beta_session, stack_cli, document_browser
from reader_host import checkpoint, descriptor, spki


def recovery(t,a,b):
    s=t.stack
    bad=management_login(a,t.url,s,t.secret+"-wrong",positive=False)
    wrong=management_api(bad,"/management/devices")[0]
    anonymous=newtab(b,t.url)
    anon=management_api(anonymous,"/management/devices")[0]
    assert wrong==anon==403,(wrong,anon)
    page(b,"devices.html")
    live=beta_session(b,s,t.login_id)
    assert live["device"]==t.B["signing"] and live["version"]==2
    admin=management_login(a,t.url,s,t.secret)
    receipt=revoke(a,admin,s,t.secret,t.A["signing"],t.B["signing"],t.pins["origin"])
    denied=b.js("postRevocationChecks()")
    assert denied==dict(read=403,write=403,renew=403),denied
    after=item.verify_source(s)
    assert after==t.e["AC02"]["sourceFeedBefore"]
    directory=devices.database(s)
    assert sorted(map(tuple,directory["devices"]))==sorted([(t.A["signing"],"active"),(t.B["signing"],"revoked")])
    verified,public,base=checkpoint(t.backup)
    assert verified["cut"]==4 and verified["signerSha256"]==t.backup.binding()["signerSha256"]
    e=t.e["AC03"]=dict(wrongManagement=wrong,anonymousManagement=anon,wrongPage=bad.state(),betaBefore=live,
          revocation=receipt,betaAfter=denied,feedAfter=after,directory=directory,checkpoint=verified,base=base,reads=[])
    t.finish_browser(a);t.finish_browser(b)
    registry=t.e["AC02"]["after"]["backend"]["volumes"]["/registry"]
    primary=t.backup.c["sourceVolume"]
    assert registry!=primary!=t.backup.c["archiveVolume"]
    v=files.ObservedVerifier(t.work/"verifier",t.name+"-reader",registry,spki(t.A["key"]),t.pins["source"],t.pins["vault"],0,
            valid_seconds=900,extension_origin=t.extension,wire_markers=[t.logins[0]["fields"]["password"],t.logins[1]["fields"]["username"]])
    pins=t.clean.enter_context(v)
    state=v.refresh()
    assert state["status"]=="active" and v.device==t.A["signing"]
    trust=descriptor(pins,t.pins,v.device,verified,public,base)
    shutil.copyfile(t.package/"chromium.zip",t.work/"initial.zip")
    e["readerPackage"]=stack_cli.documents.package(t.package,trust)["chromium.zip"]
    br=document_browser(t,True)
    try:
        pinned=files.action(br,"pin",{**devices.inputs(s,t.secret),"item":t.login_id})
        assert pinned.get("baseline")==base["sha256"] and pinned["device"]==t.A["signing"],pinned
    finally:t.finish_browser(br)
    e.update(registry=registry,primary=primary,deviceStatus=state,readerPins=pinned,backup=t.topology(t.name+"-backup"))
    t.backup.run("stop","-t","1","worker","snapshot")
    sources=[row["container"] for row in t.e["AC02"]["after"].values()]
    t.docker("stop","-t","1",*sources)
    def active():
        return t.docker("ps","-q","--filter","volume="+primary).splitlines()
    e["sourceRunningAfterStop"]=list(t.topology(t.name))
    e["activePrimaryMountsBefore"]=active()
    assert not e["sourceRunningAfterStop"] and not e["activePrimaryMountsBefore"]
    export=t.work/"export"
    listing=stack_cli.export_backup(t.config,export)
    archive=export/"portable"
    e["exportAfterIsolation"]=listing
    e["versions"]=[json.loads((archive/"versions"/(str(i)+".json")).read_bytes()) for i in range(1,5)]
    t.save()
    print("AC03 primary isolated; exported from independent backup",flush=True)
    br=document_browser(t,False)
    try:
        e["archiveSelection"]=br.attach_dir(archive)
        for seq,row in enumerate(after,1):
            rev=row["version"]
            dest=t.work/("restored-"+str(seq))
            files.download_dir(br,dest)
            r=files.action(br,"restore",{"master":t.secret,"item":row["id"],"version":rev,"seq":seq})
            assert r.get("operationId")==row["operationId"] and (r["item"],r["version"],r["seq"])==(row["id"],rev,seq),r.get("error")
            assert r["manifest"]==base["manifest"]["versions"][seq-1] and r["device"]==v.device and r["extractable"] is False
            assert r["finish"]["action"]=="read-complete"
            if seq<=2:
                answer=t.logins[rev-1];plain=canonical(answer)
                download=files.downloaded(dest,dict(name=row["id"]+"-v"+str(rev)+".json",length=len(plain),sha256=digest(plain)))
                assert json.loads((dest/download["name"]).read_bytes())==answer and r["recordSha256"]==download["sha256"]
            else:
                _,answer,title=t.docs[rev-1]
                files.same(r["file"],answer)
                download=files.downloaded(dest,answer)
                assert r["fieldsSha256"]==digest(canonical({"title":title}))
            e["reads"].append(dict(result=r,download=download))
        e["activePrimaryMountsAfter"]=active();assert not e["activePrimaryMountsAfter"]
        e["readerWire"]=v.wire_receipt()
        assert {r["path"] for r in e["readerWire"]["requests"]}>={"/challenge","/approve","/finish"}
        assert not sum(r["hits"] for r in e["readerWire"]["requests"])
        e["signedReceipts"]=v.signed_receipts()
        assert len(e["signedReceipts"]["completed"])==4
    finally:t.finish_browser(br)
    t.save()
    print("AC03 verified all four original operations and downloaded answers",flush=True)

