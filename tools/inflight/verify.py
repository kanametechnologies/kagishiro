"""Run SP05-08 after the SP05-07 gate using an isolated local Rancher project and browser profiles."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import runpy
import secrets
import subprocess
import tempfile
import time
import uuid
from disaster import rehearse

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
CORE=ROOT/"core/enrollment/inflight"
bind=runpy.run_path(str(HERE/"build.py"),run_name="inflight_build")["bind"]
prev=runpy.run_path(str(ROOT/"tools/pair-delivery/verify.py"),run_name="accepted_delivery")
up=prev["upstream"]
sha=lambda data:hashlib.sha256(data).hexdigest()


class Project(prev["Project"]):
    def command(self,*args,body=None):
        r,p,d=(prev[name] for name in ("RANCH","PAIR","DELIVERY"))
        cmd=["docker","compose","-p",self.project]
        for f in (r/"compose.yaml",r/"trial.yaml",p/"compose.yaml",d/"compose.yaml",CORE/"compose.yaml",CORE/"acceptance.yaml"):
            cmd+=["-f",str(f)]
        return self.run(*cmd,*args,body=body)


def online(folder):
    port=up["free_port"]()
    p=Project(prev["IMAGE"],port)
    p.project="kg-inflight-"+secrets.token_hex(6)
    p.env.update(DOCKER_CONTEXT="default",INFLIGHT_SOURCE=str(CORE),DELIVERY_SOURCE=str(prev["DELIVERY"]))
    engine=p.run("docker","info","--format","{{.OperatingSystem}}")
    assert "Rancher Desktop" in engine and p.run("docker","image","inspect",prev["IMAGE"],"--format","{{.Id}}")==prev["DIGEST"]
    assert not p.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+p.project)
    origin="https://127.0.0.1:"+str(port)
    build=prev["builder"]["BASE"]["build"](folder/"artifacts",origin)
    p.env.update(PAIR_SOURCE=str(prev["PAIR"]),PAIR_AUTHORITY=str(build["native"]))
    report={"project":p.project,"engine":engine,"os":platform.platform(),"origin":origin,
            "image":prev["DIGEST"],"started":prev["now"]()}
    worker=None
    def ui(op,role="A",**args):
        print(op,role,flush=True)
        worker.stdin.write(json.dumps(dict(op=op,role=role,**args))+"\n");worker.stdin.flush()
        response=json.loads(worker.stdout.readline())
        if "error" in response:raise RuntimeError(f"{op} {role}: {response['error']} {response.get('at','')}")
        return response["value"]
    def request(label,**args):
        ui("request","B",label=label,item=item,**args)
    def result(label):
        return ui("result","B",label=label)
    def approve(role,sponsor):
        req=ui("start",role)["request"]
        for channel in ("sms","email"):
            code=p.inbox(channel,"receive",req)["code"]
            assert ui("confirm",role,ch=channel,request=req,code=code)["verified"]
        assert ui("pending",role,request=req)["state"]=="pending"
        shown=ui("details",role,request=req)
        chosen=ui("approve",sponsor,codes=p.admin("codes"),request=req,code=shown["code"])
        assert chosen["state"]=="approved" and chosen["binding"]==shown["binding"]
        assert ui("offer",sponsor,codes=p.admin("codes"),request=req)["offered"]
        return {"request":req,"approval":chosen["approval"],"signing":chosen["binding"]["signing"],"recipient":chosen["binding"]["recipient"]}
    def receive(role,inv):
        return ui("receive",role,request=inv["request"],approval=inv["approval"])
    def gate(op,kind,operation="next"):
        deadline=time.monotonic()+16
        while True:
            result=p.control("flow-"+op,{"kind":kind,"operation":operation})
            if op!="wait" or result["inside"] or time.monotonic()>=deadline:return result
            time.sleep(.05)
    try:
        p.command("up","-d","--wait","--wait-timeout","60")
        cfg=p.control("pair-trust")
        ext=bind(build,cfg)
        report.update(topology=p.topology(),scope=cfg["scope"],browserBuild=sha((ext.parent/"pair-chromium.zip").read_bytes()))
        worker=subprocess.Popen(["node",str(HERE/"browser.mjs")],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,encoding="utf8")
        master=secrets.token_urlsafe(24)
        chrome=Path(os.environ["ProgramFiles"])/"Google/Chrome/Application/chrome.exe"
        if not chrome.is_file():chrome=Path(os.environ["LOCALAPPDATA"])/"Google/Chrome/Application/chrome.exe"
        browsers=ui("init",binary=str(chrome),folder=str(folder),build=str(ext.parent),pin=up["leaf_pin"](p.admin("trust"),port),
                    origin=origin,master=master)
        report["browsers"]=browsers
        fields=[{k:secrets.token_urlsafe(30) for k in ("username","title","site","password")} for _ in range(3)]
        report["expectedPasswordHashes"]=[sha(f["password"].encode()) for f in fields]
        alice=ui("unlock",codes=p.admin("codes"))["device"]
        item=ui("save",fields=fields[0],version=1)
        for role in "ABCD":ui("pair",role)
        assert ui("register",codes=p.admin("codes"))["value"]
        bob=approve("B","A")
        assert receive("B",bob)["state"]=="completed"
        ui("editor","B");ui("watch","B");ui("unlock","B",codes=p.admin("codes"))
        before=str(uuid.uuid4())
        request("write-before",opid=before,fields=fields[1],previous=1)
        written=result("write-before");assert written["status"]==200 and written["version"]==2
        request("duplicate-before",duplicate=True);assert result("duplicate-before")==written
        request("full-before");full=result("full-before")
        assert full["status"]==200 and full["version"]==2
        segments=[]
        for index in range((full["contentBytes"]+127)//128):
            request("segment-before",suffix=f"segments/2/{index}")
            seg=result("segment-before");assert seg["status"]==200 and seg["index"]==index
            segments.append(seg)
        joined=ui("joined","B")
        assert joined=={"bytes":full["contentBytes"],"sha":written["storeDigest"]}
        report["beforeR"]={"write":written,"sameReceiptAfterDuplicate":True,"fullRead":full,"parts":segments,"joined":joined}
        ui("pair","B")
        c=approve("C","B")
        completion=receive("C",c);assert completion["state"]=="completed"
        d=approve("D","B")
        legacy=ui("old-material","D",props=d);assert legacy.get("detail")=="staged-receipt-required"
        ui("editor","B");ui("watch","B");ui("unlock","B",codes=p.admin("codes"))
        cross=str(uuid.uuid4())
        request("cross-first",suffix="segments/2/0");first=result("cross-first");assert first["contentBytes"]==128
        for kind in ("read","write","segment"):gate("arm",kind)
        gate("arm","claim","pair")
        ui("start-claim","D",request=d["request"],approval=d["approval"])
        for label,kind,kwargs in [("cross-full","read",{}),("cross-part","segment",{"suffix":"segments/2/1"}),
                                  ("cross-write","write",{"opid":cross,"fields":fields[2],"previous":2})]:
            request(label,**kwargs)
        paused={kind:gate("wait",kind,"pair" if kind=="claim" else "next") for kind in ("claim","read","segment","write")}
        assert all(row["inside"] for row in paused.values()),paused
        receipt=p.control("flow-revoke",{"actor":alice,"target":bob["signing"]})
        for kind in ("write","read","segment"):gate("resume",kind)
        gate("resume","claim","pair")
        crossing={label:result(label) for label in ("cross-full","cross-part","cross-write")}
        denied_claim=ui("claim-result","D");assert denied_claim.get("error")=="approval-unavailable",denied_claim
        after={}
        for label,kwargs in [("full",{}),("part",{"suffix":"segments/2/0"}),("write",{"opid":str(uuid.uuid4()),"fields":fields[2],"previous":2})]:
            request("after-"+label,**kwargs);after[label]=result("after-"+label)
        for refusal in [*crossing.values(),*after.values()]:
            assert refusal["status"]==403 and refusal["reason"]=="device-revoked" and refusal["contentBytes"]==0,refusal
        ui("editor","C");ui("watch","C");ui("unlock","C",codes=p.admin("codes"))
        positive=ui("pull","C");assert positive["version"]=="v2" and positive["fields"]["password"]==report["expectedPasswordHashes"][1]
        file=str(folder/"owner-chosen-synthetic-copy")
        capture=ui("save-copy","C",sha=report["expectedPasswordHashes"][1],item=item,file=file)
        assert not ui("offline","C",value=True)["online"]
        queued=ui("queue-edit","C",fields={"title":fields[2]["title"]});assert queued["putsSent"]==0
        second=p.control("flow-revoke",{"actor":alice,"target":c["signing"]})
        off=ui("offline-view","C",file=file)
        assert not off["online"] and off["visibleSha"]==off["savedFileSha"]==off["oldPasswordSha"]==capture["displayed"]
        assert off["oldVersion"]==2
        ui("offline","C",value=False)
        locked=ui("reconnected","C",file=file)
        assert locked["workspaceHidden"] and locked["visibleFields"]==locked["puts"]==0
        final=p.control("flow-state")
        order=final["order"]
        r=next(o for o in order if o["kind"]=="revoked" and o["detail"]==receipt["event_id"])
        assert r["revision"]==receipt["sequence"] and r["device"]==bob["signing"]
        protected=[o for o in order if o["device"]==bob["signing"] and o["kind"] in
                   ("version-commit","read-sent","segment-sent","recipient-registered")]
        assert protected and all(o["position"]<r["position"] for o in protected)
        assert len([o for o in protected if o["kind"]=="version-commit"])==1
        assert [v["version"] for v in final["versions"]]==[1,2] and final["versions"][-1]["operation_id"]==before
        assert not any(o["detail"]==d["request"] for o in order)
        assert sum(o["kind"]=="key-packet-sent" and o["detail"]==c["request"] for o in order)==1
        assert c["request"] in {o["request"] for o in final["completed"]} and d["request"] not in {o["request"] for o in final["completed"]}
        report.update(item=item,r=r,receipt=receipt,crossing={"firstPart":first,"pausedBeforeR":paused,**crossing},afterR=after,
             pairing={"B":bob,"completedBeforeR":c,"CResult":completion,"CIndependentRead":positive,
                      "pendingAtR":d,"legacyFetch":legacy,"claimAfterR":denied_claim},
             offline={"device":c["signing"],"r":second,"beforeDisconnect":capture,"pendingEdit":queued,"offlineAfterRevoke":off,"reconnected":locked},state=final)
        leaked=[s for s in [master,*[v for f in fields for v in f.values()]] if s in json.dumps(report)]
        assert not leaked
        ui("end");worker.stdin.close();worker.wait(timeout=15);worker=None
    finally:
        if worker:
            worker.stdin.close()
            try:worker.wait(timeout=20)
            except subprocess.TimeoutExpired:worker.kill();worker.wait()
        p.command("down","--timeout","1","--volumes")
        assert not p.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+p.project)
    return {**report,"cleaned":True,"finished":prev["now"]()}


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("output",type=Path);ap.add_argument("--gate",type=Path,required=True)
    args=ap.parse_args()
    if args.output.exists() or not __debug__: raise SystemExit("choose a fresh evidence file and enable assertions")
    gate=json.loads(args.gate.read_bytes())
    event,order=gate["revocation"]["event"],gate["revocation"]["order"]
    assert gate["story"]=="SP05-07" and event["kind"]=="revoked" and order["kind"]=="revoked"
    assert event["seq"]==order["revision"] and event["event_id"]==order["detail"]
    files=[*CORE.glob("*.py"),*CORE.glob("*.yaml"),*HERE.glob("*.py"),*HERE.glob("*.mjs"),
        ROOT/"core/enrollment/device-admin/directory.py",ROOT/"core/enrollment/pair-request/pair_approval.py",
        ROOT/"core/enrollment/pair-delivery/delivery.py",ROOT/"clients/shared/pair-delivery/delivery.js",
        ROOT/"clients/shared/vault-editor/editor.js",ROOT/"clients/shared/vault-editor/api.js",
        ROOT/"clients/shared/lifecycle/browser.mjs",ROOT/"clients/shared/vault-editor/build.py",
        ROOT/"clients/shared/vault-editor/keys.js",ROOT/"clients/shared/vault-editor/profile.js",
        ROOT/"clients/shared/pair-request/pair.js",ROOT/"tools/pair-delivery/browser.mjs",
        ROOT/"tools/pair-delivery/build.py",ROOT/"tools/pair-request/build.py",
        ROOT/"clients/disaster-restore/restore.js",ROOT/"clients/disaster-restore/archive.js",
        ROOT/"tools/backup-restore/verify.py",ROOT/"tools/backup-restore/browser.py",
        ROOT/"core/server/items/store.py",ROOT/"core/infra/local/disaster-reader/verifier.py"]
    def hashes():return {f.relative_to(ROOT).as_posix():sha(f.read_bytes().replace(b"\r\n",b"\n")) for f in files}
    source=hashes()
    with tempfile.TemporaryDirectory(prefix=".kg-flight-",dir=ROOT) as tmp:
        folder=Path(tmp)
        result=online(folder)
        archive=rehearse(folder/"disaster")
    assert hashes()==source,"source changed during acceptance"
    doc={"story":"SP05-08","upstreamGate":args.gate.name,"gateSha256":sha(args.gate.read_bytes()),
         "sourceHead":subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip(),"sourceSha256LF":source,
         "online":result,"disaster":archive}
    args.output.parent.mkdir(exist_ok=True,parents=True)
    with args.output.open("x",encoding="utf8") as f:json.dump(doc,f,ensure_ascii=False,indent=2)
    print("SP05-08 passed",result["project"],archive["project"])
