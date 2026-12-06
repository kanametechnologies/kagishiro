"""Run the SP05-02 acceptance against three fresh native Chrome profiles and a disposable Rancher stack."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import runpy
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PAIR_TOOLS = ROOT / "tools/pair-request"
sys.path.insert(0, str(PAIR_TOOLS))
upstream=runpy.run_path(str(PAIR_TOOLS/"verify.py"))
Project, IMAGE, DIGEST, PAIR, source_hashes, free_port, leaf_pin = (
    upstream[k] for k in ("Project","IMAGE","DIGEST","PAIR","source_hashes","free_port","leaf_pin"))
from build import build, bind


def inputs():
    files = [*HERE.glob("*.py"), *HERE.glob("*.mjs"), ROOT/"core/enrollment/device-admin/directory.py"]
    return {**source_hashes(), **{p.relative_to(ROOT).as_posix():hashlib.sha256(
        p.read_bytes().replace(b"\r\n",b"\n")).hexdigest() for p in files}}


@contextmanager
def driver(file):
    proc = subprocess.Popen(["node",str(file)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            text=True, encoding="utf8")
    def step(op, **params):
        print(op, flush=True)
        proc.stdin.write(json.dumps(dict(op=op, **params))+"\n")
        proc.stdin.flush()
        payload = proc.stdout.readline()
        if not payload:
            raise RuntimeError("browser ended during "+op)
        reply = json.loads(payload)
        if "error" in reply:
            raise RuntimeError(f"{op}: {reply['error']} {reply.get('at','')}")
        return reply["value"]
    try:
        yield step
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=25)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def run(folder, output):
    hashes = inputs()
    port = free_port()
    stack = Project(IMAGE, port)
    stack.project = "kg-approval-"+secrets.token_hex(6)
    label = "label=com.docker.compose.project="+stack.project
    assert not stack.run("docker","volume","ls","-q","--filter",label)
    assert stack.run("docker","image","inspect",IMAGE,"--format","{{.Id}}") == DIGEST
    origin = f"https://127.0.0.1:{port}"
    artifacts = build(folder/"artifacts", origin)
    stack.env.update(PAIR_SOURCE=str(PAIR), PAIR_AUTHORITY=str(artifacts["native"]))
    proof = {"story":"SP05-02","startUnix":time.time(),"project":stack.project,
             "host":platform.platform(),"head":stack.run("git","rev-parse","HEAD"),"image":DIGEST,"cases":{}}
    cases = proof["cases"]
    master = secrets.token_urlsafe(25)
    fields = {k:secrets.token_hex(12) for k in ("title","username","password","site")}
    paths = {r:str(folder/r) for r in "ABC"}
    def counts():
        data = stack.control("pair-observe")
        return {"approved":sum(r["event"]=="owner-approved" for r in data["events"]),
                "rejected":sum(r["event"]=="owner-rejected" for r in data["events"]),
                "devices":data["activeDevices"]}
    try:
        stack.command("up","-d","--wait","--wait-timeout","60")
        trust = stack.admin("trust")
        cfg = stack.control("pair-trust")
        assert cfg["scope"]["deployment"] == trust["deployment"]
        ext = bind(artifacts,cfg)
        chrome = next(p for p in (Path(os.environ.get("ProgramFiles","C:/Program Files"))/"Google/Chrome/Application/chrome.exe",
                    Path(os.environ.get("LOCALAPPDATA","."))/"Google/Chrome/Application/chrome.exe") if p.is_file())
        config = dict(chrome=str(chrome), build=str(ext.parent), pin=leaf_pin(trust,port),
                      origin=origin,master=master)
        proof["topology"] = stack.topology()
        proof["scope"] = cfg["scope"]
        proof["engine"] = stack.run("docker","version","--format","{{.Server.Version}}")
        proof["compose"] = stack.run("docker","compose","version","--short")
        with driver(PAIR_TOOLS/"browser.mjs") as seed:
            seed("init", **config, owner=paths["A"],candidate=paths["B"])
            proof["seed"] = seed("seed",codes=stack.admin("codes"),fields=fields)
            assert seed("register",codes=stack.admin("codes")) == {"value":True}
            seed("end")
        with driver(HERE/"browser.mjs") as ui:
            proof["profiles"]=ui("init", **config, paths=paths,item=proof["seed"]["item"])
            assert len({r["device"] for r in proof["profiles"].values()})==3
            def pending(role):
                request=ui("start",role=role,name="旅行筆電")["request"]
                for channel in ("sms","email"):
                    code=stack.inbox(channel,"receive",request)["code"]
                    assert ui("channel",role=role,request=request,channel=channel,code=code)["verified"]
                assert ui("complete",role=role,request=request)["state"]=="pending"
                result=ui("candidate",role=role,request=request)
                assert result["state"]=="pending" and result["approval"] is None
                return request,result
            def review(request,**args):
                return ui("review",request=request,codes=stack.admin("codes"),**args)
            def screen(role, suffix=None):
                image=folder/(output.stem+"-"+suffix+".png") if suffix else None
                snap=ui("screen",role=role,image=str(image) if image else None)
                if image:snap["screenshot"]=image.name
                return snap
            def denied_rights(role, handle):
                rights=ui("vault-rights",role=role,handle=handle)
                assert rights=={"read":{"http":403,"received":False},"write":{"http":403,"received":False},"material":False}
                return rights
            q,b=pending("B")
            k,c=pending("C")
            assert b["name"]==c["name"] and b["code"]!=c["code"] and all(
                b["binding"][x]!=c["binding"][x] for x in ("request","signing","recipient"))
            assert "error" in review(q,wrongPassword=True)
            assert screen("A")["approveDisabled"]
            old=review(q)
            assert old==b and screen("A")["state"]=="待批准"
            assert ui("wrong-code",code=c["code"])["disabled"]
            cases["comparison"]={"B":b,"C":c,"A":old,"wrongPasswordLocked":True,"wrongCodeLocked":True,
                                 "ownerScreen":screen("A","owner"),"candidateScreen":screen("B","candidate")}
            assert cases["comparison"]["ownerScreen"]["details"]==cases["comparison"]["candidateScreen"]["details"]
            cases["beforeSubmit"]={"lockedAfterReload":ui("locked-tab"),"ownerReadback":review(q),"counts":counts()}
            assert cases["beforeSubmit"]["ownerReadback"]==b and cases["beforeSubmit"]["counts"]["approved"]==0
            assert ui("token",codes=stack.admin("codes"))["ownerAuthenticated"]
            changes={}
            for key,new in (("request",k),("deployment","another-deployment"),("signing",c["binding"]["signing"]),
                            ("recipient",c["binding"]["recipient"])):
                modified={**b["binding"],key:new}
                result=ui("changed",request=q,binding=modified)
                assert result=={"error":"decision-binding"}
                changes[key]=result
            portal=ui("portal-only",request=q,binding=b["binding"],codes=stack.admin("codes"))
            assert portal=={"http":403,"decision":"owner-session-required"}
            cases["changedInputs"]={"outcomes":changes,"connectionCodeOnly":portal,"counts":counts(),
                                    "vaultRights":denied_rights("B",q)}
            assert cases["changedInputs"]["counts"]["approved"]==0
            assert stack.control("pair-drop",{"request":q})["armed"]
            assert "error" in ui("decide",decision="approve",code=b["code"])
            assert ui("intent",request=q)=={"binding":b["binding"],"approval":None}
            assert ui("locked-tab")["locked"]
            recovered=review(q)
            assert recovered["state"]=="approved" and recovered["approval"]
            remembered=ui("intent",request=q)
            assert remembered=={"binding":b["binding"],"approval":recovered["approval"]}
            assert ui("candidate",role="B",request=q)==recovered
            c_own=ui("candidate",role="C",request=k)
            wrong=ui("candidate",role="C",request=q)
            assert c_own["approval"] is None and wrong=={"error":"candidate-binding"}
            cases["approvedWithLostReply"]={"replyLost":True,"ownerReadback":recovered,
                "intentPersistedBeforeReply":True,"intentAfterReloadAndReview":remembered,"candidateConfirmed":True,
                "otherDeviceOwnRequest":c_own,"otherDeviceForB":wrong,"counts":counts(),
                "vaultRightsBeforeDelivery":denied_rights("B", recovered["approval"])}
            assert counts()=={"approved":1,"rejected":0,"devices":1}
            assert review(k)["state"]=="pending"
            assert ui("decide",decision="reject")["state"]=="rejected"
            rejected=ui("candidate",role="C",request=k)
            assert rejected["state"]=="rejected" and rejected["approval"] is None
            assert ui("token",codes=stack.admin("codes"))["ownerAuthenticated"]
            assert ui("changed",request=k,binding=c["binding"])=={"error":"decision-closed"}
            cases["rejected"]={"candidateScreen":screen("C"),"state":rejected,"counts":counts(),
                               "vaultRights":denied_rights("C",k)}
            t,tb=pending("B")
            assert review(t)==tb
            tabs=ui("two-tabs",request=t,code=tb["code"],otherCodes=stack.admin("codes"))
            assert tabs[0]==tabs[1]==review(t) and tabs[0]["state"]=="approved"
            cases["twoTabs"]={"responses":tabs,"ownerReadback":tabs[0],"counts":counts()}
            assert counts()=={"approved":2,"rejected":1,"devices":1}
            x,xb=pending("B")
            assert review(x)==xb
            deadline=next(r["expires"] for r in stack.control("pair-observe")["requests"] if r["id"]==x)
            wait=max(0, deadline + 1 - time.time())
            print("Waiting for the invitation's actual deadline:",round(wait),"seconds",flush=True)
            time.sleep(wait)
            expired=ui("decide",decision="approve",code=xb["code"])
            assert expired=={"error":"decision-closed"} and review(x)["state"]=="expired"
            assert ui("candidate",role="B",request=x)["state"]=="expired"
            cases["expired"]={"decision":expired,"deadline":deadline,"observedUnix":time.time(),
                              "ownerScreen":screen("A"),"candidateScreen":screen("B"),
                              "vaultRights":denied_rights("B",x),"counts":counts()}
            v,vb=pending("B")
            assert review(v)==vb
            receipt=stack.control("approval-revoke-fixture",{"actor":proof["profiles"]["A"]["device"]})
            refused=ui("decide",decision="approve",code=vb["code"])
            assert refused=={"error":"approver-inactive"}
            assert ui("candidate",role="B",request=v)["approval"] is None
            prior=ui("candidate",role="B",request=t)
            assert prior["state"] in ("withdrawn","expired") and prior["approval"] is None
            cases["revokedOwner"]={"revocation":receipt,"decision":refused,"counts":counts(),
                                   "previousApprovalState":prior["state"],"vaultRights":denied_rights("B",v)}
            assert counts()=={"approved":2,"rejected":1,"devices":1}
            ui("end")
        proof["events"] = stack.control("pair-observe")["events"]
        proof["sourceSha256LF"]=hashes
        assert hashes==inputs(),"source files changed during acceptance"
        for f in artifacts["native"],artifacts["wasm"]:
            proof.setdefault("artifacts",{})[f.name]=hashlib.sha256(f.read_bytes()).hexdigest()
        proof["endUnix"]=time.time()
    finally:
        stack.command("down","--timeout","1","--volumes")
        assert not stack.run("docker","volume","ls","-q","--filter",label)
        proof["cleaned"]=True
    for screen in folder.glob(output.stem+"-*.png"):
        with screen.open("rb") as image, output.with_name(screen.name).open("xb") as archived:
            shutil.copyfileobj(image,archived)
    return proof


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    path=parser.parse_args().output.resolve()
    if any(p.exists() for p in (path,path.with_name(path.stem+"-owner.png"),path.with_name(path.stem+"-candidate.png"))):
        raise SystemExit("provide a new evidence filename")
    path.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="kg-owner-pair-") as folder:
        result=run(Path(folder),path)
    with path.open("x",encoding="utf8",newline="\n") as f:
        json.dump(result,f,indent=2,ensure_ascii=False)
    print("SP05-02 passed",result["project"],len(result["cases"]),"case groups")
