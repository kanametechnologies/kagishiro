"""Run SP05-01 over two native Chrome profiles and a new local Rancher project. Never publishes secrets."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from build import ROOT, HERE, build, bind

sys.path.insert(0,str(ROOT/"tools/sprint04-trial"))
from stack import Stack, leaf_pin
RANCH=ROOT/"core/infra/local/rancher"
PAIR=ROOT/"core/enrollment/pair-request"
IMAGE="kagishiro-sp04-local:ef40a320eef61e95"
DIGEST="sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b"

def sha(data):
    return hashlib.sha256(data).hexdigest()

def source_hashes():
    src=ROOT/"core/recovery/proof-lab"
    files=[*PAIR.glob("*.py"),*PAIR.glob("*.yaml"),*HERE.glob("*.mjs"),*HERE.glob("*.py"),
           src/"proof.go",src/"notifications.go",src/"pair_client.go",src/"pair_authority.go",src/"go.mod",src/"go.sum",
           *src.glob("cmd/pair-*/*.go"),*(ROOT/"clients/shared/pair-request").glob("*"),
           RANCH/"trial.py",RANCH/"runtime.py",RANCH/"compose.yaml",RANCH/"trial.yaml",
           ROOT/"core/server/items/store.py",ROOT/"core/server/items/entrypoint.py",
           ROOT/"core/auth/device-proof-lab/protocol.py"]
    return {f.relative_to(ROOT).as_posix():sha(f.read_bytes().replace(b"\r\n",b"\n")) for f in files}

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]

def checked(row,key="value"):
    if "error" in row:
        raise RuntimeError(row["error"])
    return row[key]

class Project(Stack):
    def command(self,*args,body=None):
        cmd=["docker","compose","-p",self.project]
        for f in (RANCH/"compose.yaml",RANCH/"trial.yaml",PAIR/"compose.yaml",PAIR/"acceptance.yaml"):
            cmd+=["-f",str(f)]
        return self.run(*cmd,*args,body=body)

    def control(self,op,body=None):
        code=("import json,socket,http.client,sys;h=http.client.HTTPConnection('localhost');h.sock=socket.socket(socket.AF_UNIX);"
              "h.sock.connect('/tmp/owner.sock');h.request('POST','/'+sys.argv[1],json.dumps(json.load(sys.stdin)),{'Content-Type':'application/json'});"
              "r=h.getresponse();assert r.status==200;print(r.read().decode());h.close()")
        return json.loads(self.command("exec","-T","backend","/usr/bin/python3","-Bc",code,op,body=body or {}))

    def inbox(self,ch,op,req=None):
        return json.loads(self.command("exec","-T",ch,"/usr/bin/python3","-B","/pair/inbox.py","read",
                                       body={"op":op,"request":req}))

def run(folder):
    inputs=source_hashes()
    port=free_port()
    p=Project(IMAGE,port)
    p.project="kg-pair-"+secrets.token_hex(6)
    assert p.run("docker","image","inspect",IMAGE,"--format","{{.Id}}")==DIGEST
    assert not p.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+p.project)
    origin="https://127.0.0.1:"+str(port)
    b=build(folder/"artifacts",origin)
    p.env.update(PAIR_SOURCE=str(PAIR),PAIR_AUTHORITY=str(b["native"]))
    proc=None
    proof={"story":"SP05-01","project":p.project,"image":DIGEST,"timeStart":time.time(),"cases":{}}
    cases=proof["cases"]
    raw_markers=set()
    master=secrets.token_urlsafe(24)
    fields={k:secrets.token_urlsafe(16) for k in ("title","site","username","password")}
    raw_markers.add(master)
    def step(op,**params):
        print("Browser step:",op,flush=True)
        proc.stdin.write(json.dumps({"op":op,**params})+"\n");proc.stdin.flush()
        result=proc.stdout.readline()
        if not result:raise RuntimeError("browser process ended during "+op)
        row=json.loads(result)
        if "error" in row:raise RuntimeError(op+": "+row["error"][:160]+" "+str(row.get("at","")))
        return row["value"]
    def start():
        out=step("start")
        assert "request" in out,out
        return out["request"]
    def receive(ch,req):
        code=p.inbox(ch,"receive",req)["code"]
        assert code;raw_markers.add(code)
        return code
    def confirm(req,ch,code=None):
        return step("confirm",request=req,channel=ch,code=code or receive(ch,req))
    def assert_denied(v):
        assert v.get("error"),v
        return v["error"]
    def events():return p.control("pair-observe")
    def counts():
        return [len(p.inbox(c,"audit")) for c in ("sms","email")]
    try:
        p.command("up","-d","--wait","--wait-timeout","55")
        trust=p.admin("trust")
        pin=leaf_pin(trust,port)
        cfg=p.control("pair-trust")
        assert cfg["scope"]["deployment"]==trust["deployment"]
        directory=bind(b,cfg)
        full=Path(os.environ.get("ProgramFiles","C:/Program Files"))/"Google/Chrome/Application/chrome.exe"
        chrome=full if full.is_file() else Path(os.environ["LOCALAPPDATA"])/"Google/Chrome/Application/chrome.exe"
        proc=subprocess.Popen(["node",str(HERE/"browser.mjs")],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,encoding="utf8")
        proof["topology"]=p.topology()
        proof["scope"]=cfg["scope"]
        proof["trustedSpki"]=pin
        proof["verifierPublicSha256"]=sha(__import__("base64").b64decode(cfg["public"]))
        proof["owner"]=step("init",chrome=str(chrome),build=str(directory.parent),origin=origin,pin=pin,
                            owner=str(folder/"owner"),candidate=str(folder/"new"),master=master)
        proof["seed"]=step("seed",codes=p.admin("codes"),fields=fields)
        assert step("register",codes=p.admin("codes"))=={"value":True}
        proof["control"]=step("owner-control",codes=p.admin("codes"))
        proof["candidate"]=step("new")
        assert proof["candidate"]["device"]!=proof["owner"]["device"]
        print("Owner enrolled, same Vault record installed; new profile ready",flush=True)
        q=start()
        assert counts()==[1,1]
        assert confirm(q,"sms")=={"channel":"sms","verified":True}
        assert confirm(q,"email")=={"channel":"email","verified":True}
        race=step("race",request=q)
        assert len(race["value"])==4 and len({v["result"] for v in race["value"]})==1
        result=race["value"][0]
        assert result["state"]=="pending"
        denied=step("denials",result=result["result"])
        a=events()
        assert len([e for e in a["events"] if e["event"]=="pending-created"])==1 and a["activeDevices"]==1
        cases["normal-concurrent"]={"request":q,"deliveries":[1,1],"channels":["sms","email"],"responses":race["value"],
                                    "actualDeniedRoutes":denied,"activeDevices":a["activeDevices"]}
        step("back-owner")
        displayed=step("list",codes=p.admin("codes"))
        assert len(displayed["pending"])==1 and displayed["pending"][0]["request"]==q
        entry=displayed["pending"][0]
        from base64 import urlsafe_b64encode
        thumb=lambda jwk:urlsafe_b64encode(hashlib.sha256(json.dumps(jwk,sort_keys=True,separators=(",",":")).encode()).digest()).decode().rstrip("=")
        assert thumb(entry["signing"])==proof["candidate"]["device"]
        cases["owner-list"]={"request":q,"state":"pending","signing":thumb(entry["signing"]),"recipient":thumb(entry["recipient"])}
        step("new")
        before=counts()
        err1=assert_denied(step("wrong-scope",scope=cfg["scope"]))
        mid=counts()
        err2=assert_denied(step("start",wrong=True))
        after=counts()
        assert before==mid==after
        cases["wrong-deployment"]={"decision":err1,"deliveryDelta":[b-a for a,b in zip(before,mid)]}
        cases["wrong-password"]={"decision":err2,"deliveryDelta":[b-a for a,b in zip(mid,after)]}
        sms_only=start();sms=receive("sms",sms_only);assert confirm(sms_only,"sms",sms)["verified"]
        cases["sms-only"]={"request":sms_only,"decision":assert_denied(step("complete",request=sms_only))}
        cases["consumed"]={"request":sms_only,"decision":assert_denied(confirm(sms_only,"sms",sms))}
        email_only=start();email=receive("email",email_only);assert confirm(email_only,"email",email)["verified"]
        cases["email-only"]={"request":email_only,"decision":assert_denied(step("complete",request=email_only))}
        cases["cross-request"]={"from":email_only,"to":sms_only,"decision":assert_denied(confirm(sms_only,"email",email))}
        cases["daily-MFA-only"]={"request":sms_only,"decision":assert_denied(step("daily-only",request=sms_only))}
        assert step("cancel",request=sms_only)["state"]=="cancelled"
        cases["cancelled"]={"request":sms_only,"decision":assert_denied(step("complete",request=sms_only))}
        lost=start()
        for ch in ("sms","email"):assert confirm(lost,ch)["verified"]
        assert p.control("pair-drop",{"request":lost})["armed"]
        loss=step("complete",request=lost)
        assert_denied(loss)
        recovered=step("status",request=lost);again=step("complete",request=lost)
        assert recovered==again and recovered["state"]=="pending"
        cases["response-lost"]={"request":lost,"lost":loss,"retrieved":recovered,"retried":again}
        exp=start()
        for ch in ("sms","email"):assert confirm(exp,ch)["verified"]
        proof["inboxesBeforeOutage"]={ch:p.inbox(ch,"audit") for ch in ("sms","email")}
        p.command("stop","--timeout","1","email")
        outage=step("start")
        assert assert_denied(outage)=="delivery-failed-start-again"
        p.command("start","email")
        a=events()
        failed=[e["request"] for e in a["events"] if e["event"]=="delivery-failed-start-again"]
        assert len(failed)==1
        cases["recipient-outage"]={"request":failed[0],"dispatch":outage,"resume":assert_denied(step("complete",request=failed[0]))}
        p.control("pair-clock",{"advance":100})
        cases["expired"]={"request":exp,"decision":assert_denied(step("complete",request=exp)),"clockAdvanceSeconds":100}
        cases["expired"]["formerlyPending"]=assert_denied(step("complete",request=lost))
        snapshot=events()
        assert len([r for r in snapshot["requests"] if r["result"]])==2 and snapshot["activeDevices"]==1
        assert len([e for e in snapshot["events"] if e["event"]=="pending-created"])==2
        proof["authority"]=snapshot
        proof["inboxes"]={ch:p.inbox(ch,"audit") for ch in ("sms","email")}
        assert proof["inboxes"]["email"]==proof["inboxesBeforeOutage"]["email"]
        assert proof["inboxes"]["sms"][:-1]==proof["inboxesBeforeOutage"]["sms"]
        proof["inboxRestart"]="durable redacted Email delivery history identical before and after restart"
        proof["finalOwnerRead"]=step("final-owner",codes=p.admin("codes"),fields=fields)
        assert proof["finalOwnerRead"]["device"]==proof["owner"]["device"] and proof["finalOwnerRead"]["version"]=="v1"
        samples=step("scan-samples")
        assert {"proof","token","issuedAtTokenEndpoint","ke3","transactionMAC","deviceSignature","pairBinding"}==samples.keys()
        # Intentionally supplying a public lookup ID as a token is one of the six denial tests.
        # Only this exact known ID is a durable positive control. Every actual issued token stays in scope.
        handle=result["result"]
        sent=set(samples.pop("token"))
        issued=set(samples.pop("issuedAtTokenEndpoint"))
        assert handle in sent and handle not in issued and sent-{handle} and sent-{handle}<=issued
        samples["issuedAccessToken"]=list(issued)
        samples["masterPassword"]=[master]
        samples["oneTimeCode"]=sorted(raw_markers-{master})
        samples["publicPendingResult"]=[handle]
        proof["scanSampleTypes"]={k:len(v) for k,v in samples.items()}
        assert step("end")["closed"];proc.stdin.close();proc.wait(timeout=15);proc=None
        state=p.admin("state");assert state["counts"]==[1,1,1,1]
        proof["firstEnrollment"]={"counts":state["counts"],"device":state["linked"][0]["publicKeyJkt"]}
        rows=json.loads(p.command("exec","-T","backend","/usr/bin/python3","-Bc",
          "import json,sqlite3;db=sqlite3.connect('/data/enrollment.sqlite');print(json.dumps(db.execute('select item_id,version,sha256 from item_versions').fetchall()))"))
        assert len(rows)==1 and rows[0][:2]==[proof["seed"]["item"],1]
        proof["vaultRows"]=rows
        logs=p.command("logs","--no-color","--no-log-prefix")
        # Only per-class counts leave each volume. Retain the negative credential and positive persisted-ID controls.
        disks={role:json.loads(p.command("exec","-T",role,"/usr/bin/python3","-B","/pair/scan.py",path,body=samples))
               for role,path in (("backend","/data"),("sms","/inbox"),("email","/inbox"))}
        check={f"{role}/{name}":hits for role,files in disks.items() for name,hits in files.items()}
        check["runtime-logs"]={k:sum(s in logs for s in v) for k,v in samples.items()}
        hits=[(name,k,n) for name,groups in check.items() for k,n in groups.items() if n]
        assert hits==[("backend/pair.sqlite","publicPendingResult",1)],hits
        proof["scan"]={"fileHits":check,"protectedMarkerHits":0,"logHits":sum(check["runtime-logs"].values()),
                       "publicControl":{"lookupIdTriedAsCredential":True,"usableReadsWritesWraps":0,"file":"backend/pair.sqlite","hits":1}}
        proof["nativeBuildSha256"]=sha(b["native"].read_bytes());proof["browserWasmSha256"]=sha(b["wasm"].read_bytes())
        proof["goModule"]="github.com/bytemare/opaque v0.18.0"
        proof["engine"]=p.run("docker","version","--format","{{.Server.Version}}")
        proof["compose"]=p.run("docker","compose","version","--short")
        assert inputs==source_hashes(),"source changed during acceptance"
        proof["sourceSha256LF"]=inputs
        proof["timeEnd"]=time.time()
    finally:
        if proc:
            proc.stdin.close()
            try:proc.wait(timeout=15)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
        p.command("down","--timeout","1","--volumes")
        assert not p.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+p.project)
        proof["cleaned"]=True
    return proof

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    opt=parser.parse_args()
    if opt.output.exists():raise SystemExit("use a fresh output file")
    with tempfile.TemporaryDirectory(prefix="kg-pair-") as d:
        proof=run(Path(d))
    opt.output.parent.mkdir(parents=True,exist_ok=True)
    with opt.output.open("x",encoding="utf8",newline="\n") as out:
        json.dump(proof,out,indent=2,ensure_ascii=False)
    print("SP05-01:",len(proof["cases"]),"cases;",proof["firstEnrollment"]["counts"],"first-device counts;",proof["scan"])
