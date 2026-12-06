"""Two-device delivery acceptance on a fresh local Rancher project. Only redacted observations leave it."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import runpy
import secrets
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
builder = runpy.run_path(str(HERE / "build.py"))
sys.path.insert(0,str(ROOT / "tools/pair-request"))
upstream = runpy.run_path(str(ROOT / "tools/pair-request/verify.py"), run_name="pair_verify")
RANCH, PAIR, IMAGE, DIGEST = (upstream[k] for k in ("RANCH","PAIR","IMAGE","DIGEST"))
DELIVERY = ROOT / "core/enrollment/pair-delivery"
sha = lambda data: hashlib.sha256(data).hexdigest()
now = lambda: datetime.now(timezone.utc).isoformat()


class Project(upstream["Project"]):
    def command(self, *args, body=None):
        cmd = ["docker","compose","-p",self.project]
        for path in (RANCH/"compose.yaml",RANCH/"trial.yaml",PAIR/"compose.yaml",DELIVERY/"compose.yaml",DELIVERY/"acceptance.yaml"):
            cmd += ["-f",str(path)]
        return self.run(*cmd,*args,body=body)


def run(folder, expected_path):
    port = upstream["free_port"]()
    p = Project(IMAGE, port)
    p.project = "kg-delivery-"+secrets.token_hex(6)
    p.env.update(DOCKER_CONTEXT="default", DELIVERY_SOURCE=str(DELIVERY))
    assert "Rancher Desktop" in p.run("docker","info","--format","{{.OperatingSystem}}"), "expected Rancher Desktop"
    assert p.run("docker","image","inspect",IMAGE,"--format","{{.Id}}") == DIGEST
    assert not p.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+p.project)
    origin = "https://127.0.0.1:"+str(port)
    build = builder["BASE"]["build"](folder/"artifacts",origin)
    p.env.update(PAIR_SOURCE=str(PAIR),PAIR_AUTHORITY=str(build["native"]))
    report = {"story":"SP05-06","project":p.project,"startUtc":now(),"image":DIGEST,
              "os":platform.platform(),"origin":origin,"engine":p.run("docker","version","--format","{{.Server.Version}}"),
              "compose":p.run("docker","compose","version","--short")}
    proc = None
    def step(op,role="A",**kw):
        print(role,op,flush=True)
        proc.stdin.write(json.dumps(dict(op=op,role=role,**kw))+"\n");proc.stdin.flush()
        result = json.loads(proc.stdout.readline())
        if "error" in result:raise RuntimeError(f"{role}/{op}: {result['error']} {result.get('at','')}")
        return result["value"]
    def approve(role):
        request = step("start",role)["request"]
        for ch in ("sms","email"):
            code=p.inbox(ch,"receive",request)["code"]
            assert step("confirm",role,ch=ch,code=code,request=request)["verified"]
        assert step("pending",role,request=request)["state"] == "pending"
        details=step("details",role,request=request)
        out=step("approve",request=request,code=details["code"],codes=p.admin("codes"))
        assert out["state"]=="approved" and out["binding"] == details["binding"]
        return {**out["binding"],"approval":out["approval"]}
    def state():return p.control("delivery-state")
    def props(b):return {k:b[k] for k in ("request","approval","signing","recipient")}
    def fixture(fields):return {k:sha(v.encode()) for k,v in fields.items()}
    def asserted_counts(snapshot,b,count):
        assert sum(r[0]==b["request"] for r in snapshot["consumptions"]) == count
        assert sum(r[0]==b["signing"] and r[2]==b["request"] and r[3]==1 for r in snapshot["registrations"]) == count
        assert sum(r[2]==b["signing"] for r in snapshot["deviceEvents"]) == count
    try:
        p.command("up","-d","--wait","--wait-timeout","55")
        trust = p.admin("trust")
        cfg = p.control("pair-trust")
        ext = builder["bind"](build,cfg)
        report["extensionSha256"]=sha((ext.parent/"pair-chromium.zip").read_bytes())
        report["topology"]=p.topology()
        report["scope"]=cfg["scope"]
        pos = Path(os.environ["ProgramFiles"])/"Google/Chrome/Application/chrome.exe"
        if not pos.exists():pos=Path(os.environ["LOCALAPPDATA"])/"Google/Chrome/Application/chrome.exe"
        proc=subprocess.Popen(["node",str(HERE/"browser.mjs")],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,encoding="utf-8")
        master=secrets.token_urlsafe(24)
        report["browsers"]=step("init",binary=str(pos),folder=str(folder),build=str(ext.parent),
               pin=upstream["leaf_pin"](trust,port),origin=origin,master=master)
        report["sessionA"]=step("unlock",codes=p.admin("codes"))
        fields=[{k:secrets.token_urlsafe(20) for k in ("title","site","username","password")} for _ in range(2)]
        expected=[fixture(f) for f in fields]
        report["expectedBeforeFirstWrite"]={"utc":now(),"v1":expected[0],"v2":expected[1]}
        with expected_path.open("x",encoding="utf-8",newline="\n") as f:
            json.dump({"project":p.project,**report["expectedBeforeFirstWrite"]},f,indent=2)
        report["expectedFileSha256"]=sha(expected_path.read_bytes())
        item=step("save",fields=fields[0],version=1)
        assert step("pull")["fields"]==expected[0]
        for role in "ABC":step("pair",role)
        assert step("register",codes=p.admin("codes"))["value"]
        report["keys"]={role:step("keyInfo",role) for role in "ABC"}
        assert all(not k["extractable"] for role in report["keys"].values() for k in role.values())
        assert len({k["jkt"] for role in report["keys"].values() for k in role.values()})==6
        b=approve("B")
        report["approvalB"]=b
        assert b["signing"]==report["keys"]["B"]["signing"]["jkt"] and b["recipient"]==report["keys"]["B"]["recipient"]["jkt"]
        # A coherent synthetic recipient substitution must still fail A's persisted, independently reviewed binding.
        cpub = report["keys"]["C"]["recipient"]
        old = report["keys"]["A"]["signing"]["jkt"]
        changed = ["kagishiro-device-delivery",1,b["owner"],b["deployment"],b["vault"],b["purpose"],b["request"],
                   b["approval"],b["signing"],cpub["jkt"],old,0]
        diff = step("local-review",request=b["request"],context=changed,recipient=cpub["jwk"],signer=old)
        assert diff.get("detail")=="wrong-approved-context" and state()["offers"]==[],diff
        report["localApprovalCheck"]={"reason":diff["detail"],"reviewedRecipient":b["recipient"],"proposedRecipient":cpub["jkt"],
                                      "offersBeforeNormalDelivery":0,"signedRequest":b["request"]}
        assert step("offer",request=b["request"],codes=p.admin("codes"))["offered"]
        before=state();asserted_counts(before,b,0)
        report["interruptBeforeCompletion"]={"before":before,"candidateRestarted":step("restart","B")}
        copy=step("copy","B",binding=props(b))
        report["samePacket"]={"B":copy,"C":step("wrong-recipient","C")}
        assert copy["ciphertextDigest"] == report["samePacket"]["C"]["ciphertextDigest"]
        changed = {**props(b),"recipient":report["keys"]["C"]["recipient"]["jkt"]}
        wrong = step("wrong-binding","B",binding=changed)
        assert wrong.get("detail")=="delivery-binding",wrong
        report["rebind"]={"reason":wrong["detail"],"state":state()};asserted_counts(report["rebind"]["state"],b,0)
        assert p.control("delivery-drop",{"request":b["request"]})["armed"]
        interrupted=step("receive","B",request=b["request"],approval=b["approval"])
        assert interrupted.get("error"),interrupted
        committed=state();asserted_counts(committed,b,1)
        resumed=step("receive","B",request=b["request"],approval=b["approval"])
        assert resumed=={"event":committed["consumptions"][0][1],"state":"completed"}, resumed.get("error")
        assert state()==committed
        report["lostAcknowledgement"]={"lost":interrupted,"retry":resumed,"committed":committed,"duplicateRowsAfterRetry":0}
        step("editor","B")
        report["sessionB"]=step("unlock","B",codes=p.admin("codes"))
        assert report["sessionA"]["sidHash"]!=report["sessionB"]["sidHash"] and report["sessionA"]["vault"]==report["sessionB"]["vault"]
        assert report["sessionA"]["device"]!=report["sessionB"]["device"]==b["signing"]
        output=step("pull","B")
        assert output=={"item":item,"version":"v1","fields":expected[0]}
        report["recipientV1"]=output
        # This independent control needs v1 but does not participate in B's time-limited invitation.
        # Private offline fixture changes registry records alone, leaving all original encryption intact.
        inject = """import json,sqlite3,sys,time
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import base64
v=json.load(sys.stdin);j=v['signing']['jwk'];num=lambda s:int.from_bytes(base64.urlsafe_b64decode(s+'=='),'big')
key=ec.EllipticCurvePublicNumbers(num(j['x']),num(j['y']),ec.SECP256R1()).public_key().public_bytes(Encoding.X962,PublicFormat.CompressedPoint)
with sqlite3.connect('/data/enrollment.sqlite') as d:
 d.execute("ATTACH DATABASE '/data/devices.sqlite' AS registry")
 d.execute("INSERT INTO paired_devices SELECT ?,?,?,result,'fixture-only',1 FROM vaults",(v['signing']['jkt'],key,v['recipient']['jkt']))
 d.execute("INSERT INTO registry.devices VALUES(?,?,?,NULL,NULL,'active')",(v['signing']['jkt'],'旅行筆電','test'))
"""
        p.command("exec","-T","backend","/usr/bin/python3","-Bc",inject,body=report["keys"]["C"])
        denied=step("registry-only","C",codes=p.admin("codes"),item=item)
        assert denied.get("version")==1 and denied.get("aeadResult")=="OperationError" and not denied["usable"],denied
        report["registerOnly"]=denied
        cleanup="""import sqlite3
with sqlite3.connect('/data/enrollment.sqlite') as d:
 d.execute("ATTACH DATABASE '/data/devices.sqlite' AS registry")
 d.execute("DELETE FROM registry.devices WHERE id=(SELECT signing FROM paired_devices WHERE request='fixture-only')")
 d.execute("DELETE FROM paired_devices WHERE request='fixture-only'")"""
        p.command("exec","-T","backend","/usr/bin/python3","-Bc",cleanup)
        assert step("save","B",fields=fields[1],version=2)==item
        step("editor");step("unlock",codes=p.admin("codes"))
        output=step("pull")
        assert output=={"item":item,"version":"v2","fields":expected[1]}
        report["ownerV2"]=output
        step("pair")
        withdraw=approve("C")
        assert step("offer",request=withdraw["request"],codes=p.admin("codes"))["offered"]
        assert step("cancel","C",request=withdraw["request"])["state"]=="cancelled"
        stopped=step("receive","C",request=withdraw["request"],approval=withdraw["approval"])
        assert stopped.get("error")=="approval-unavailable",stopped
        report["withdrawal"]={"binding":withdraw,"reason":stopped["error"]}
        expiry=approve("C")
        assert step("offer",request=expiry["request"],codes=p.admin("codes"))["offered"]
        p.control("delivery-expire",{})
        stopped=step("receive","C",request=expiry["request"],approval=expiry["approval"])
        assert stopped.get("error")=="approval-unavailable",stopped
        report["expiry"]={"binding":expiry,"reason":stopped["error"]}
        final=state();asserted_counts(final,b,1);asserted_counts(final,withdraw,0);asserted_counts(final,expiry,0)
        assert len(final["versions"])==2 and [r[2] for r in final["versions"]]==[report["sessionA"]["device"],b["signing"]]
        assert len(final["registrations"])==len(final["deviceEvents"])==len(final["consumptions"])==1
        assert len(final["directory"])==2
        report["finalState"]=final
        serialized=json.dumps(report)
        assert not any(s in serialized for s in [master,*fields[0].values(),*fields[1].values()])
        report["secretMarkerHitsInEvidence"]=0
        step("end");proc.stdin.close();proc.wait(timeout=15);proc=None
        codepaths = [*DELIVERY.glob("*.py"),*DELIVERY.glob("*.yaml"),*HERE.glob("*.py"),*HERE.glob("*.mjs"),
                     *(ROOT/"clients/shared/pair-delivery").glob("*"),PAIR/"pair_approval.py",PAIR/"server.py",
                     ROOT/"clients/shared/pair-request/pair.js",ROOT/"core/server/items/store.py",RANCH/"trial.py",
                     ROOT/"clients/shared/vault-editor/keys.js"]
        report["sourceHead"]=p.run("git","rev-parse","HEAD")
        report["sourceSha256LF"]={f.relative_to(ROOT).as_posix():sha(f.read_bytes().replace(b"\r\n",b"\n")) for f in codepaths}
    finally:
        if proc:
            proc.stdin.close()
            try:proc.wait(timeout=25)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
        p.command("down","--timeout","1","--volumes")
        assert not p.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+p.project)
    report.update(cleaned=True,endUtc=now())
    return report


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    args=parser.parse_args()
    if args.output.exists():raise SystemExit("use a fresh output path")
    expected_path=args.output.with_suffix(".expected.json")
    if expected_path.exists():raise SystemExit("use a fresh expected digest path")
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="kg-delivery-") as d:
        result=run(Path(d),expected_path)
    with args.output.open("x",encoding="utf-8",newline="\n") as f:
        json.dump(result,f,indent=2,ensure_ascii=False)
    print("SP05-06 passed; redacted evidence written to",args.output)
