"""Run the two-browser integration from empty local volumes and clean profiles (one role order per run)."""
import argparse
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
import uuid

from package import ROOT,base,package
from policy_matrix import run_policy_matrix

HERE=Path(__file__).resolve().parent
prev=runpy.run_path(str(ROOT/"tools/pair-delivery/verify.py"),run_name="delivery_verify")
up=prev["upstream"]
CORE=ROOT/"core/enrollment/sprint05"
sha=lambda b:hashlib.sha256(b).hexdigest()
now=prev["now"]
FILES=(prev["RANCH"]/"compose.yaml",prev["RANCH"]/"trial.yaml",prev["PAIR"]/"compose.yaml",
       prev["DELIVERY"]/"compose.yaml",ROOT/"core/enrollment/inflight/compose.yaml",
       ROOT/"core/auth/daily-policy/compose.yaml",ROOT/"core/enrollment/device-admin/compose.yaml",CORE/"compose.yaml")


class Project(prev["Project"]):
    def command(self,*args,body=None):
        cmd=["docker","compose","-p",self.project]
        for f in FILES:cmd.extend(("-f",str(f)))
        return self.run(*cmd,*args,body=body)


def run(folder,owner,out,reviewer):
    port=up["free_port"]()
    origin="https://127.0.0.1:"+str(port)
    p=Project(prev["IMAGE"],port)
    p.project="kg-sp05int-"+secrets.token_hex(7)
    p.env.update(DOCKER_CONTEXT="default",PAIR_SOURCE=str(prev["PAIR"]),DELIVERY_SOURCE=str(prev["DELIVERY"]),
                 INFLIGHT_SOURCE=str(ROOT/"core/enrollment/inflight"),KAGISHIRO_DAILY_SRC=str(ROOT/"core/auth/daily-policy"))
    r={"story":"SP05-INT","reviewer":reviewer,"started":now(),"os":platform.platform(),"roleA":owner,
       "project":p.project,"origin":origin,"image":prev["DIGEST"],"ac01":{}}
    def persist():
        out.write_text(json.dumps(r,ensure_ascii=False,indent=2)+"\n","utf8")
    proc=None
    def ui(op,role="A",**kwargs):
        print(role,op,kwargs.get("step",""),flush=True)
        proc.stdin.write(json.dumps(dict(op=op,role=role,**kwargs))+"\n");proc.stdin.flush()
        line=proc.stdout.readline()
        if not line:raise RuntimeError("browser stopped "+op)
        row=json.loads(line)
        if "error" in row:raise RuntimeError(f"{role}/{op}: {row['error']} {row.get('at','')}")
        return row["value"]
    def dbrows(sql):
        code="import sqlite3,json,sys;db=sqlite3.connect('file:/data/enrollment.sqlite?mode=ro',uri=True);print(json.dumps(db.execute(sys.argv[1]).fetchall()))"
        return json.loads(p.command("exec","-T","backend","/usr/bin/python3","-Bc",code,sql))
    def packet(role,channels):
        req=ui("start",role)["request"]
        for channel in channels:
            code=p.inbox(channel,"receive",req)["code"]
            assert ui("confirm",role,request=req,ch=channel,code=code)["verified"]
        return req
    def restore(role,item,version):
        path=f"/disaster/versions/{version}/{item}/{version}"
        proof=ui("dr-sign",role,path=path)
        result=json.loads(p.command("exec","-T","restore","/usr/bin/python3","-B","/integrated/reader.py","request",body={"path":path,"proof":proof}))
        data=result["data"]
        fields=ui("dr-open",role,row=data) if result["status"]==200 else {}
        return {"status":result["status"],"fields":fields,"reason":data.get("error"),"manifest":data.get("manifest"),
                "version":data.get("version"),"ciphertextSha256":data.get("ciphertextSha256"),"receivedCiphertexts":int("ciphertext" in data)}
    samples=[{k:secrets.token_hex(18) for k in ("title","site","username","password")} for _ in range(4)]
    expected=[{k:sha(v.encode()) for k,v in sample.items()} for sample in samples]
    master=secrets.token_urlsafe(24)
    try:
        assert "Rancher Desktop" in p.run("docker","info","--format","{{.OperatingSystem}}")
        assert p.run("docker","image","inspect",prev["IMAGE"],"--format","{{.Id}}")==prev["DIGEST"]
        assert not p.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+p.project)
        build=base["build"](folder/"artifacts",origin,daily_controls=True)
        p.env["PAIR_AUTHORITY"]=str(build["native"])
        print("starting",p.project,flush=True)
        try:p.command("up","-d","--wait","--wait-timeout","50","backend","gateway","receiver")
        except RuntimeError:
            print(p.command("logs","--tail","25","backend"),flush=True);raise
        cfg=p.control("pair-trust");trust=p.admin("trust")
        r.update(scope=cfg["scope"],topology=p.topology(),initialState=p.admin("state")["counts"],
                 engine=p.run("docker","version","--format","{{.Server.Version}}"),compose=p.run("docker","compose","version","--short"))
        assert r["initialState"]==[0,0,0] or not any(r["initialState"]),r["initialState"]
        packages=package(build,cfg)
        r["packages"]={e:sha((packages/(e+".zip")).read_bytes()) for e in ("chromium","firefox")}
        r["sources"]={f.relative_to(ROOT).as_posix():sha(f.read_bytes().replace(b"\r\n",b"\n")) for f in sorted(set(
            FILES+tuple(ROOT/x for x in ("tools/sprint04-trial/firefox_trust.py","tools/sprint04-trial/stack.py",
                "tools/pair-delivery/browser.mjs","tools/pair-delivery/build.py","tools/pair-request/build.py",
                "tools/inflight/build.py","clients/shared/local-transport/page.js"))+tuple(CORE.glob("*.py"))+tuple(HERE.glob("*.py"))+tuple(HERE.glob("*.mjs"))+
            tuple(ROOT/x for x in up["source_hashes"]())+
            tuple(f for directory in ("core/auth/daily-policy","core/enrollment/inflight","core/auth/live-session",
                "core/enrollment/pair-delivery","core/enrollment/device-admin","clients/shared/pair-delivery",
                "clients/shared/vault-editor","clients/shared/daily-controls","core/infra/local/backup-worker",
                "core/infra/local/backup-destination","clients/shared/lifecycle") for f in (ROOT/directory).iterdir()
                if f.suffix in (".py",".mjs",".js",".html",".yaml"))))}
        r["chosenBeforeWrite"]=expected;persist()
        programs=Path(os.environ["ProgramFiles"])
        engines={}
        for role,name in (("A",owner),("B","firefox" if owner=="chrome" else "chrome"),("C","chrome")):
            binary=programs/("Mozilla Firefox/firefox.exe" if name=="firefox" else "Google/Chrome/Application/chrome.exe")
            if not binary.exists() and name=="chrome":binary=Path(os.environ["LOCALAPPDATA"])/"Google/Chrome/Application/chrome.exe"
            profile=folder/role;profile.mkdir()
            if name=="firefox":subprocess.run([sys.executable,"-B",str(ROOT/"tools/sprint04-trial/firefox_trust.py"),str(profile),str(binary)],
                                              input=trust["caPem"],text=True,check=True)
            engines[role]={"browser":name,"binary":str(binary),"foregroundTiming":True}
        proc=subprocess.Popen(["node",str(HERE/"browser.mjs")],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,encoding="utf8")
        r["browsers"]=ui("init",actionTimeout=75000,engines=engines,folder=str(folder),build=str(packages),
                          pin=up["leaf_pin"](trust,port),origin=origin,deployment=trust["deployment"],master=master)
        ac=r["ac01"];ac["ownerSession"]=ui("unlock",codes=p.admin("codes"))
        item=ac["item"]=ui("save",fields=samples[0],version=1)
        p.env.update(SOURCE_ID=dbrows("SELECT source_id FROM item_backup_cut")[0][0],VAULT_ID=cfg["scope"]["vault"])
        p.command("up","-d","destination","worker","restore")
        for role in "ABC":ui("pair",role)
        assert ui("register",codes=p.admin("codes"))["value"]
        req=packet("C",["sms"])
        partial=ui("pending-attempt","C",request=req)
        assert partial.get("error")
        missing=ui("try-receive","C",request=req)
        assert missing.get("error")
        ui("cancel","C",request=req)
        ac["oneChannel"]={"request":req,"completion":partial,"delivery":missing}
        req=packet("C",["sms","email"])
        assert ui("pending","C",request=req)["state"]=="pending"
        shown=ui("details","C",request=req)
        rejection=ui("reject",request=req,code=shown["code"],codes=p.admin("codes"))
        assert rejection["state"]=="rejected"
        missing=ui("try-receive","C",request=req);assert missing.get("error")
        ac["ownerRejected"]={"request":req,"state":rejection["state"],"delivery":missing};persist()
        req=packet("B",["sms","email"])
        assert ui("pending","B",request=req)["state"]=="pending"
        denied=ui("portal-denied","B",codes=p.admin("codes"));assert denied["denied"]
        shown=ui("details","B",request=req)
        wrong=ui("try-receive","C",request=req)
        assert wrong.get("error")
        choice=ui("approve",request=req,code=shown["code"],codes=p.admin("codes"))
        assert choice["state"]=="approved" and choice["binding"]==shown["binding"]
        assert ui("offer",codes=p.admin("codes"),request=req)["offered"]
        wrong=ui("try-receive","C",request=req,approval=choice["approval"]);assert wrong.get("error")
        got=ui("receive","B",request=req,approval=choice["approval"]);assert got["state"]=="completed"
        ac["pair"]={"request":req,"binding":choice["binding"],"pendingGrant":denied,"wrongRecipient":wrong,"completed":got["event"]}
        for role in "BA":ui("editor",role)
        bsession=ui("unlock","B",codes=p.admin("codes"));bp=ui("upgrade","B")
        assert p.control("policy-authorize-upgrade",{"device":bsession["device"],"fingerprint":bp})["bound"]
        ac["recipientSession"]=ui("unlock","B",codes=p.admin("codes"))
        devices={"A":ac["ownerSession"]["device"],"B":bsession["device"]}
        ac["v1Received"]=ui("read-ui","B",expected=expected[0]["password"])
        assert ac["v1Received"]["fields"]==expected[0]
        ui("unlock",codes=p.admin("codes"))
        for i,role in enumerate("AB",1):ui("race-start",role,item=item,fields=samples[i],operation=str(uuid.uuid4()))
        race=ui("race-go");assert sorted(x["status"] for x in race)==[200,409],race
        winner=next(i for i,result in enumerate(race,1) if result["status"]==200)
        ac["race"]={"answers":race,"winner":"AB"[winner-1],"versions":dbrows("SELECT version,operation_id,sha256 FROM item_versions ORDER BY version"),
                    "feed":dbrows("SELECT seq,item_id,version,operation_id FROM item_backup_feed ORDER BY seq"),"both":{}}
        assert [v[0] for v in ac["race"]["versions"]]==[1,2]
        assert [v[2] for v in ac["race"]["feed"]]==[1,2] and ac["race"]["feed"][1][3]==race[winner-1]["operation"]
        for role in "AB":
            pulled=ui("read-ui",role,expected=expected[winner]["password"])
            assert pulled["fields"]==expected[winner] and pulled["version"]=="v2"
            ac["race"]["both"][role]=pulled
        p.command("pause","backend","worker")
        try:
            ac["isolation"]=json.loads(p.run("docker","inspect",p.command("ps","-q","restore")))[0]["Mounts"]
            ac["isolation"]=[{"volume":m.get("Name"),"path":m["Destination"],"writable":m["RW"]} for m in ac["isolation"] if m["Type"]=="volume"]
            assert all(m["volume"]!=p.project+"_vault" for m in ac["isolation"])
            ac["paused"]={service:p.run("docker","inspect","--format","{{.State.Paused}}",p.command("ps","-q",service)) for service in ("backend","worker")}
            assert set(ac["paused"].values())=={"true"}
            recovered=restore("B",item,2);assert recovered["fields"]==expected[winner],recovered
            ac["isolatedRestore"]=recovered
        finally:p.command("unpause","backend","worker")
        persist()
        r["ac02"]=run_policy_matrix(lambda c:ui(**c),p.control,devices,item,2,expected[winner]["password"]);persist()
        from revocation import run_revocation
        pictures=[]
        def manage(action,target=""):
            path=out.parent/(out.stem+"-portal-"+str(len(pictures)+1)+".png")
            result=ui("manage","A",action=action,target=target,codes=p.admin("codes"),file=str(path))
            pictures.append({"file":path.name,**result});return result
        r["ac03"]=run_revocation(ui,p,devices,item,2,samples[3],expected[winner],manage,restore)
        r["portal"]=pictures
        inbox_query="import sqlite3,json;db=sqlite3.connect('file:/inbox/received.sqlite?mode=ro',uri=True);print(json.dumps(db.execute('select event_id,kind,status from received order by rowid').fetchall()))"
        r["notifications"]=json.loads(p.command("exec","-T","receiver","/usr/bin/python3","-Bc",inbox_query))
        assert r["notifications"]==[[got["event"],"paired","delivered"],[pictures[-1]["event"],"revoked","delivered"]]
        assert pictures[-1]["notification"]=="已送達"
        r["authority"]=p.control("flow-state")
        r["finished"]=now()
        assert not any(x in json.dumps(r) for x in [master,*[v for row in samples for v in row.values()]])
        persist()
    finally:
        if proc:
            proc.stdin.close()
            try:proc.wait(35)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
        if not r.get("finished"):
            r["interruptedAt"]=now()
        p.command("down","--volumes","--remove-orphans")
        assert not p.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+p.project)
        r["cleaned"]=True;persist()


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--owner",choices=("chrome","firefox"),required=True)
    cli.add_argument("--output",type=Path,required=True)
    cli.add_argument("--reviewer",required=True)
    args=cli.parse_args()
    if args.output.exists():cli.error("Use a fresh evidence path")
    args.output.parent.mkdir(exist_ok=True,parents=True)
    with tempfile.TemporaryDirectory(prefix="kg-sp05int-") as folder:
        run(Path(folder),args.owner,args.output.resolve(),args.reviewer)
