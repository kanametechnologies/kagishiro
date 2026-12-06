"""Verify revocation with a pinned Rancher deployment and three isolated Chrome pages."""
from contextlib import ExitStack
from datetime import datetime, timezone
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import runpy
import secrets
import shutil
import socket
import sys
import tempfile
import time
from uuid import uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
ADMIN=ROOT/"tools/device-admin"
sys.path.insert(0,str(ADMIN))
old=runpy.run_path(str(ADMIN/"verify.py"),run_name="device_admin_verification")
ProjectBase,Browser,PortalUI,Protocol,until=(old[k] for k in ("Project","Browser","PortalUI","Protocol","until"))
LIVE=ROOT/"core/auth/live-session"
utc=lambda:datetime.now(timezone.utc).isoformat(timespec="microseconds")
sha=lambda data:hashlib.sha256(data).hexdigest()


class Project(ProjectBase):
    def command(self,*args,body=None):
        cmd=["docker","compose","-p",self.project]
        for f in (old["HERE"]/"compose.yaml",old["HERE"]/"trial.yaml",old["SOURCE"]/"compose.yaml",
                  LIVE/"compose.yaml",LIVE/"acceptance.yaml"):
            cmd+=["-f",str(f)]
        return self.run(*cmd,*args,body=body)


def inputs():
    paths=[*LIVE.glob("*.py"),*LIVE.glob("*.yaml"),HERE/"verify.py",ROOT/"clients/shared/live-session/session.js",
           ROOT/"core/server/items/store.py",ROOT/"core/server/items/entrypoint.py",ROOT/"core/enrollment/pair-request/pair_approval.py",
           ROOT/"core/enrollment/device-admin/directory.py",ROOT/"core/enrollment/device-admin/portal.py",
           ROOT/"core/enrollment/device-admin/portal.js",ROOT/"core/auth/daily-policy/policy.py",
           ROOT/"core/infra/local/rancher/runtime.py"]
    return {p.relative_to(ROOT).as_posix():sha(p.read_bytes().replace(b"\r\n",b"\n")) for p in paths}


class Tab:
    def __init__(self,browser,tab):
        self.browser,self.tab=browser,tab
        self.js("""(async()=>{const mod=await import('./session.js');window.subject=mod.identity;
            window.client=mod.session();return true;})()""")
        self.identity=self.js("window.subject")

    def js(self,expression):
        self.browser.tab=self.tab
        return self.browser.js(expression)

    def act(self,method,*args):
        return self.js("client."+method+"("+",".join(json.dumps(a) for a in args)+")")

    def use(self,verb,path,body,label,identity=False):
        return self.act("use",verb,path,body,label,identity)

    def login(self,p,label):
        identity=self.act("login",p.control("codes"),label+"-identity")
        assert identity["status"]==200
        return self.act("open",label+"-open")


def safe_file(path,data):
    with path.open("x",encoding="utf-8",newline="\n") as f:
        json.dump(data,f,indent=2,ensure_ascii=False)


def run(dest):
    hashes=inputs()
    port=socket.socket()
    with port:
        port.bind(("127.0.0.1",0));number=port.getsockname()[1]
    p=Project(old["IMAGE"],number)
    p.project="kg-live-"+secrets.token_hex(6)
    p.env.update(DOCKER_CONTEXT="default",KAGISHIRO_LIVE_SOURCE=str(LIVE))
    engine=p.run("docker","info","--format","{{.OperatingSystem}}")
    assert "Rancher Desktop" in engine
    assert p.run("docker","image","inspect",old["IMAGE"],"--format","{{.Id}}")==old["IMAGE_ID"]
    project_label="label=com.docker.compose.project="+p.project
    assert not p.run("docker","volume","ls","-q","--filter",project_label)
    e={"story":"SP05-07","started":utc(),"project":p.project,"head":p.run("git","rev-parse","HEAD"),"sourceSha256LF":hashes,
       "os":platform.platform(),"engine":engine,"engineVersion":p.run("docker","version","--format","{{.Server.Version}}"),
       "composeVersion":p.run("docker","compose","version","--short"),"origin":"https://127.0.0.1:"+str(number),
       "image":old["IMAGE_ID"],"cases":{},"observations":[]}
    observed=e["observations"]
    def probe(tab,method,path,body,label,expect,identity=False):
        row=tab.use(method,path,body,label,identity)
        assert row["status"]==expect,(label,row["status"],row["data"].get("error"))
        out=row["data"]
        observed.append({"label":label,"device":tab.identity["jkt"],"returned":utc(),"status":expect,
                         "error":out.get("error"),"ciphertexts":int("ciphertext" in out),"items":len(out.get("items",[])),
                         "version":out.get("version"),"approval":int(bool(out.get("approval"))),
                         "digest":sha(base64.b64decode(out["ciphertext"])) if "ciphertext" in out else None})
        if expect!=200: assert set(out)=={"error"},label
        return row
    item="item-"+secrets.token_hex(8)
    path="/items/"+item
    key=AESGCM.generate_key(256)
    def mutation(previous):
        nonce=secrets.token_bytes(12)
        cipher=nonce+AESGCM(key).encrypt(nonce,secrets.token_bytes(32),item.encode())
        return {"operationId":uuid4().hex,"expectedVersion":previous,"ciphertext":base64.b64encode(cipher).decode()}
    try:
        p.command("up","-d","--wait","--wait-timeout","60")
        trust=p.control("trust")
        e["topology"]=p.topology()
        with tempfile.TemporaryDirectory(prefix="kg-live-") as work, ExitStack() as closing:
            folder=Path(work);ext=folder/"extension"
            old["build"](ext,e["origin"],trust["deployment"])
            shutil.copyfile(ROOT/"clients/shared/live-session/session.js",ext/"session.js")
            manifest=json.loads((ext/"manifest.json").read_text(encoding="utf8"))
            manifest["host_permissions"]=[e["origin"]+"/*"]
            manifest["content_security_policy"]["extension_pages"]="default-src 'self'; connect-src "+e["origin"]+"; form-action 'none'"
            (ext/"manifest.json").write_text(json.dumps(manifest),encoding="utf8")
            def browser(role):
                return closing.enter_context(Browser(old["CHROME"],folder/role,ext,old["leaf_pin"](trust,number)))
            ba,bb=browser("A"),browser("B")
            ui=PortalUI(ba,e["origin"])
            ui.page.call("Emulation.setDeviceMetricsOverride",{"width":1600,"height":1120,"deviceScaleFactor":1,"mobile":False})
            a=Tab(ba,ui.signer)
            bb.visit(bb.origin+"/signer.html")
            b=Tab(bb,bb.tab)
            def new_b_tab():
                target=bb.browser.call("Target.createTarget",{"url":"about:blank"})["targetId"]
                native=Protocol(bb.proc,bb.browser.call("Target.attachToTarget",{"targetId":target,"flatten":True})["sessionId"])
                bb.tab=native;bb.visit(bb.origin+"/signer.html")
                return Tab(bb,native)
            quiet,lost=new_b_tab(),new_b_tab()
            assert quiet.identity==lost.identity==b.identity and b.identity!=a.identity
            e["chrome"]=ba.version
            seed=p.control("live-seed",{"a":a.identity["jwk"],"b":b.identity["jwk"],
                "c":old["jwk"](old["new_key"]().public_key()),"recipient":old["jwk"](old["new_key"]().public_key())})
            e["devices"]={"A":a.identity["jkt"],"B":b.identity["jkt"],"extractable":[a.identity["extractable"],b.identity["extractable"]]}
            state=lambda:p.control("live-state",{"actor":a.identity["jkt"]})
            effects=lambda:p.control("live-effects")
            def ui_snapshot():
                ba.tab=ui.page
                ui.click_signed("list")
                return {"at":utc(),"rows":ui.rows("#events tr")}
            def capture(suffix):
                ba.tab=ui.page
                rect=ui.js("""(()=>{const table=document.querySelector('#events').closest('table');
                    const box=table.parentElement, last=table.rows[table.rows.length-1].cells;
                    if (box.clientWidth+1<box.scrollWidth ||
                        last[last.length-1].getBoundingClientRect().right>box.getBoundingClientRect().right+1)
                        throw Error('route status clipped');
                    const r=table.getBoundingClientRect();
                    return {x:r.x+scrollX,y:r.y+scrollY,width:r.width,height:r.height,scale:1}})()""")
                png=ba.tab.call("Page.captureScreenshot",{"format":"png","captureBeyondViewport":True,"clip":rect})["data"]
                file=dest.with_name(dest.stem+"-"+suffix+".png")
                with file.open("xb") as f:f.write(base64.b64decode(png))
                return file.name
            e["sessions"]={name:t.login(p,name)["data"] for name,t in
                           [("A",a),("B-active",b),("B-idle",quiet),("B-loss-control",lost)]}
            assert len({v["sessionAlias"] for v in e["sessions"].values()})==4
            v1,v2=mutation(None),mutation(1)
            probe(a,"PUT",path,v1,"a-seed",200)
            probe(b,"GET","/items",None,"b-list-valid",200)
            assert probe(b,"GET",path,None,"b-read-valid",200)["data"]["ciphertext"]==v1["ciphertext"]
            probe(b,"PUT",path,v2,"b-write-valid",200)
            e["renewed"]=b.act("refresh","b-refresh-valid")
            assert e["renewed"]["status"]==200 and e["renewed"]["data"]["refreshAlias"]!=e["sessions"]["B-active"]["refreshAlias"]
            assert probe(b,"GET",path,None,"b-read-renewed",200)["data"]["ciphertext"]==v2["ciphertext"]
            def intent(ix):
                bound=seed["bindings"][ix]
                return {"request":bound["request"],"decision":"approve","binding":bound}
            assert probe(b,"POST","/pair/decide",intent(0),"b-approve-valid",200)["data"]["state"]=="approved"
            before=effects()
            print("Successful positive controls on every online route",flush=True)
            # A third B session isolates an already-rotated refresh credential from the two concurrent probes.
            p.control("live-drop",{"label":"b-lost-before"})
            loss=lost.js("client.refresh('b-lost-before').then(()=>false,()=>true)")
            assert loss
            # A separate, server-side sample counts issuance; raw lost material is never exported.
            e["lostBeforeR"]=state()["order"][-1]
            assert e["lostBeforeR"]["detail"]=="b-lost-before"
            ba.tab=ui.page;ui.login(p);ui.click_signed("list")
            ui.choose(b.identity["jkt"],1);ui.click("confirm");ch=ui.await_request()
            e["ownerConfirmedAt"]=utc();ui.submit(ch)
            e["uiCommitted"]={"at":utc(),"rows":ui.rows("#events tr")}
            e["uiCommitted"]["screenshot"]=capture("committed")
            s=state();event=next(r for r in s["directory"]["events"] if r["kind"]=="revoked")
            R=next(r for r in s["order"] if r["kind"]=="revoked")
            assert R["revision"]==event["seq"] and R["detail"]==event["event_id"] and not event["allConfirmed"]
            e["revocation"]={"event":event,"order":R}
            assert int(time.time())<min(e["sessions"]["B-idle"]["expires"],e["renewed"]["data"]["expires"])
            for name,t in (("active",b),("idle",quiet)):
                for method,route,body,op in [("GET","/items",None,"list"),("GET",path,None,"read"),
                        ("PUT",path,mutation(2),"write"),("POST","/pair/decide",intent(1),"approve")]:
                    assert probe(t,method,route,body,"revoked-"+name+"-"+op,403)["data"]["error"]=="device-revoked"
            assert effects()==before
            v3=mutation(2)
            probe(a,"PUT",path,v3,"a-after-write",200)
            assert probe(a,"GET",path,None,"a-after-read",200)["data"]["ciphertext"]==v3["ciphertext"]
            gate={"story":e["story"],"project":p.project,"recorded":utc(),"image":e["image"],"source":hashes,
                  "revocation":e["revocation"],"sessions":e["sessions"],"observations":list(observed),
                  "beforeEffects":before,"afterEffects":effects(),"order":state()["order"]}
            safe_file(dest.with_suffix(".gate.json"),gate)
            print("Verified R; gate evidence written",flush=True)
            denied=lambda r:r["status"]==403 and r["data"]=={"error":"device-revoked"}
            e["preIssuedRefresh"]=b.act("refresh","revoked-refresh")
            assert denied(e["preIssuedRefresh"])
            # The two native pages schedule requests independently against the same device binding.
            assert e["sessions"]["B-idle"]["refreshAlias"]!=e["renewed"]["data"]["refreshAlias"]
            future=int(time.time()*1000)+600
            for tab,name in ((b,"active"),(quiet,"idle")):
                tab.js(f"window.concurrent=new Promise(done=>setTimeout(()=>client.refresh('two-tabs-{name}').then(done),Math.max(0,{future}-Date.now())));true")
            e["twoTabs"]=[tab.js("window.concurrent") for tab in (b,quiet)]
            assert all(denied(r) for r in e["twoTabs"])
            e["lostBeforeRetry"]=lost.act("refresh","retry-pre-r-loss")
            assert e["lostBeforeRetry"]["status"]==403
            p.control("live-drop",{"label":"lost-after"})
            assert b.js("client.refresh('lost-after').then(()=>false,()=>true)")
            e["lostAfterRetry"]=b.act("refresh","retry-post-r-loss");assert denied(e["lostAfterRetry"])
            e["freshId"]=b.act("login",p.control("codes"),"new-id")
            assert e["freshId"]["status"]==200
            e["relogin"]=b.act("open","revoked-new-login")
            assert denied(e["relogin"])
            for method,body in [("GET",None),("PUT",mutation(3))]:
                probe(b,method,path,body,"id-only-"+method.lower(),403,True)
            e["uiOnline"]=ui_snapshot()
            e["uiOnline"]["screenshot"]=capture("online")
            assert "4/5" in str(e["uiOnline"]["rows"]) and "等待各路徑確認" in str(e["uiOnline"]["rows"])
            hold=state()
            e["gatewayBeforePause"]=p.control("live-cache")
            assert b.identity["jkt"] in e["gatewayBeforePause"]["gatewayActive"]
            p.control("live-pause",{"paused":True})
            e["pausedRefresh"]={}
            for t,name in [(a,"A"),(b,"B")]:
                for method,route,body,op in [("GET","/items",None,"list"),("GET",path,None,"read"),
                        ("PUT",path,mutation(3),"write"),("POST","/pair/decide",intent(1),"approve")]:
                    assert probe(t,method,route,body,"pause-"+name+"-"+op,503)["data"]["error"]=="authority-unavailable"
                e["pausedRefresh"][name]=t.act("refresh","pause-"+name+"-refresh")
                assert e["pausedRefresh"][name]=={"status":503,"data":{"error":"authority-unavailable"}}
            e["gatewayDuringPause"]=p.control("live-cache")
            assert e["gatewayDuringPause"]==e["gatewayBeforePause"]
            ba.tab=ui.page
            ctx=ui.api("/prepare",{"action":"list","target":"","name":"","op":""})["data"]
            e["portalRefusedWhilePaused"]=ui.api("/apply",{"nonce":ctx["nonce"],"proof":ui.sign(ctx)})["status"]
            assert e["portalRefusedWhilePaused"]==403
            p.control("live-pause",{"paused":False})
            assert state()["order"]==hold["order"] and state()["directory"]["events"]==hold["directory"]["events"]
            assert probe(a,"GET",path,None,"restored-a",200)["data"]["ciphertext"]==v3["ciphertext"]
            probe(b,"GET",path,None,"restored-b",403)
            previous=p.command("ps","-q","backend")
            p.command("up","-d","--force-recreate","--no-deps","--wait","backend")
            current=p.command("ps","-q","backend");assert previous!=current
            e["restarted"]=[previous,current]
            assert a.login(p,"restart-A")["status"]==200
            e["revokedLoginAfterRestart"]=b.login(p,"restart-B");assert denied(e["revokedLoginAfterRestart"])
            v4=mutation(3);probe(a,"PUT",path,v4,"restart-a-write",200)
            assert probe(a,"GET",path,None,"restart-a-read",200)["data"]["ciphertext"]==v4["ciphertext"]
            ba.tab=ui.page;ba.visit(e["origin"]+"/");ui.login(p)
            e["uiAfterRestart"]=ui_snapshot()
            assert "4/5" in str(e["uiAfterRestart"]["rows"])
            e["final"]=state();e["effects"]=effects()
            assert [r[1] for r in e["effects"]["versions"]]==[a.identity["jkt"],b.identity["jkt"],a.identity["jkt"],a.identity["jkt"]]
            assert e["effects"]["approvals"]==before["approvals"]
            assert not [r for r in e["final"]["order"] if r["device"]==b.identity["jkt"] and
                        r["position"]>R["position"] and r["kind"]!="denied"]
            e["pathTiming"]={}
            for op in ("list","read","write","approve","refresh"):
                rows=[r for r in e["final"]["order"] if r["device"]==b.identity["jkt"] and r["route"]==op]
                e["pathTiming"][op]={
                    "lastAllowed":max((r for r in rows if r["position"]<R["position"]),key=lambda r:r["position"]),
                    "firstRefused":min((r for r in rows if r["position"]>R["position"] and r["kind"]=="denied"),key=lambda r:r["position"])}
            assert inputs()==hashes,"source changed during run"
    finally:
        p.command("down","--volumes","--timeout","1")
        assert not p.run("docker","volume","ls","-q","--filter",project_label)
    e["cleaned"]=True;e["finished"]=utc()
    return e


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    output=parser.parse_args().output
    if output.exists() or output.with_suffix(".gate.json").exists():
        raise SystemExit("provide a new output path")
    output.parent.mkdir(exist_ok=True,parents=True)
    safe_file(output,run(output))
    print("SP05-07 passed; redacted evidence:",output)
