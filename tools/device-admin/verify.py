"""Operate the local device administration Portal with a fresh Chrome profile and Rancher volumes."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import sys
import tempfile
import time
from uuid import uuid4

from kit import ROOT, SOURCE, build
sys.path.insert(0,str(ROOT/"tools/sprint04-trial"))
from stack import Stack, HERE, leaf_pin
sys.path.insert(0,str(ROOT/"tools/backup-restore"))
from browser import Browser, Protocol, until
from protocol import jwk, new_key, thumbprint

IMAGE = "kagishiro-sp04-local:ef40a320eef61e95"
IMAGE_ID = "sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b"
CHROME = Path(os.environ.get("PROGRAMFILES",r"C:\Program Files"))/"Google/Chrome/Application/chrome.exe"


class Project(Stack):
    def command(self,*args,body=None):
        return self.run("docker","compose","-p",self.project,"-f",str(HERE/"compose.yaml"),
                        "-f",str(SOURCE/"compose.yaml"),*args,body=body)

    def control(self,op,data=None):
        return json.loads(self.command("exec","-T","backend","/usr/bin/python3","-B",
                          "/app/core/enrollment/device-admin/portal.py",op,body=data))

    def sqlite(self,role,file,sql):
        program="import sqlite3,json,sys;db=sqlite3.connect(sys.argv[1]);db.row_factory=sqlite3.Row;print(json.dumps([dict(r) for r in db.execute(sys.argv[2])]))"
        return json.loads(self.command("exec","-T",role,"/usr/bin/python3","-Bc",program,file,sql))

    def directory(self,table):
        return self.sqlite("backend","/data/devices.sqlite","SELECT * FROM "+table+" ORDER BY rowid")


class PortalUI:
    def __init__(self, browser, origin):
        self.browser=browser
        self.origin=origin
        self.page=browser.tab
        tab=browser.browser.call("Target.createTarget",{"url":"about:blank"})
        attached=browser.browser.call("Target.attachToTarget",{"targetId":tab["targetId"],"flatten":True})
        self.signer=Protocol(browser.proc,attached["sessionId"])
        browser.tab=self.signer
        browser.visit(browser.origin+"/signer.html")
        self.fingerprint=until(lambda:self.js("document.querySelector('#jkt')?.textContent"),"device fingerprint")
        browser.tab=self.page
        browser.visit(origin+"/")

    def js(self,expr):
        return self.browser.js(expr)

    def fill(self,id_,value):
        self.js(f"document.getElementById({json.dumps(id_)}).value={json.dumps(value)};true")

    def click(self,id_):
        self.js(f"document.getElementById({json.dumps(id_)}).click();true")

    def status(self):
        return self.js("document.getElementById('status').textContent")

    def login(self,project):
        codes=project.control("codes")
        for id_,value in [("actor",self.fingerprint),("owner",codes["ownerCode"]),("mfa",codes["mfaCode"])]:
            self.fill(id_,value)
        self.js("document.querySelector('#login button').click();true")
        until(lambda:self.status()=="Owner 已登入","Owner login")

    def choose(self,target,index):
        self.js("document.querySelector('#devices tr[data-id='+CSS.escape("+json.dumps(target)+
                ")+']').querySelectorAll('button')["+str(index)+"].click();true")

    def await_request(self):
        until(lambda:self.js("!document.getElementById('pending').hidden && document.getElementById('challenge').value"),"device challenge")
        return json.loads(self.js("document.getElementById('challenge').value"))

    def sign(self,context):
        self.browser.tab=self.signer
        try:
            self.fill("input",json.dumps(context,ensure_ascii=False));self.click("preview")
            assert self.js("!document.getElementById('approve').disabled")
            assert context["action"] in self.js("document.getElementById('intent').textContent")
            self.click("approve")
            return until(lambda:self.js("document.getElementById('signed').value"),"device signature")
        finally:
            self.browser.tab=self.page

    def submit(self,context,want="已取得權威結果"):
        self.fill("proof",self.sign(context));self.click("submit")
        until(lambda:self.status()==want,"Portal result "+want)

    def click_signed(self,id_):
        self.click(id_);ctx=self.await_request();self.submit(ctx)
        return ctx

    def rows(self,selector):
        return self.js("Array.from(document.querySelectorAll("+json.dumps(selector)+
                       "),r=>({id:r.dataset.id??r.dataset.event,cells:Array.from(r.cells,c=>c.textContent)}))")

    def api(self,path,data,anonymous=False):
        expr="""(async()=>{const r=await fetch(PATH,{method:'POST',credentials:CREDS,
          headers:{'Content-Type':'application/json'},body:JSON.stringify(BODY)});return {status:r.status,data:await r.json()}})()"""
        return self.js(expr.replace("PATH",json.dumps(path)).replace("CREDS",json.dumps("omit" if anonymous else "same-origin"))
                       .replace("BODY",json.dumps(data)))


def exercise(p, ui, b, c, dest):
    ui.login(p)
    ui.click_signed("list")
    before=ui.rows("#devices tr")
    assert len(before)==3 and before[0]["cells"][0].endswith("（目前設備）")
    assert all(len(row["cells"])==7 and row["id"]==row["cells"][2] for row in before)
    assert before[1]["cells"][0]==before[2]["cells"][0]=="旅行筆電"
    assert before[2]["cells"][3:6]==["尚未登錄","尚未使用","待批准"]
    ui.choose(b,0);ui.fill("newName","旅行乙");ui.click_signed("confirm")
    after=ui.rows("#devices tr")
    assert after[1]["cells"][0]=="旅行乙" and after[1]["cells"][1:]==before[1]["cells"][1:]
    assert before[0]["cells"][:4]+before[0]["cells"][5:]==after[0]["cells"][:4]+after[0]["cells"][5:]
    assert before[2]==after[2]
    out={"AC01":{"before":before,"after":after,"persistentRows":p.directory("devices")}}

    ui.choose(b,1);ui.click("cancel");assert ui.status()=="已取消"
    rows=p.directory("events"); assert [r["kind"] for r in rows]==["paired"]
    intent={"action":"revoke","target":b,"op":str(uuid4()),"name":""}
    anonymous=ui.api("/prepare",intent,True)["status"]
    def prepare():
        resp=ui.api("/prepare",intent);assert resp["status"]==200
        return resp["data"]
    ch=prepare();missing=ui.api("/apply",{"nonce":ch["nonce"],"proof":""})["status"]
    ch=prepare();wrong=new_key();signer=thumbprint(wrong.public_key())
    # Present a well-formed signature made by another key, and a genuine device
    # signature for a different target. None may change the authoritative ledger.
    import jwt
    def wrong_signature(ch):
        return jwt.encode({"iss":signer,"aud":ui.origin,"iat":int(time.time()),"exp":ch["expires"],"intent":ch},
                          wrong,algorithm="ES256",headers={"typ":"device-management+jwt","jwk":jwk(wrong.public_key())})
    other_key=ui.api("/apply",{"nonce":ch["nonce"],"proof":wrong_signature(ch)})["status"]
    ch=prepare();changed=ui.api("/apply",{"nonce":ch["nonce"],"proof":ui.sign(dict(ch,target=c))})["status"]
    assert [anonymous,missing,other_key,changed]==[403]*4
    assert p.directory("events")==rows
    assert [r["state"] for r in p.directory("devices")]==["active","active","pending"]
    ui.choose(b,1);ui.click("confirm");ch=ui.await_request()
    assert ch["target"]==b
    op=ch["op"];p.control("drop-next",{"op":op})
    ui.submit(ch,"回覆中斷。請查回上次操作。")
    writes=p.directory("events")
    assert [r["kind"] for r in writes]==["paired","revoked"]
    event=writes[1]
    assert event["target"]==b and event["actor"]==ui.fingerprint and event["seq"]>writes[0]["seq"]
    assert event["delivery"]=="pending"
    retry={**intent,"op":op}
    ch=ui.api("/prepare",retry)["data"]
    repeat=ui.api("/apply",{"nonce":ch["nonce"],"proof":ui.sign(ch)})
    assert repeat["status"]==200 and repeat["data"]["receipt"]["event_id"]==event["event_id"]
    assert ui.api("/apply",{"nonce":ch["nonce"],"proof":ui.sign(ch)})["status"]==403
    ui.click_signed("lookup");receipt=ui.js("document.getElementById('receipt').textContent")
    assert op in receipt and event["event_id"] in receipt and str(event["seq"]) in receipt
    pending_rows=ui.rows("#events tr")
    assert all(r["cells"][3]=="待通知" for r in pending_rows)
    assert "等待各路徑確認 0/5" in pending_rows[1]["cells"][4]
    image=ui.browser.tab.call("Page.captureScreenshot",{"format":"png","captureBeyondViewport":True})["data"]
    screenshot=dest.with_suffix(".png")
    with screenshot.open("xb") as f:f.write(base64.b64decode(image))
    ui.browser.visit(ui.origin+"/");ui.login(p);ui.click_signed("lookup")
    assert ui.js("document.getElementById('receipt').textContent")==receipt
    container_before=p.command("ps","-q","backend")
    p.command("up","-d","--no-deps","--force-recreate","--wait","backend")
    container_after=p.command("ps","-q","backend")
    assert container_before!=container_after
    denied_session=ui.api("/prepare",{"action":"list","op":"","name":"","target":""})["status"]
    assert denied_session==403
    ui.browser.visit(ui.origin+"/");ui.login(p);ui.click_signed("lookup")
    assert ui.js("document.getElementById('receipt').textContent")==receipt
    assert p.directory("events")==writes
    assert [r["state"] for r in p.directory("devices")]==["active","revoked","pending"]
    mutations=p.directory("operations")
    assert len(mutations)==2 and [m["action"] for m in mutations]==["rename","revoke"]
    out["AC02"]={"cancelled":True,"eventCountAfterCancel":len(rows),"denied":{"missingOwnerSession":anonymous,
        "missingDeviceProof":missing,"differentKey":other_key,"differentSignedTarget":changed,"oldSessionAfterRestart":denied_session},
        "lostResponse":"closed after commit and before HTTP response","operationId":op,"event":event,"sameOperationRetry":repeat["data"]["receipt"],
        "refreshReceipt":receipt,"restartedReceipt":receipt,"backendContainers":[container_before,container_after],
        "screenBeforeReceipts":pending_rows,"screenshot":screenshot.name,"mutations":mutations}

    p.command("start","receiver")
    until(lambda:all(r["delivery"]=="delivered" for r in p.directory("events")),"background notification catch-up")
    get_inbox=lambda:p.sqlite("receiver","/inbox/received.sqlite","SELECT * FROM received ORDER BY rowid")
    delivered=get_inbox()
    assert len(delivered)==2 and all(set(r)=={"event_id","kind","status","count"} for r in delivered)
    assert [r["event_id"] for r in delivered]==[r["event_id"] for r in writes]
    assert [r["count"] for r in delivered]==[1,1]
    # A sender retry after losing delivery acknowledgement uses the real receiver socket.
    replay="import sys;sys.path.insert(0,'/app/core/enrollment/device-admin');from receiver import deliver;import json;print(json.dumps([deliver(x) for x in json.load(sys.stdin)]))"
    assert json.loads(p.command("exec","-T","backend","/usr/bin/python3","-Bc",replay,
                            body=[{k:r[k] for k in ("event_id","kind")} for r in writes]))==[True,True]
    retried=get_inbox()
    assert [r["count"] for r in retried]==[2,2] and len(retried)==2
    assert p.directory("operations")==mutations
    assert [dict(r,delivery="pending") for r in p.directory("events")]==writes
    ui.click_signed("list")
    final=ui.rows("#events tr")
    assert all(r["cells"][3]=="已送達" for r in final)
    assert "等待各路徑確認 0/5" in final[1]["cells"][4]
    # The five actual consuming routes belong to later cards. Prove how the
    # Portal projects independently supplied observations on a discardable copy.
    program="""
import json, sqlite3, sys, tempfile
from pathlib import Path
sys.path.insert(0,'/app/core/enrollment/device-admin')
from directory import Directory, PATHS, Refused
event, actor = json.load(sys.stdin)
with tempfile.TemporaryDirectory() as work:
    copy = Path(work)/'copy.sqlite'
    with sqlite3.connect('/data/devices.sqlite') as source, sqlite3.connect(copy) as replica:
        source.backup(replica)
    registry = Directory(copy)
    try:
        registry.observe_denial(event['event_id'],event['seq']-1,event['target'],PATHS[0])
    except Refused:
        pass
    else:
        raise AssertionError('wrong revision acceptance')
    views = []
    for i,route in enumerate(PATHS):
        for _ in range(2):
            registry.observe_denial(event['event_id'],event['seq'],event['target'],route)
        if i in (0,len(PATHS)-1):
            with registry.connect() as db:
                views.append(registry.snapshot(db,actor))
    print(json.dumps(views))
"""
    views=json.loads(p.command("exec","-T","backend","/usr/bin/python3","-Bc",program,body=[event,ui.fingerprint]))
    projected=[]
    for view,label in zip(views,("等待各路徑確認 1/5","各路徑已確認生效 5/5"),strict=True):
        ui.js("(async()=>{const {render}=await import('/portal.js');render("+json.dumps(view)+");return true})()")
        text=ui.rows("#events tr")[1]["cells"][4]
        assert text.startswith(label)
        projected.append(text)
    ui.click_signed("list")
    assert ui.rows("#events tr")==final
    assert not p.directory("route_observations")
    out["AC02"]["presentationControl"]={"source":"isolated-copy-and-fixture-path-observations",
        "wrongRevisionRefused":True,"duplicateReceiptsDoNotAdvanceCount":True,"portalText":projected,
        "realConfirmedPaths":0}
    out["AC03"]={"pausedEvents":pending_rows,"deliveredOnce":delivered,"afterRedelivery":retried,
                "finalPortal":final,"finalStates":[r["state"] for r in p.directory("devices")],
                "durableEvents":len(writes),"successfulOperations":len(mutations)}
    return out


def main(dest):
    if dest.exists() or dest.with_suffix(".png").exists():
        raise FileExistsError("choose a fresh evidence path")
    dest.parent.mkdir(parents=True,exist_ok=True)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
    p=Project(IMAGE,port);p.project="kg-sp05-admin-"+secrets.token_hex(7)
    context=p.run("docker","context","show")
    endpoint=p.run("docker","context","inspect",context,"--format","{{.Endpoints.docker.Host}}")
    assert endpoint.startswith("npipe:") and not os.environ.get("DOCKER_HOST")
    operating_system=p.run("docker","info","--format","{{.OperatingSystem}}")
    assert "Rancher Desktop" in operating_system
    assert p.run("docker","image","inspect",IMAGE,"--format","{{.Id}}")==IMAGE_ID
    assert not p.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+p.project)
    before=time.time()
    try:
        p.command("up","-d","--wait","--pull","never")
        p.command("stop","receiver")
        trust=p.control("trust"); origin=trust["url"]
        with tempfile.TemporaryDirectory() as work:
            temp=Path(work);ext=temp/"signer";build(ext,origin,trust["deployment"])
            with Browser(str(CHROME),temp/"chrome",ext,leaf_pin(trust,port)) as browser:
                browser.tab.call("Emulation.setDeviceMetricsOverride",{"width":1430,"height":980,"deviceScaleFactor":1,"mobile":False})
                ui=PortalUI(browser,origin)
                b,c=[thumbprint(new_key().public_key()) for _ in range(2)]
                p.control("fixture",{"a":ui.fingerprint,"b":b,"c":c})
                result=exercise(p,ui,b,c,dest)
                result["chrome"]=browser.version
        result.update(story="SP05-05",project=p.project,engine=p.run("docker","version","--format","{{.Server.Version}}"),
                      image=IMAGE_ID,deployment=trust["deployment"],port=port,startedUnix=before,endedUnix=time.time(),
                      fixture={"current":ui.fingerprint,"target":b,"pending":c},
                      engineOS=operating_system,endpoint=endpoint,codeSha256LF={})
        for f in [*sorted(SOURCE.glob("*")),*(Path(__file__).resolve().parent/n for n in ("kit.py","verify.py")),
                  HERE/"runtime.py",HERE/"compose.yaml",HERE/"edge.py",ROOT/"core/auth/device-proof-lab/protocol.py",
                  ROOT/"clients/shared/local-transport/page.js",ROOT/"clients/shared/vault-editor/profile.js"]:
            if f.is_file():
                result["codeSha256LF"][f.relative_to(ROOT).as_posix()]=hashlib.sha256(f.read_bytes().replace(b"\r\n",b"\n")).hexdigest()
    except Exception:
        logs=p.command("logs","--no-color","--no-log-prefix","backend","receiver")
        diagnostics=[line for line in logs.splitlines() if line.startswith(("  File ","TypeError:","ImportError:","ModuleNotFoundError:","OSError:","AttributeError:","PermissionError:","sqlite3.","SyntaxError:","FileNotFoundError:"))]
        if diagnostics: print("\n".join(diagnostics[-10:]),file=sys.stderr)
        raise
    finally:
        p.command("down","--volumes")
    assert not p.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+p.project)
    result["projectVolumesAfterCleanup"]=0
    with dest.open("x",encoding="utf-8",newline="\n") as f:json.dump(result,f,ensure_ascii=False,indent=2)
    print(p.project,"AC01 AC02 AC03 passed",dest)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    main(parser.parse_args().output)
