"""WREL-04. Operate a fresh signed pair through WinForms and real Chrome on a local Rancher."""
import argparse
import base64
from collections import Counter
from contextlib import ExitStack
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import subprocess
import sys
import time

from PIL import ImageGrab
import check_gui as native

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools/sprint07-local"))
import browser_steps as ui
from acceptance import until


def digest(value):
    return hashlib.sha256(value).hexdigest()


def main_window(pid, title):
    return next((h for h in native.windows(pid) if native.caption(h) == title), None)


class Wizard:
    """Only enumerate and operate windows owned by our dedicated setup process."""
    def __init__(self, exe, home):
        self.proc = subprocess.Popen([str(exe), "--home", str(home)])
        self.root = until(lambda: main_window(self.proc.pid, "Kagishiro Windows Preview"), "setup window")
        control = self.named(self.root, "首機授權與本機驗證碼")
        native.USER.PostMessageW(control, 0x00F5, 0, 0)
        self.window = until(lambda: main_window(self.proc.pid, "Kagishiro 首機授權與本機驗證碼"), "enrollment form")
        self.fields = until(self.find_fields, "eight public/transient controls")
        until(lambda: "Vault" in native.caption(self.fields[0]), "installation identity on native form", 100)

    def named(self, parent, text):
        return next(h for h in native.windows(self.proc.pid, parent) if native.caption(h) == text)

    def find_fields(self):
        fields = []
        for hwnd in native.windows(self.proc.pid, self.window):
            name = ctypes.create_unicode_buffer(120)
            native.USER.GetClassNameW(hwnd, name, 120)
            if ".EDIT." in name.value.upper():
                rect = wintypes.RECT()
                native.USER.GetWindowRect(hwnd, ctypes.byref(rect))
                fields.append((rect.top, hwnd))
        if len(fields) == 8:
            return [h for _,h in sorted(fields)]

    def put(self, index, value):
        text = ctypes.create_unicode_buffer(value)
        native.USER.SendMessageW(self.fields[index], 0x000C, 0, ctypes.addressof(text))

    def click(self, text):
        native.USER.SetForegroundWindow(self.window)
        native.USER.PostMessageW(self.named(self.window, text), 0x00F5, 0, 0)

    def admin(self, op):
        assert op == "codes"
        old=native.caption(self.fields[3])
        self.click("顯示本機測試碼")
        def changed():
            current=native.caption(self.fields[3])
            if current!=old:
                return re.fullmatch(r"Owner  (\S+)     MFA  (\S+)",current)
        match = until(changed,
                      "read real local test factors", 90)
        return dict(ownerCode=match[1], mfaCode=match[2])

    def authorize(self, key, fingerprint):
        codes = self.admin("codes")
        self.put(1, json.dumps(key)); self.put(2, fingerprint)
        self.put(4, codes["ownerCode"]); self.put(5, codes["mfaCode"])
        self.click("我已在可信插件核對部署、Vault 及設備指紋")
        self.click("授予這台設備一次首機註冊")
        return until(lambda: native.caption(self.fields[6]), "production single-use grant", 100)

    def activate(self, public):
        self.click("驗證公開授權檔並啟用管理後臺")
        def picker():
            for hwnd in native.windows(self.proc.pid):
                name = ctypes.create_unicode_buffer(120)
                native.USER.GetClassNameW(hwnd, name, 120)
                if (name.value == "#32770" or native.caption(hwnd)=="選擇可信插件匯出的公開綁定檔") and native.USER.IsWindowVisible(hwnd):
                    return hwnd
        hwnd = until(picker, "native signed-binding file picker")
        def edit():
            for h in native.windows(self.proc.pid, hwnd):
                name = ctypes.create_unicode_buffer(120)
                native.USER.GetClassNameW(h, name, 120)
                if name.value == "Edit" and native.USER.GetDlgCtrlID(h) in (1148,1152,1001):
                    return h
        text = ctypes.create_unicode_buffer(str(public))
        native.USER.SendMessageW(until(edit, "file-name edit"), 0x000C, 0, ctypes.addressof(text))
        ok = next(h for h in native.windows(self.proc.pid, hwnd) if native.USER.GetDlgCtrlID(h)==1)
        native.USER.PostMessageW(ok, 0x00f5, 0, 0)
        def completion():
            for h in native.windows(self.proc.pid, self.window):
                label=native.caption(h)
                if label.startswith("本機首機引導無法完成"):
                    raise RuntimeError("signed-public activation refused")
                if label.startswith("公開簽章已驗證"):
                    return True
        until(completion,"management binding installed through GUI",130)

    def close(self):
        if self.proc.poll() is not None:
            return
        native.USER.PostMessageW(self.window,0x10,0,0)
        native.USER.PostMessageW(self.root,0x10,0,0)
        try:
            self.proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            self.proc.terminate()


class Observation(ui.ObservedPipe):
    """Count synthetic marker matches in memory. Keep only public timing data and totals."""
    def __init__(self, pipe, markers, origin):
        super().__init__(pipe)
        self.markers = markers
        self.origin = origin
        self.hits = 0
        self.bytes = 0
        self.paths = Counter()
        self.methods = Counter()
        self.management_missing_body = 0
        self.responses = []
        self.paused = None

    def readline(self):
        line = super().readline()
        if not line:
            return line
        packet = json.loads(line)
        p = packet.get("params", {})
        method = packet.get("method")
        if method == "Network.requestWillBeSent":
            req=p["request"]
            if req["url"].startswith(self.origin+"/"):
                material=json.dumps([req["url"],req["headers"],req.get("postData","")],ensure_ascii=False).encode()
                self.hits+=sum(material.count(m) for m in self.markers)
                self.bytes+=len(material)
                self.paths[req["url"].removeprefix(self.origin).split("?")[0]]+=1
                route=req["url"].removeprefix(self.origin).split("?")[0]
                self.methods[req["method"]+" "+route]+=1
                if route.startswith("/management/") and req.get("hasPostData") and "postData" not in req:
                    self.management_missing_body+=1
        if method=="Network.responseReceived":
            r=p["response"]
            if r["url"].startswith(self.origin+"/management/"):
                headers={k.lower():v for k,v in r["headers"].items()}
                self.responses.append((r["url"].split("/")[-1],p["requestId"],r["status"],headers.get("date")))
        if method=="Fetch.requestPaused":
            self.paused=p["requestId"]
        return line


def capture(win, path):
    return win.shot(path)


def installed_api(win):
    return ui.management_api(win, "/management/devices")


def endpoints(home, stage, target):
    def call(*args):
        subprocess.run([str(exe),"--home",str(home),*map(str,args)],check=True,timeout=240)
        assert json.loads((home/"last-operation.json").read_bytes())["ok"]
    exe, = stage.glob("*.exe")
    plugin, = stage.glob("*-offline.zip")
    pin = target.read_text().strip()
    call("install", ui.devices.free_ports()[0])
    call("prepare-plugin",stage/"release-manifest.json",plugin,pin)
    return exe, {p.name:digest(p.read_bytes()) for p in (exe,plugin)}


def run(args):
    os.environ["KG_WREL04_TIMING"]="1"
    home = args.home.resolve()
    if args.repeat_active and not args.synthetic_stdin:
        raise ValueError("repeat requires the original synthetic fixture on stdin")
    if not args.repeat_active:
        home.mkdir(parents=True,exist_ok=False)
    out = args.output.resolve()
    out.mkdir(parents=True,exist_ok=True)
    if args.repeat_active:
        exe,=args.stage.resolve().glob("*.exe")
        prior=json.loads((home/"observation-progress.json").read_bytes())["observations"]
        artifacts=prior["artifacts"]
        assert digest(exe.read_bytes())==artifacts[exe.name]
    else:
        exe, artifacts=endpoints(home,args.stage.resolve(),args.pin)
    project=ui.devices.project_at(home/"state")
    cfg=project.c
    origin="https://127.0.0.1:"+str(cfg["port"])
    profile=home/"Chrome/profile"
    extension=home/"Chrome/extension"
    if not args.repeat_active:
        ui.initialize_profile(str(args.chrome),profile)
        ui.devices.trust_test_roots(profile,[cfg])
        ui.devices.enable_chain_observation(profile)
    secret=sys.stdin.readline().strip() if args.synthetic_stdin else "WREL04-"+secrets.token_urlsafe(28)
    if not re.fullmatch(r"WREL04-[-_a-zA-Z0-9]{30,64}",secret):
        raise ValueError("synthetic fixture required")
    wrong="WREL04-WRONG-"+secrets.token_urlsafe(20)
    markers=[s.encode() for s in (secret,wrong)]
    e={"story":"WREL-04","timestampUtc":datetime.now(timezone.utc).isoformat(),"artifacts":artifacts,
       "windows":platform.platform(),"engine":native.docker("info","--format","{{.OperatingSystem}} {{.ServerVersion}}"),
       "project":cfg["project"],"AC01":{},"AC02":{},"AC03":{}}
    if args.repeat_active:
        assert prior["project"]==cfg["project"]
        e["AC01"]=prior["AC01"]
    one,two,three=[e[k] for k in ("AC01","AC02","AC03")]
    def checkpoint(stage):
        (home/"observation-progress.json").write_text(json.dumps({"stage":stage,"observations":e},
              ensure_ascii=False,indent=2),encoding="utf8")
    with ExitStack() as session:
        wiz=Wizard(exe,home); session.callback(wiz.close)
        def browser():
            br=ui.devices.open_page(str(args.chrome),profile,extension)
            session.callback(lambda:br.__exit__() if br.proc.poll() is None else None)
            return br
        if not args.repeat_active:
            one["blank"]=ui.devices.database(project)
            assert not one["blank"]["devices"] and not one["blank"]["vaults"]
            one["wizardInstallation"]=native.caption(wiz.fields[0])
            assert all(cfg["identity"][k] in one["wizardInstallation"] for k in ("deployment","vault"))
            ImageGrab.grab(window=wiz.window).save(out/"01-installation.png")
        a=browser()
        e["chrome"]=a.version
        assert a.origin==native.caption(wiz.fields[7])
        signer=a.js("({key:JSON.parse(document.querySelector('#public-key').textContent), fingerprint:document.querySelector('#identity').textContent})")
        device=signer["fingerprint"]
        assert ui.devices.info(a)["signing"]==device
        one["device"]=device
        one["extensionOrigin"]=a.origin
        if not args.repeat_active:
            grant=wiz.authorize(signer["key"],device)
            a.tab.call("Network.setBlockedURLs",{"urls":["*/first/finish"]})
            interrupted=ui.devices.act(a,"first",{"master":secret,"first-code":grant})
            assert "error" in interrupted
            a.__exit__()
            one["beforeRetry"]=ui.devices.database(project)
            assert not one["beforeRetry"]["vaults"] and not one["beforeRetry"]["devices"]
            a=browser()
            assert device==ui.devices.info(a)["signing"]
            receipt=ui.devices.act(a,"first",{"master":secret,"first-code":grant})
            assert receipt["committed"] and receipt["device"]==device
            one["receipt"]={k:receipt[k] for k in ("committed","device","vault","request")}
            one["usedGrantRetry"]=ui.devices.act(a,"first",{"master":secret,"first-code":grant})["error"]
            assert one["usedGrantRetry"]=="/first/start 403"
            one["after"]=ui.devices.database(project)
            assert one["after"]["devices"]==[[device,"active"]] and len(one["after"]["vaults"])==1
            public=ui.public_binding(a,secret,home/"downloads")
            wiz.close()
            wiz=Wizard(exe,home); session.callback(wiz.close)
            wiz.activate(public)
            one["publicBindingSha256"]=digest(public.read_bytes())
            one["pinMatches"]=json.loads(public.read_bytes())==json.loads((home/"state/management-public.json").read_bytes())
            assert one["pinMatches"]
            checkpoint("native-first-device-and-management-pin")
            print("WREL-04 native enrollment and public activation passed",flush=True)
        observer=Observation(a.proc.stdout,markers,origin)
        a.proc.stdout=observer
        a.browser.call("Storage.clearCookies")  # This Chrome process owns only the disposable profile.
        first_page=ui.newtab(a,origin+"/manage/")
        unauthenticated=installed_api(first_page)
        win=ui.management_login(a,origin+"/manage/",wiz,secret)
        state=win.state()
        assert state["rows"][0]["id"]==device and len(state["rows"])==1
        two["positive"]=state
        capture(win,out/"02-directory.png")
        def response(action,view):
            entry=next(r for r in reversed(observer.responses) if r[0]==action)
            return json.loads(view.pipe.call("Network.getResponseBody",{"requestId":entry[1]})["body"])
        receipt=response("claim",win)
        assert receipt["expires"]-receipt["issued"]==900
        print("Real 900-second session boundary running",flush=True)
        expiry=receipt["expires"]
        two["serverSession"]={k:receipt[k] for k in ("issued","expires")}
        checkpoint("authenticated-and-real-session-timer-started")
        def denied(status,body):
            assert status==403 and isinstance(body,dict) and set(body)=={"error"}
            return {"status":status,"protectedRows":0,"error":body["error"]}
        bad=ui.management_login(a,origin+"/manage/",wiz,wrong,positive=False)
        two["wrongPassword"]={"page":bad.state()}
        assert not two["wrongPassword"]["page"]["rows"]
        capture(bad,out/"03-wrong-password.png")
        fresh=ui.newtab(a,origin+"/manage/")
        two["noSession"]=denied(*unauthenticated)
        baseline={x["targetId"] for x in a.browser.call("Target.getTargets")["targetInfos"]}
        fresh.js("document.querySelector('#start').click()")
        tid=until(lambda:next((x["targetId"] for x in a.browser.call("Target.getTargets")["targetInfos"]
              if x["targetId"] not in baseline and x["url"].startswith(a.origin+"/approve-management.html#")),None),"confirmation tab")
        dialog=ui.Window(a,tid)
        until(lambda:dialog.js("document.querySelector('#approval')?.hidden===false"),"verified confirmation")
        dialog.pipe.call("Fetch.enable",{"patterns":[{"urlPattern":"*/management/confirm","requestStage":"Request"}]})
        codes=wiz.admin("codes")
        dialog.js("""(([p,c,m])=>{document.querySelector('#master').value=p;document.querySelector('#owner-code').value=c;
            document.querySelector('#daily-mfa').value=m;document.querySelector('#approve').click()})(%s)"""%
                  json.dumps([secret,codes["ownerCode"],codes["mfaCode"]]))
        until(lambda:dialog.js("true") and observer.paused,"normal signed proof held before transmission",50)
        end=response("challenge",dialog)["challenge"][10]
        while time.time()<end+0.15:
            time.sleep(max(0,min(1,end+0.15-time.time())))
        dialog.pipe.call("Fetch.continueRequest",{"requestId":observer.paused})
        until(lambda:dialog.js("document.querySelector('#approval').hidden"),"expired challenge decision",20)
        reply=next(r for r in reversed(observer.responses) if r[0]=="confirm")
        assert reply[2]==403
        two["challengeAtDeadline"]={"issued":end-60,"expires":end,"actualResponseDate":reply[3],
            "serverHttp":reply[2],"protectedRows":len(fresh.state()["rows"])}
        assert int(parsedate_to_datetime(reply[3]).timestamp())>=end
        three["management"]={k:state["scope"][k] for k in ("deployment","vault")}
        page=ui.newtab(a,a.origin+"/devices.html")
        three["plugin"]=page.js("fetch('deployment.json').then(r=>r.json()).then(v=>({vault:v.vault,deployment:v.deployment}))")
        actual=json.loads(project.compose("exec","-T","backend","/usr/bin/python3","-Bc",
          "import json,sqlite3;db=sqlite3.connect('file:/data/enrollment.sqlite?mode=ro',uri=True);print(json.dumps({'vault':db.execute('select vault from vaults').fetchone()[0],'deployment':json.load(open('/data/identity.json'))['deployment']}))"))
        three["durableDatabase"]=actual
        assert actual==three["management"]==three["plugin"]
        checkpoint("challenge-complete-waiting-for-session-boundary")
        print("WREL-04 public IDs, wrong password and live 60s challenge checked",flush=True)
        while time.time()<expiry-2.0:
            time.sleep(max(0,min(10,expiry-2.0-time.time())))
        before=installed_api(win)
        assert before[0]==200 and len(before[1]["devices"])==1
        two["serverSession"]["lastAcceptedDate"]=next(r[3] for r in reversed(observer.responses) if r[0]=="devices")
        assert int(parsedate_to_datetime(two["serverSession"]["lastAcceptedDate"]).timestamp())<expiry
        while time.time()<expiry+0.12:
            time.sleep(.02)
        two["expiredSession"]=denied(*installed_api(win))
        two["expiredSession"]["date"]=next(r[3] for r in reversed(observer.responses) if r[0]=="devices")
        assert int(parsedate_to_datetime(two["expiredSession"]["date"]).timestamp())>=expiry
        win.pipe.call("Page.bringToFront")
        until(lambda:not win.state()["rows"] and not win.state()["scope"],"expiry clears page")
        capture(win,out/"04-expired.png")
        assert observer.paths["/management/challenge"] and observer.paths["/management/confirm"]
        three["requestScan"]={"events":sum(observer.paths.values()),"routes":dict(observer.paths),
                              "methodsAndRoutes":dict(observer.methods),"managementBodiesUnavailable":observer.management_missing_body,
                              "scannedBytes":observer.bytes,"hits":observer.hits}
        assert observer.management_missing_body==0
        scans={}
        for file in [home/"last-operation.json",home/"preview.json",home/"archive.json",home/"retained-volumes.json",
                     home/"Chrome/chrome-files.json",*(home/"state").glob("*.json")]:
            raw=file.read_bytes()
            scans[file.relative_to(home).as_posix()]={"bytes":len(raw),"hits":sum(raw.count(m) for m in markers)}
        three["installRecords"]=scans
        logs={}
        for name in (cfg["project"],cfg["project"]+"-backup"):
            for cid in native.docker("ps","-q","--filter","label=com.docker.compose.project="+name).splitlines():
                role=native.docker("inspect",cid,"--format",'{{index .Config.Labels "com.docker.compose.service"}}')
                p=subprocess.run(["docker","--context","default","logs",cid],capture_output=True,check=True)
                raw=p.stdout+p.stderr
                logs[role]={"bytes":len(raw),"hits":sum(raw.count(m) for m in markers)}
        three["containerLogs"]=logs
        three["positiveControl"]=[{"sha256":digest(m),"matches":(b"fixture "+m).count(m)} for m in markers]
        sample=b'{"demo":"WREL04-PUBLIC-SCAN-CONTROL"}'
        three["publicDetectorExample"]={"sample":sample.decode(),"needle":"WREL04-PUBLIC-SCAN-CONTROL",
                                        "matches":sample.count(b"WREL04-PUBLIC-SCAN-CONTROL")}
        assert len(logs)==9 and observer.hits==0 and not any(v["hits"] for v in (*scans.values(),*logs.values()))
        assert all(v["matches"]==1 for v in three["positiveControl"])
        e["completedUtc"]=datetime.now(timezone.utc).isoformat()
        (out/"acceptance.json").write_text(json.dumps(e,ensure_ascii=False,indent=2)+"\n",encoding="utf8")
        print("WREL-04 acceptance saved",flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("stage","home","output","pin"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--chrome",type=Path,default=Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"))
    parser.add_argument("--repeat-active",action="store_true",help="Repeat management checks on the same synthetic test installation.")
    parser.add_argument("--synthetic-stdin",action="store_true",help="Read a generated test fixture from the private test runner pipe.")
    args=parser.parse_args()
    run(args)
    installed,=args.home.resolve().glob("*-windows-x64-setup.exe")
    subprocess.run([str(installed),"--home",str(args.home.resolve()),"stop"],check=True,timeout=120)
