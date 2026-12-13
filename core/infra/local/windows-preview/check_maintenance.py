"""WREL-05 exercises only fresh, dedicated local releases and real Windows Chrome profiles."""
import argparse
import ctypes
from ctypes import wintypes as wt
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path[:0] = [str(ROOT / "tools/sprint07-local"), str(ROOT / "clients/chrome-plugin/windows-preview")]
import browser_steps as ui
from test_windows import Window
from test_native_load import pick_folder
import check_gui as gui


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf8", newline="\n")


def read(path):
    return json.loads(path.read_bytes())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def docker(*args):
    return subprocess.check_output(["docker", "--context", "default", *args], encoding="utf8").strip()


def wait_for(fn, seconds=150):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(.10)
    raise TimeoutError(getattr(fn, "__name__", "condition"))


def run_setup(exe, home, *args):
    res = subprocess.run([str(exe), "--home", str(home), *map(str,args)], timeout=320)
    value = read(home / "last-operation.json")
    if res.returncode or not value["ok"] or value["action"] != args[0]:
        raise RuntimeError(value.get("reason", "wrong installer receipt"))
    return value


def resources(name):
    def owned(cmd):
        return docker(*cmd, "--filter", "label=com.docker.compose.project="+name).splitlines()
    c = owned(["ps","-aq"])
    v = owned(["volume","ls","-q"])
    return {"containers": {i["Config"]["Labels"]["com.docker.compose.service"]: i["Id"]
                           for i in json.loads(docker("inspect", *c))} if c else {},
            "volumes": {i["Name"]: [i["Labels"]["com.docker.compose.volume"],i["CreatedAt"]]
                        for i in json.loads(docker("volume","inspect", *v))} if v else {}}


def interrupt(exe, home, port):
    # Job membership captures descendants even when the parent has already spawned docker or Python.
    kernel=ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.argtypes=[wt.LPVOID,wt.LPCWSTR]
    kernel.CreateJobObjectW.restype=wt.HANDLE
    kernel.AssignProcessToJobObject.argtypes=[wt.HANDLE,wt.HANDLE]
    kernel.TerminateJobObject.argtypes=[wt.HANDLE,wt.UINT]
    kernel.CloseHandle.argtypes=[wt.HANDLE]
    job=kernel.CreateJobObjectW(None,None)
    proc=subprocess.Popen([str(exe),"--home",str(home),"install",str(port)])
    try:
        if not kernel.AssignProcessToJobObject(job,int(proc._handle)):
            raise ctypes.WinError(ctypes.get_last_error())
        receipt=home/"image-loaded.json"
        wait_for(lambda: receipt.is_file() or (proc.poll() is not None),120)
        if proc.poll() is not None:
            raise RuntimeError("installer exited before interrupt: "+str(read(home/"last-operation.json").get("reason")))
        if not kernel.TerminateJobObject(job,172):
            raise ctypes.WinError(ctypes.get_last_error())
        assert proc.wait(timeout=15)==172
        image=read(receipt)
        assert docker("image","inspect",image["image"],"--format","{{.Id}}")==image["image"]
        reservation=read(home/"preview.json")
        assert reservation["project"]==image["project"]
        return {"stage":"after completed image load and digest verification", "jobExit":172,
                "deploymentFileExists":(home/"state/deployment.json").exists(),
                "reservation":reservation, "imageLoaded":image,
                "source":resources(image["project"]),"backup":resources(image["project"]+"-backup")}
    finally:
        if proc.poll() is None:
            kernel.TerminateJobObject(job,172)
        kernel.CloseHandle(job)


def prepare(args):
    args.home.mkdir(parents=True, exist_ok=False)
    args.evidence.mkdir(parents=True,exist_ok=False)
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        port=s.getsockname()[1]
    data=interrupt(args.exe,args.home,port)
    write(args.evidence/"interruption.json",data)
    result=run_setup(args.exe,args.home,"install",port)
    assert result["project"]==data["reservation"]["project"] and result["image"]==data["imageLoaded"]["image"]
    prepared=run_setup(args.exe,args.home,"prepare-plugin",args.exe.parent/"release-manifest.json",
                       next(args.exe.parent.glob("*-chrome-offline.zip")),args.pin.read_text().strip())
    write(args.evidence/"restarted.json",{"exeSha256":sha(args.exe),"zipSha256":prepared["archiveSha256"],
        "windowsBuild":sys.getwindowsversion().build,"engine":docker("info","--format","{{.OperatingSystem}} {{.ServerVersion}}"),
        "compose":docker("compose","version","--short"),"project":result["project"],"source":resources(result["project"]),
        "backup":resources(result["project"]+"-backup"),"vault":result["vault"],"deployment":result["deployment"],
        "caSha256":prepared["caSha256"]})


def enrollment(home, op, data):
    runtime,=home.joinpath("releases").iterdir()
    p=subprocess.run([runtime/"runtime/python.exe","-B","-X","utf8",
                      runtime/"core/infra/local/windows-preview/enrollment.py",home,op],
                     input=json.dumps(data),capture_output=True,encoding="utf8",timeout=120)
    if p.returncode:
        raise RuntimeError("package enrollment operation failed: "+op)
    return json.loads(p.stdout)


@contextmanager
def browser(args, *, first=False, headed=False):
    folder=args.home/"Chrome"
    if first:
        native=Window(args.chrome,folder/"profile",folder/"extension")
        native.native=True
        with native as br:
            assert not br.installed()
            dev="document.querySelector('extensions-manager').shadowRoot.querySelector('extensions-toolbar').shadowRoot.querySelector('#devMode')"
            wait_for(lambda:br.js(dev+"!==null"),15)
            br.js("if(!"+dev+".checked)"+dev+".click();true")
            pid=next(x["id"] for x in br.browser.call("SystemInfo.getProcessInfo")["processInfo"] if x["type"]=="browser")
            br.tab.call("Runtime.evaluate",{"expression":"chrome.developerPrivate.loadUnpacked({failQuietly:false}).catch(()=>{});true","userGesture":True})
            pick_folder(pid,folder/"extension")
            assert wait_for(br.installed,20)
    # A new full Chrome process opens the persistently registered extension on every visit.
    # Run cryptographic UI operations in headless Chrome so background Win32 windows do not throttle the tab.
    profile_window=Window(args.chrome,folder/"profile",folder/"extension")
    profile_window.native=headed
    with profile_window as br:
        enabled,=wait_for(br.installed,15)
        assert enabled["state"]=="ENABLED"
        br.origin="chrome-extension://"+enabled["id"]
        br.tab.call("Network.enable")
        ui.page(br,"devices.html")
        yield br
    assert br.proc.poll() is not None


def oracle():
    docs=[]
    for i in (1,2):
        fields={k: prefix+secrets.token_hex(12) for k,prefix in (
            ("title","測試登入"),("username","測試帳戶"),("password","合成值"),("notes","多行\n第二行"))}
        fields["site"]="https://site.invalid/"+str(i)
        docs.append(dict(schema="kagishiro-item-v1",state="active",type="login",fields=fields,
                         custom={"自訂欄位":"第"+str(i)+"版"+secrets.token_hex(8)}))
    return docs


def public_state(project):
    data=ui.devices.database(project)
    return dict(source=data["source"],vaults=[v[0] for v in data["vaults"]],
                devices=data["devices"],versions=data["versions"])


def read_item(args,project,device,master,doc,previous, *, headed=False):
    with browser(args,headed=headed) as br:
        info=ui.devices.info(br)
        assert info["profileExists"] and info["signing"]==device and not info["signExtractable"]
        ui.page(br,"items.html")
        ui.item.login(br,project,master)
        start=len(br.tab.requests)
        ui.item.action(br,"refresh")
        ui.item.action(br,"select",selector='button[data-item="'+previous["id"]+'"]')
        observed=ui.read_login(br,master,doc)
        assert observed==previous
        reads=[dict(method=r["method"],path=urlsplit(r["url"]).path) for r in br.tab.requests[start:]
               if r["method"]=="GET" and urlsplit(r["url"]).path=="/items/"+previous["id"]+"/record"]
        assert reads
        return {"device":info["signing"],"caAndOriginVerified":True,"originalPasswordUnlock":True,"headed":headed,
                "loadedFromExistingProfile":True,"chrome":br.version,"requests":reads,"detail":observed}


def uninstall_window(args):
    # Record only this disposable release process's controls and its own modal; never capture the desktop.
    proc=subprocess.Popen([args.exe,"--home",args.home])
    try:
        def modal():
            return next((h for h in gui.windows(proc.pid) if gui.caption(h)=="解除安裝（保留資料）"),None)
        top=wait_for(lambda:next((h for h in gui.windows(proc.pid) if gui.caption(h)=="Kagishiro Windows Preview"),None),30)
        controls=wait_for(lambda:{gui.caption(h):h for h in gui.windows(proc.pid,top)} or None,20)
        gui.USER.PostMessageW(controls["解除安裝（保留資料）"],0x00F5,0,0)
        dialog=wait_for(modal,20)
        texts=[gui.caption(h) for h in gui.windows(proc.pid,dialog)]
        scope=next(t for t in texts if "確定解除安裝" in t)
        assert all(v in scope for v in ("程式","資料卷","私有部署材料","Chrome\\profile","CA","備份"))
        default_id=gui.USER.SendMessageW(dialog,0x0400,0,0)&0xffff
        assert default_id==7
        yes=gui.USER.GetDlgItem(dialog,6)
        assert yes
        gui.USER.PostMessageW(yes,0x00F5,0,0)
        def finished():
            op=read(args.home/"last-operation.json")
            if op["action"]=="uninstall":
                if not op["ok"]: raise RuntimeError(op["reason"])
                return op
        result=wait_for(finished,180)
        return {"window":"Kagishiro Windows Preview","button":"解除安裝（保留資料）",
                "defaultChoice":"取消（No）","beforeConfirm":scope.replace(str(args.home),"<owner-home>"),
                "receipt":{k:result[k] for k in ("project","vault","deployment","removedRuntime","removedEntry","removedShortcut")}}
    finally:
        for h in gui.windows(proc.pid): gui.USER.PostMessageW(h,0x10,0,0)
        try: proc.wait(timeout=12)
        except subprocess.TimeoutExpired: proc.terminate()


def test(args):
    start=read(args.evidence/"restarted.json")
    assert start["exeSha256"]==sha(args.exe)
    home=args.home
    name=start["project"]
    state=ui.devices.project_at(home/"state")
    fixture=args.trial/"unrelated"
    fixture.mkdir()
    sentinel_name="kg-ctrl-"+secrets.token_hex(6)
    compose=fixture/"compose.yaml"
    compose.write_text("services:\n  witness:\n    image: "+state.env["KAGISHIRO_LOCAL_IMAGE"]+
                       "\n    pull_policy: never\n    network_mode: none\n    command: [/usr/bin/python3, -c, 'import signal; signal.pause()']\n",
                       encoding="utf8")
    docket=("compose","-p",sentinel_name,"-f",str(compose))
    docker(*docket,"up","-d")
    def unrelated():
        c=docker(*docket,"ps","-q","witness")
        value=docker("exec",c,"/usr/bin/python3","-c","print('witness-ok')")
        return {"container":c,"started":docker("inspect",c,"--format","{{.State.StartedAt}}"),"response":value}
    personal_page=fixture/"bookmark.html"
    personal_page.write_text("<title>Independent profile control</title>",encoding="utf8")
    marker=secrets.token_hex(16)
    def personal(first=False):
        with Window(args.chrome,fixture/"separate-profile",home/"Chrome/extension") as br:
            assert br.installed()==[]
            br.visit(personal_page.as_uri())
            if first: br.js("localStorage.setItem('witness',"+json.dumps(marker)+")")
            assert br.js("localStorage.getItem('witness')")==marker
            return {"profile":"separate synthetic personal profile","localStorageSha256":ui.digest(marker.encode()),
                    "kagishiroExtensions":0,"chrome":br.version}
    try:
        controls={"otherProject":unrelated(),"otherChromeProfile":personal(True)}
        master=secrets.token_urlsafe(32)
        docs=oracle()
        write(args.evidence/"oracle.json",{"recordSha256":[ui.digest(ui.canonical(d)) for d in docs],
            "fields":[{k:ui.digest(s.encode()) for k,s in d["fields"].items()} for d in docs],
            "customSha256":[ui.digest(ui.canonical(d["custom"])) for d in docs]})
        prof=home/"Chrome/profile"
        ui.initialize_profile(args.chrome,prof)
        ui.devices.trust_test_roots(prof,[state.c])
        ui.devices.enable_chain_observation(prof)
        with browser(args,first=True) as br:
            info=ui.devices.info(br)
            assert not info["profileExists"]
            device=info["signing"]
            grant=enrollment(home,"authorize",{"key":{k:info["key"][k] for k in ("kty","crv","x","y")},
                             "fingerprint":device,**enrollment(home,"codes",{})})
            first=ui.devices.act(br,"first",{"master":master,"first-code":grant["grant"]})
            assert first["committed"] and first["vault"]==start["vault"]
            public=ui.public_binding(br,master,args.trial/"public")
            enabled=enrollment(home,"activate",{"publicFile":str(public),"extension":br.origin})
            assert enabled["device"]==device and enabled["vault"]==start["vault"]
        with browser(args) as br:
            ui.page(br,"items.html")
            ui.item.login(br,state,master)
            ui.item.action(br,"new-login")
            v1=ui.save_login(br,master,docs[0])
            v2=ui.save_login(br,master,docs[1])
            assert [v1["version"],v2["version"]]==[1,2] and v1["id"]==v2["id"]
        before=public_state(state)
        assert before["vaults"]==[start["vault"]] and before["devices"]==[[device,"active"]]
        assert [v[0:2] for v in before["versions"]]==[[v1["id"],1],[v1["id"],2]]
        def owned():
            return {n:resources(n) for n in (name,name+"-backup")}
        original=owned()
        repaired=run_setup(args.exe,home,"install",state.c["port"])
        after_repair=owned()
        assert repaired["deployment"]==start["deployment"] and public_state(state)==before
        assert original==after_repair
        write(args.evidence/"repair.json",{"original":original,"repaired":after_repair,
              "before":before,"after":public_state(state),"deposit":[v1,v2],"deployment":repaired["deployment"]})
        rebuilt=gui.window_action(args.exe,home,"保留資料重建","rebuild")["result"]
        replaced=owned()
        for n in original:
            previous,updated=original[n],replaced[n]
            assert previous["volumes"]==updated["volumes"]
            assert previous["containers"].keys()==updated["containers"].keys()
            assert all(i!=updated["containers"][r] for r,i in previous["containers"].items())
        assert public_state(state)==before and rebuilt["deployment"]==start["deployment"]
        back=read_item(args,state,device,master,docs[1],v2)
        write(args.evidence/"rebuild.json",{"entry":"保留資料重建","closedChromeBeforeRebuild":True,
              "before":original,"after":replaced,"read":back,"database":public_state(state),"deployment":rebuilt["deployment"]})
        files=["preview.json","archive.json","state/deployment.json","state/management-public.json",
               "state/wrel-extension.json","retained-volumes.json","Chrome/extension/deployment.json","Chrome/chrome-files.json"]
        def retained():
            return {f:sha(home/f) for f in files}
        hashes=retained()
        result=uninstall_window(args)
        after=owned()
        assert all(not d["containers"] and d["volumes"]==replaced[n]["volumes"] for n,d in after.items())
        assert all(result["receipt"][k] for k in ("removedRuntime","removedEntry","removedShortcut"))
        assert not any((home/"releases").iterdir()) and not (home/args.exe.name).exists()
        assert hashes==retained() and prof.is_dir()
        after_controls={"otherProject":unrelated(),"otherChromeProfile":personal()}
        assert controls==after_controls
        write(args.evidence/"uninstall.json",{"dialog":result,"before":replaced,"after":after,
              "retainedBefore":hashes,"retainedAfter":retained(),"beforeControls":controls,"afterControls":after_controls})
        reinstalled=run_setup(args.exe,home,"install",state.c["port"])
        assert reinstalled["deployment"]==start["deployment"] and public_state(state)==before
        plugin=run_setup(args.exe,home,"prepare-plugin",args.exe.parent/"release-manifest.json",
                         next(args.exe.parent.glob("*-chrome-offline.zip")),args.pin.read_text().strip())
        assert plugin["archiveSha256"]==start["zipSha256"] and plugin["caSha256"]==start["caSha256"]
        latest=read_item(args,state,device,master,docs[1],v2)
        controls_after_install={"otherProject":unrelated(),"otherChromeProfile":personal()}
        assert controls_after_install==controls and hashes==retained()
        installed=owned()
        assert all(len(d["containers"])==len(original[n]["containers"]) and
                   d["volumes"]==original[n]["volumes"] for n,d in installed.items())
        write(args.evidence/"reinstall.json",{"read":latest,"priorDeployment":start["deployment"],
              "deployment":reinstalled["deployment"],"caSha256":plugin["caSha256"],"zipSha256":plugin["archiveSha256"],
              "database":public_state(state),"services":installed,"unrelated":controls_after_install,"finished":datetime.now(timezone.utc).isoformat()})
        try:
            extra=read_item(args,state,device,master,docs[1],v2,headed=True)
        except (AssertionError, RuntimeError, TimeoutError, ValueError) as error:
            extra={"outcome":"pending","errorType":type(error).__name__}
        write(args.evidence/"headed-reopen.json",extra)
    finally:
        docker(*docket,"down")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("stage",choices=["prepare","test","all"])
    p.add_argument("release",type=Path)
    p.add_argument("trial",type=Path,help="exclusive new child of this workspace's .trial")
    p.add_argument("evidence",type=Path)
    p.add_argument("--pin",type=Path,required=True)
    p.add_argument("--chrome",default=r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    args=p.parse_args()
    args.exe=next(args.release.resolve().glob("*-windows-x64-setup.exe"))
    args.trial=args.trial.resolve()
    if args.trial.parent!=ROOT/".trial" or not args.trial.name.startswith("wrel05-"):
        raise ValueError("dedicated WREL-05 trial directory required")
    args.home=args.trial/"owner"
    args.evidence=args.evidence.resolve()
    if args.stage in ("prepare","all"):
        prepare(args)
    if args.stage in ("test","all"):
        test(args)


if __name__ == "__main__":
    main()
