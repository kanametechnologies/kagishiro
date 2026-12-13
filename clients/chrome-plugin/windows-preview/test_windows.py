"""WREL-02 observed acceptance using two owned Rancher projects and isolated real Chrome."""
import argparse
import base64
from contextlib import ExitStack, suppress
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import secrets
import shutil
import sqlite3
import subprocess
import sys
from zipfile import ZipFile, ZIP_DEFLATED

import offline
from offline import LOCAL, ROOT, PLUGIN, binding, control
sys.path.insert(0, str(PLUGIN/"tests"))
import acceptance as prior
from browser import Protocol, until


class Window(prior.TracingBrowser):
    """New process on each open. On reopen, navigate by ID before considering reloading."""
    def __enter__(self):
        flags = ["--no-first-run", "--disable-background-networking",
                 "--disable-component-update", "--disable-sync", "--disable-default-apps",
                 "--proxy-server=http://127.0.0.1:9", "--proxy-bypass-list=127.0.0.1;localhost",
                 "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost",
                 "--remote-debugging-pipe",
                 "--user-data-dir="+str(self.profile), "about:blank"]
        if not getattr(self, "native", False):
            flags[:0] = ["--headless=new", "--enable-unsafe-extension-debugging"]
        self.proc = subprocess.Popen(["node", str(PLUGIN/"tests/trace.mjs"), self.binary, *flags],
                                     stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,encoding="utf8")
        self.browser = Protocol(self.proc)
        try:
            self.version = self.browser.call("Browser.getVersion")["product"]
            tab = self.browser.call("Target.createTarget",{"url":"about:blank"})
            s = self.browser.call("Target.attachToTarget",{"targetId":tab["targetId"],"flatten":True})
            self.tab = prior.Traffic(Protocol(self.proc,s["sessionId"]))
            return self
        except BaseException:
            self.__exit__()
            raise

    def installed(self):
        self.visit("chrome://extensions/")
        return self.js("chrome.developerPrivate.getExtensionsInfo().then(r=>"
                       "r.filter(x=>x.name.includes('Kagishiro')).map(x=>({id:x.id,name:x.name,state:x.state})))")

    def __exit__(self,*_):
        # Closing the private Node input terminates its child. Let Chrome flush
        # the actual user profile and exit on its own before closing that input.
        try:
            with suppress(OSError,RuntimeError):
                self.browser.call("Browser.close")
            self.proc.wait(timeout=15)
        finally:
            self.proc.stdin.close()


def case(binary, profile, folder, want, *, first=False):
    with Window(binary,profile,folder) as w:
        present = w.installed()
        if not present:
            extid = w.browser.call("Extensions.loadUnpacked",{"path":str(folder)})["id"]
        else:
            extid = present[0]["id"]
        w.tab.call("Network.enable")
        w.visit("chrome-extension://"+extid+"/index.html")
        w.js("document.querySelector('#check').click();true")
        status = until(lambda:w.js("['error','verified'].includes(document.querySelector('#status').dataset.state)"
                                   " && ({...document.querySelector('#status').dataset})"),"binding",15)
        after = w.js("chrome.storage.local.get('binding').then(x=>x.binding??null)")
        text = w.js("document.querySelector('#status').textContent")
        manifest = w.js("chrome.runtime.getManifest()")
        match = status["state"] if status["state"]=="verified" else status["reason"]
        assert match==want,(match,want,text)
        for req in w.tab.requests:
            assert req["method"]=="GET" and "/.well-known/kagishiro-binding?" in req["url"]
            assert not req["hasBody"] and not req["sensitiveHeaders"]
        shot = base64.b64decode(w.tab.call("Page.captureScreenshot",{"format":"png"})["data"])
        return dict(binding=after,result=status,displayed=text,product=w.version,extensionId=extid,
                    alreadyEnabledOnLaunch=present,profileTestDriverLoaded=not present,permissions=manifest["permissions"],
                    http=w.tab.requests,failures=w.tab.errors),shot


def release_resources(installation, expected):
    if not (installation/"deployment.json").exists():
        return
    p = prior.project_at(installation)
    if p.c["project"]!=expected or not expected.startswith("kg-wrel02-"):
        raise ValueError("foreign project")
    p.compose("down","-v","--remove-orphans")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def capture_reject(operation):
    try:
        operation()
    except ValueError as e:
        return str(e)
    raise AssertionError("operation should be rejected")


def run(args):
    clock = datetime.now(timezone.utc).isoformat
    output = args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
    name = secrets.token_hex(5)
    tmp = ROOT/".trial"/"wrel-02"/name
    tmp.mkdir(parents=True)
    package = tmp/"transferred.zip"
    shutil.copyfile(args.archive,package)
    expected = digest(package)
    evidence = dict(story="WREL-02",run=name,started=clock(),platform=platform.platform(),
                    packageSha256=expected,release=offline.VERSION,profiles={},checks={})
    with ExitStack() as clean:
        cfg, ext, profiles, receipts, pins = {},{},{},{},{}
        for role,port in zip(("a","b"),prior.free_ports()):
            host = tmp/role
            host.mkdir()
            cfg[role] = host/"state"
            ext[role] = host/"Chrome/extension"
            profiles[role] = host/"Chrome/profile"
            project = "kg-wrel02-"+name+"-"+role
            clean.callback(release_resources,cfg[role],project)
            binding.stack.call([sys.executable,"-B",str(LOCAL/"persistent-stack/stack.py"),"install",
                                str(cfg[role]),"--project",project,"--port",str(port)])
            p = prior.project_at(cfg[role])
            # Enable exactly the normal device service, already used in SP07. The candidate GUI
            # creates this service in WREL-01. No Chrome package or credentials are imported.
            control.compose(p,args.binaries,"up","-d","--wait","backend","sms","email")
            receipts[role] = offline.materialize(package,expected,cfg[role],ext[role])
            pins[role] = json.loads((ext[role]/"deployment.json").read_bytes())
            assert receipts[role]["caSha256"]==pins[role]["caSha256"]
            assert offline.materialize(package,expected,cfg[role],ext[role])==receipts[role]
            prior.initialize_profile(args.chrome,profiles[role])
            prior.trust_test_roots(profiles[role],[p.c])
            prior.enable_chain_observation(profiles[role])
            evidence["profiles"][role] = dict(project=project,pins=pins[role],before=prior.stack_state(p))
        assert pins["a"]["vault"]!=pins["b"]["vault"] and pins["a"]["caSha256"]!=pins["b"]["caSha256"]
        def test(title, role, expected_result):
            result,shot = case(args.chrome,profiles[role],ext[role],expected_result)
            evidence["checks"][title]=result
            (output/(title+".png")).write_bytes(shot)
            return result
        for role in ("a","b"):
            ok=test("bound-"+role,role,"verified")
            assert ok["binding"]==pins[role] and ok["result"]["leaf"]==pins[role]["leafSha256"]
        first = evidence["checks"]["bound-a"]
        package.rename(tmp/"moved.zip")
        second=test("reopened-after-removing-zip","a","verified")
        assert first["extensionId"]==second["extensionId"] and first["binding"]==second["binding"]
        guide=Path(receipts["a"]["guide"])
        with Window(args.chrome,profiles["a"],ext["a"]) as w:
            w.visit(guide.as_uri())
            assert w.js("document.querySelector('h1').textContent")=="連接本機 Vault"
            (output/"guide.png").write_bytes(base64.b64decode(w.tab.call("Page.captureScreenshot",{"format":"png"})["data"]))
        def prepare(file,sha,scope="a"):
            return offline.materialize(file,sha,cfg[scope],ext["a"])
        before = digest(ext["a"]/"deployment.json")
        evidence["missingZip"]=capture_reject(lambda:prepare(package,expected))
        moved=tmp/"moved.zip"
        evidence["foreignDeploymentAtSamePath"]=capture_reject(lambda:prepare(moved,expected,"b"))
        bad=tmp/"incompatible.zip"
        with ZipFile(moved) as good, ZipFile(bad,"w",ZIP_DEFLATED) as other:
            for filename in good.namelist():
                data=good.read(filename)
                if filename=="metadata.json":
                    meta=json.loads(data)
                    meta["protocol"]="future-test-only"
                    data=binding.json_bytes(meta)
                other.writestr(filename,data)
        evidence["incompatibleZip"]=capture_reject(lambda:prepare(bad,digest(bad)))
        assert digest(ext["a"]/"deployment.json")==before
        # Exercise the certificate trust boundary of the actual B service with its own
        # stored extension binding, changing only this dedicated profile's test CA record.
        db=profiles["b"]/"Default/ServerCertificate"
        with sqlite3.connect(db) as conn:
            row=conn.execute("delete from certificates where sha256hash_hex=?",(pins["b"]["caSha256"],))
            assert row.rowcount==1
        failed=test("b-withdrawn-trust","b","network")
        assert "net::ERR_CERT_AUTHORITY_INVALID" in failed["failures"] and failed["binding"]==pins["b"]
        prior.trust_test_roots(profiles["b"],[prior.project_at(cfg["b"]).c])
        test("b-trust-restored","b","verified")
        state=profiles["a"]/"Local State"
        old=json.loads(state.read_bytes())
        old.setdefault("browser",{})["enabled_labs_experiments"]=[]
        state.write_bytes(binding.json_bytes(old))
        assert test("a-without-certificate-info","a","certificate-info-unavailable")["binding"]==pins["a"]
        prior.enable_chain_observation(profiles["a"])
        assert prepare(moved,expected)==receipts["a"]
        assert test("a-corrected-same-location","a","verified")["binding"]==pins["a"]
        for role in ("a","b"):
            p=prior.project_at(cfg[role])
            after=prior.stack_state(p)
            assert after==evidence["profiles"][role]["before"] and after["linkedDevices"]==0
            evidence["profiles"][role]["after"]=after
        evidence["engine"]=binding.stack.call(p.docker+["info","--format","{{.OperatingSystem}} {{.ServerVersion}}"])
        evidence["trustScope"]="fresh Default/ServerCertificate in each trial user-data directory"
        evidence["driver"]="real local Chrome with private test pipe; protocol loads unpacked when absent and only test profiles receive trust"
        evidence["offline"]="browser proxy denies non-loopback, DNS disabled except loopback; backend and ZIP offline"
        evidence["bindingFileUnchanged"]=before
        evidence["finished"]=datetime.now(timezone.utc).isoformat()
    (output/"observations.json").write_bytes(binding.json_bytes(evidence))
    print("WREL-02:",name,len(evidence["checks"]),"real Chrome observations",flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive",type=Path)
    parser.add_argument("output",type=Path)
    parser.add_argument("--binaries",type=Path,default=ROOT/".trial/sp07-04-tools")
    parser.add_argument("--chrome",default=r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    run(parser.parse_args())
