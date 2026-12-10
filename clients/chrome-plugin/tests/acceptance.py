"""Verify public deployment binding on two fresh, local Rancher projects and real, isolated Chrome."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import secrets
import sqlite3
import ssl
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PLUGIN = HERE.parent
ROOT = PLUGIN.parents[1]
sys.path[:0] = [str(PLUGIN),str(ROOT/"tools/backup-restore")]
from browser import Browser, Protocol, until
import build


class Traffic(Protocol):
    """Capture method, destination and presence of credentials, never their values."""
    def __init__(self, protocol):
        super().__init__(protocol.process, protocol.session)
        self.requests = []
        self.errors = []

    def call(self, method, args=None):
        self.serial+=1
        command = {"id":self.serial,"method":method,"params":args or {},"sessionId":self.session}
        self.process.stdin.write(json.dumps(command)+"\n")
        self.process.stdin.flush()
        while True:
            line=self.process.stdout.readline()
            if not line:
                raise ValueError("Chrome pipe closed")
            message=json.loads(line)
            if message.get("sessionId")==self.session:
                params=message.get("params",{})
                if message.get("method")=="Network.requestWillBeSent":
                    req=params["request"]
                    if req["url"].startswith(("http://","https://")):
                        names={key.lower() for key in req["headers"]}
                        self.requests.append(dict(url=req["url"],method=req["method"],
                                                  sensitiveHeaders=sorted(names & {"authorization","dpop","cookie",
                                                                                 "x-vault-proof","x-owner-proof"}),
                                                  hasBody=bool(req.get("hasPostData"))))
                if message.get("method")=="Network.loadingFailed":
                    self.errors.append(params["errorText"])
            if message.get("id")==self.serial:
                if "error" in message:
                    raise ValueError(method+" "+message["error"]["message"])
                return message["result"]


class TracingBrowser(Browser):
    def __enter__(self):
        flags = ["--headless=new","--no-first-run","--disable-background-networking","--disable-component-update",
                 "--disable-sync","--disable-default-apps","--no-proxy-server","--remote-debugging-pipe",
                 "--enable-unsafe-extension-debugging","--user-data-dir="+str(self.profile),
                 "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost","about:blank"]
        self.proc=subprocess.Popen(["node",str(HERE/"trace.mjs"),self.binary,*flags],stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE,text=True,encoding="utf8")
        self.browser=Protocol(self.proc)
        try:
            self.version=self.browser.call("Browser.getVersion")["product"]
            ext=self.browser.call("Extensions.loadUnpacked",{"path":str(self.extension)})
            self.origin="chrome-extension://"+ext["id"]
            tab=self.browser.call("Target.createTarget",{"url":"about:blank"})
            session=self.browser.call("Target.attachToTarget",{"targetId":tab["targetId"],"flatten":True})
            self.tab=Traffic(Protocol(self.proc,session["sessionId"]))
        except BaseException:
            self.__exit__()
            raise
        return self


def browser_case(binary,profile,package,expected):
    with TracingBrowser(binary,profile,package) as browser:
        browser.tab.call("Network.enable")
        browser.visit(browser.origin+"/index.html")
        before=browser.js("chrome.storage.local.get('binding').then(v=>v.binding??null)")
        browser.js("document.querySelector('#check').click();true")
        result=until(lambda:browser.js(
            "['verified','error'].includes(document.querySelector('#status').dataset.state) && "
            "Object.fromEntries(Object.entries(document.querySelector('#status').dataset))"),"binding result",15)
        after=browser.js("chrome.storage.local.get('binding').then(v=>v.binding??null)")
        displayed=browser.js("document.querySelector('#status').textContent")
        if expected=="verified":
            assert result["state"]=="verified" and after["leafSha256"]==result["leaf"] and int(result["chainLength"])>0
        else:
            assert (result["state"],result["reason"])==("error",expected) and before==after
        manifest=browser.js("chrome.runtime.getManifest()")
        assert browser.tab.requests
        assert all(req["method"]=="GET" and not req["sensitiveHeaders"] and not req["hasBody"] for req in browser.tab.requests)
        assert all(re.fullmatch(r"https://127\.0\.0\.1:\d+/\.well-known/kagishiro-binding\?check=[a-f0-9-]{36}",
                                req["url"]) for req in browser.tab.requests)
        return dict(id=browser.origin.split("://")[1],browser=browser.version,manifestVersion=manifest["version"],
                    declaredPermissions=manifest["permissions"],hostPermissions=manifest["host_permissions"],
                    observed=result,displayed=displayed,before=before,after=after,
                    requests=browser.tab.requests,networkFailures=browser.tab.errors)


def initialize_profile(binary,folder):
    assert not folder.exists()
    with Browser(binary,folder) as b:
        b.visit("chrome://certificate-manager/localcerts")
        until(lambda:(folder/"Default/ServerCertificate").is_file(),"per-profile certificate database")


def trust_test_roots(folder,configs):
    # This is the *test-only* equivalent of importing Trusted Certificates in Chrome 158.
    # Operate only on the preinitialized empty profile for this run and only while Chrome is stopped.
    db=folder/"Default/ServerCertificate"
    with sqlite3.connect(db.resolve().as_uri()+"?mode=rw",uri=True) as cn:
        assert [r[1] for r in cn.execute("pragma table_info(certificates)")]==["sha256hash_hex","der_cert","trust_settings"]
        assert cn.execute("SELECT count(*) FROM certificates").fetchone()==(0,)
        for c in configs:
            der=ssl.PEM_cert_to_DER_cert(c["caPem"])
            assert build.sha(der)==c["identity"]["caSha256"]
            cn.execute("INSERT INTO certificates VALUES(?,?,?)",(build.sha(der),der,bytes.fromhex("0a020803")))


def enable_chain_observation(folder):
    path=folder/"Local State"
    obj=json.loads(path.read_bytes())
    obj.setdefault("browser",{})["enabled_labs_experiments"]=["web-request-security-info@1"]
    path.write_bytes(build.json_bytes(obj))


def stack_state(project):
    status=project.status()
    state=project.admin("state")
    observed={k:status[k] for k in ("project","volume","deployment","source","vault","caSha256")}
    observed["counts"]=state["counts"]
    observed["linkedDevices"]=len(state["linked"])
    observed["containers"]={r["role"]:r["container"] for r in status["topology"]}
    return observed


def compose(project,files,*args):
    command=project.docker+["compose","-p",project.c["project"]]
    for path in [*build.stack.FILES, build.LOCAL/"chrome-binding/compose.yaml",*files]:
        command+=["-f",str(path)]
    return build.stack.call(command+list(args),env=project.env)


def project_at(folder):
    return build.stack.Stack(json.loads((folder/"deployment.json").read_bytes()))


def install(folder,project,port):
    build.stack.call([sys.executable,"-B",str(build.LOCAL/"persistent-stack/stack.py"),
                      "install",str(folder),"--project",project,"--port",str(port)])
    return build.configure(folder)


def free_ports():
    with ExitStack() as scope:
        ports=[]
        for _ in range(2):
            sock=scope.enter_context(build.socket.socket())
            sock.bind(("127.0.0.1",0))
            ports.append(sock.getsockname()[1])
        return ports


def remove_project(folder,expected):
    cfgfile=folder/"deployment.json"
    if not cfgfile.exists():
        return
    project=project_at(folder)
    assert project.c["project"]==expected and re.fullmatch(r"kg-sp0702-[a-f0-9]{12}-[ab]",expected)
    project.compose("down","-v","--remove-orphans")
    for cmd in (["ps","-aq"],["volume","ls","-q"],["network","ls","-q"]):
        assert not build.stack.call(project.docker+cmd+["--filter","label=com.docker.compose.project="+expected])


def execute(folder, binary, run):
    evidence={"story":"SP07-02","run":run,"started":datetime.now(timezone.utc).isoformat()}
    projects={role:"kg-sp0702-"+run+"-"+role for role in ("a","b")}
    with ExitStack() as clean:
        for role,project in projects.items():
            clean.callback(remove_project,folder/role,project)
        ports=free_ports()
        with ThreadPoolExecutor(2) as pool:
            jobs={role:pool.submit(install,folder/role,project,port)
                  for (role,project),port in zip(projects.items(),ports)}
            pins={role:job.result() for role,job in jobs.items()}
        a,b=(project_at(folder/k) for k in ("a","b"))
        initial={k:stack_state(p) for k,p in (("a",a),("b",b))}
        original_manifest=build.build(pins["a"],folder/"build")
        second_manifest=build.build(pins["a"],folder/"repeat")
        assert original_manifest==second_manifest
        package=(folder/"build/chromium").resolve()
        sources={str(p.relative_to(ROOT).as_posix()):build.sha(p.read_bytes().replace(b"\r\n",b"\n"))
                 for p in [PLUGIN/"build.py",PLUGIN/"binding.js",PLUGIN/"index.html",PLUGIN/"style.css",
                           build.LOCAL/"chrome-binding/handler.py",build.LOCAL/"chrome-binding/compose.yaml",
                           HERE/"acceptance.py",HERE/"fixture.py",HERE/"trace.mjs"]}
        profile=folder/"profile"
        initialize_profile(binary,profile)
        cases={}
        def trial(name,want):
            cases[name]=browser_case(binary,profile,package,want)
        trial("untrusted-ca","network")
        assert "net::ERR_CERT_AUTHORITY_INVALID" in cases["untrusted-ca"]["networkFailures"]
        trust_test_roots(profile,[a.c,b.c])
        trial("default-chrome","certificate-info-unavailable")
        enable_chain_observation(profile)
        trial("accepted","verified")
        assert cases["accepted"]["after"]==pins["a"]
        # Isolated test response adapter; the normal endpoint has no configurable mismatch switch.
        mode=folder/"fixture"
        mode.mkdir()
        overlay=mode/"override.json"
        overlay.write_bytes(build.json_bytes({"services":{"backend":{
            "command":["/usr/bin/python3","-B","/test-code/fixture.py"],
            "volumes":[{"type":"bind","source":str(HERE),"target":"/test-code","read_only":True},
                       {"type":"bind","source":str(mode),"target":"/observation","read_only":True}]}}}))
        modefile=mode/"mode.json"
        modefile.write_bytes(build.json_bytes({"deployment":pins["b"]["deployment"]}))
        compose(a,[overlay],"up","-d","--no-deps","--wait","backend")
        trial("wrong-deployment","binding-mismatch")
        modefile.write_bytes(build.json_bytes({"format":"kagishiro-persistent-future"}))
        trial("unsupported-protocol","protocol-unsupported")
        before_guard=a.compose("ps","-q","backend")
        try:
            build.configure(folder/"a")
        except ValueError as exc:
            assert "Additional Compose" in str(exc)
        else:
            raise AssertionError("unknown overlay should be preserved")
        assert before_guard==a.compose("ps","-q","backend")
        compose(a,[],"up","-d","--no-deps","--wait","backend")
        a.compose("stop","-t","1","gateway")
        other=b.status()
        edge_volume=next(v["mounts"]["/edge"] for v in other["topology"] if v["role"]=="gateway")
        alias=projects["b"]+"-tls-control"
        build.stack.call(b.docker+["run","--pull=never","-d","--rm","--name",alias,"--read-only","--cap-drop=ALL",
                         "--security-opt=no-new-privileges:true","--user","65532:65532",
                         "-p",f"127.0.0.1:{ports[0]}:8443","-v",edge_volume+":/edge:ro",
                         build.stack.DIGEST,"/usr/bin/python3","-B","/app/core/infra/local/rancher/edge.py"])
        try:
            trial("other-trusted-ca-at-original-address","certificate-pin-mismatch")
        finally:
            build.stack.call(b.docker+["stop","-t","1",alias])
            a.compose("start","gateway")
        trial("restored","verified")
        before=stack_state(a)
        assert build.configure(folder/"a",recreate=True)==pins["a"]
        trial("after-recreate","verified")
        final={k:stack_state(p) for k,p in (("a",a),("b",b))}
        assert before["volume"]==final["a"]["volume"] and all(
            cid!=final["a"]["containers"][role] for role,cid in before["containers"].items())
        for k in ("a","b"):
            for field in ("source","deployment","vault","counts","linkedDevices","volume"):
                assert initial[k][field]==final[k][field]
        assert len({c["id"] for c in cases.values()})==1
        for name in ("wrong-deployment","unsupported-protocol","other-trusted-ca-at-original-address","restored","after-recreate"):
            assert cases[name]["before"]==cases[name]["after"]==pins["a"]
        assert all(req["url"].startswith(pins["a"]["origin"]+"/") for c in cases.values() for req in c["requests"])
        public=bytearray()
        for p in package.iterdir(): public.extend(p.read_bytes())
        assert not re.search(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----|\beyJ[\w-]{15,}\.[\w-]{20,}\.[\w-]+",public)
        assert set(json.loads((package/"deployment.json").read_bytes()))==set(build.PATTERNS)
        evidence.update(pins=pins,initial=initial,final=final,preRecreate=before,cases=cases,sha256LF=sources,
                        buildOne=original_manifest,buildTwo=second_manifest,
                        rootScope="two generated public roots in the dedicated Chrome profile only",
                        tlsExceptions=False,observedExtensionHttpOrigins=[pins["a"]["origin"]],
                        additionalOverlayGuard="refused; container unchanged",
                        engine=build.stack.call(a.docker+["info","--format","{{.OperatingSystem}} {{.ServerVersion}}"]),
                        image=build.stack.DIGEST)
    evidence.update(testProjectResourcesRemaining=0,finished=datetime.now(timezone.utc).isoformat())
    return evidence


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("evidence",type=Path)
    cli.add_argument("--chrome",default=r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    args=cli.parse_args()
    if args.evidence.exists() or not __debug__:
        cli.error("Use a new evidence filename with assertions enabled")
    run=secrets.token_hex(6)
    folder=ROOT/".trial/sp07-02"/run
    folder.mkdir(parents=True,exist_ok=False)
    print("Local run",run,flush=True)
    report=execute(folder,args.chrome,run)
    with args.evidence.open("xb") as f:
        f.write(build.json_bytes(report))
    print("Verified",len(report["cases"]),"Chrome cases",report["cases"]["accepted"]["browser"])
