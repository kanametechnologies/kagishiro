"""SP04-04 acceptance on disposable Rancher Compose projects. No backup worker is started."""
import argparse
import base64
import hashlib
import http.client
import importlib.util
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT/"tools/sprint04-trial"))
from stack import Stack, leaf_pin
from verify import envelope, sha, utc, wire
from protocol import b64, issue, jwk, make_proof, new_key, thumbprint

IMAGE = "kagishiro-sp04-local:ef40a320eef61e95"
BASELINE = ROOT/"docs/reports/sp04-int1/kagishiro-local-trial.zip"
BASELINE_HASH = "efd0d6bfa02cac8e575105a227e81549c8c3ef6a3cc9406af155225be937d3ea"
CHROME = "C:/Program Files/Google/Chrome/Application/chrome.exe"
PYTHON = "/usr/bin/python3"
IMAGE_ID = "sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b"


def random_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]


def until(fn, what, timeout=25):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        try:
            value=fn()
            if value: return value
        except (OSError,ValueError):
            pass
        time.sleep(.1)
    raise AssertionError(what)


class Project(Stack):
    def __init__(self, tmp, role, tree, port):
        super().__init__(IMAGE,port)
        self.project="kg-evt-"+secrets.token_hex(7)
        self.role,self.tree,self.port=role,tree,port
        self.env["KAGISHIRO_WEB_PORT"]=str(port)
        self.service="backend" if role=="extension" else "web"
        self.db="/data/enrollment.sqlite" if role=="extension" else "/data/web.sqlite"
        self.origin=("https" if role=="extension" else "http")+f"://127.0.0.1:{port}"
        self.overlay=tmp/(self.project+".json")
        # Activation is restricted to the new project. Production Compose has no test hooks.
        self.overlay.write_text(json.dumps({"services":{self.service:{
            "environment":{"KAGISHIRO_SP04_EVENT_FIXTURE":"enabled","PYTHONPATH":"/checks"},
            "volumes":[{"type":"bind","source":str(HERE/"fixture"),"target":"/checks","read_only":True}],
            "tmpfs":["/tmp"]}}}),encoding="utf-8")
        assert not self.run("docker","volume","ls","-q","--filter","name="+self.project)
        self.cookies=None

    def command(self,*args,body=None):
        folder=self.tree/"core/infra/local"/("rancher" if self.role=="extension" else "web-demo")
        files=["-f",str(folder/"compose.yaml")]
        if self.role=="extension": files+=["-f",str(folder/"trial.yaml")]
        return self.run("docker","compose","-p",self.project,*files,"-f",str(self.overlay),*args,body=body)

    def inside(self,script,*args):
        return self.command("exec","-T",self.service,PYTHON,"-B","-c",script,*args)

    def start(self):
        self.command("up","-d","--wait","--wait-timeout","60")
        self.cid=self.command("ps","-q",self.service)
        assert self.run("docker","inspect","--format","{{.Image}}",self.cid)==IMAGE_ID
        if self.role=="extension":
            self.trust=self.admin("trust")
            self.tls=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            self.tls.load_verify_locations(cadata=self.trust["caPem"])
        until(lambda:self.http("GET","/health" if self.role=="extension" else "/api/vault")[0]==200,"source readiness")

    def http(self,method,path,body=None,headers=None):
        conn=(http.client.HTTPSConnection("127.0.0.1",self.port,context=self.tls,timeout=12)
              if self.role=="extension" else http.client.HTTPConnection("127.0.0.1",self.port,timeout=12))
        try:
            conn.request(method,path,wire(body) if body is not None else None,
                         {"Content-Type":"application/json",**(headers or {})})
            reply=conn.getresponse()
            return reply.status,json.loads(reply.read())
        finally:
            conn.close()

    def sql(self,query):
        return json.loads(self.inside("import sqlite3,json,sys; c=sqlite3.connect(sys.argv[1]);"
            "print(json.dumps(c.execute(sys.argv[2]).fetchall()));c.commit()",self.db,query))

    def observe(self):
        result=self.inside(
            "import sqlite3,json,sys,hashlib; c=sqlite3.connect(sys.argv[1]); c.row_factory=sqlite3.Row;"
            "c.execute('BEGIN');"
            "v=[dict(r) for r in c.execute('SELECT vault_result,item_id,version,device,operation_id,expected_version,sha256,ciphertext FROM item_versions ORDER BY rowid')];"
            "assert all(hashlib.sha256(r.pop('ciphertext')).hexdigest()==r['sha256'] for r in v);"
            "e=[dict(r) for r in c.execute('SELECT * FROM item_backup_feed ORDER BY seq')];"
            "cut=dict(c.execute('SELECT * FROM item_backup_cut').fetchone());"
            "print(json.dumps(dict(versions=v,events=e,cut=cut)))",self.db)
        data=json.loads(result)
        version_keys=[(x["vault_result"],x["item_id"],x["version"],x["device"],x["operation_id"],x["expected_version"],x["sha256"]) for x in data["versions"]]
        event_keys=[(x["vault_result"],x["item_id"],x["version"],x["device"],x["operation_id"],x["expected_version"],x["ciphertext_sha256"]) for x in data["events"]]
        assert version_keys==event_keys
        assert len(set(version_keys))==len(version_keys)
        return data

    def fault(self,mode):
        self.inside("from pathlib import Path;import sys;p=Path('/tmp');"
                    "(p/'sp04-event-observed').unlink(missing_ok=True);(p/'sp04-event-fault').write_text(sys.argv[1])",mode)

    def observed(self):
        return self.inside("from pathlib import Path;p=Path('/tmp/sp04-event-observed');print(p.read_text() if p.exists() else '')")


def signature(key,message):
    r,s=decode_dss_signature(key.sign(message,ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32,"big")+s.to_bytes(32,"big")


class ApiOwner:
    """Two independent logins under the single Owner's enrolled signing key."""
    def __init__(self,p):
        self.p=p
        self.key=new_key()
        self.vault=uuid4().hex
        self.aes=AESGCM(secrets.token_bytes(32))
        if p.role=="web":
            pem=self.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
            package={k:base64.b64encode(v).decode() for k,v in {"publicKey":pem,"iv":os.urandom(12),
                              "salt":os.urandom(16),"wrapped":os.urandom(96)}.items()}
            assert p.http("POST","/api/vault",{"vault":self.vault,**package},{"Origin":p.origin})[0]==200

    def login(self):
        p=self.p
        if p.role=="web":
            headers={"Origin":p.origin}
            status,msg=p.http("POST","/api/challenge",{},headers)
            assert status==200
            raw=signature(self.key,("kagishiro-local-web-v1/"+self.vault+"/"+msg["challenge"]).encode())
            status,reply=p.http("POST","/api/login",{**msg,"signature":base64.b64encode(raw).decode()},headers)
            assert status==200
            return reply["session"]
        public=jwk(self.key.public_key())
        thumb=thumbprint(self.key.public_key())
        status,login=p.http("POST","/login",{**p.admin("codes"),"device":thumb})
        assert status==200
        headers={"Authorization":"Connect "+login["connectionCode"]}
        def post(route,body):
            status,reply=p.http("POST","/connect/"+route,body,headers)
            assert status==200,(route,status)
            return reply
        setup=post("start",{"key":public})
        if reserved:=setup["reservation"]:
            req=reserved["request"]
            proof=issue(self.key,"enroll-device+jwt",thumb,reserved["portal"],challenge=reserved["challenge"],
                        context=req,display="SP04-04 synthetic client")
            encrypted=envelope(setup["deployment"])
            claim=post("approve",{"proof":proof,"request":req["request"],"digest":sha(wire(encrypted))})
            who=claim["identity"]
            msg=["sp03-device-v1",who["issuer"],who["subject"],who["deployment"],claim["action"],claim["request"],
                 claim["challenge"],claim["payloadDigest"]]
            post("finish",{"challenge":claim["challenge"],"signature":b64(signature(self.key,wire(msg))),"envelope":encrypted})
        status,reply=p.http("POST","/token",post("grant",{}),{"DPoP":make_proof(self.key,"POST",p.origin+"/token")})
        assert status==200
        return reply["access_token"]

    def write_body(self,item,previous):
        nonce=os.urandom(12)
        plain=os.urandom(40)
        raw=nonce+self.aes.encrypt(nonce,plain,wire([item,(previous or 0)+1]))
        body={"operationId":uuid4().hex,"expectedVersion":previous,"ciphertext":base64.b64encode(raw).decode()}
        return body,plain

    def call(self,token,item,method="GET",body=None,operation=None):
        p=self.p
        path="/items/"+item
        if operation: path+="/operations/"+operation
        if p.role=="extension":
            headers={"DPoP":make_proof(self.key,method,p.origin+path,token),"Authorization":"DPoP "+token,
                     "X-Lab-Run":uuid4().hex}
        else:
            headers={"Authorization":"Bearer "+token,"Origin":p.origin}
            path="/api"+path if method=="PUT" or operation else "/api/items"
        return p.http(method,path,body,headers)

    def read(self,token,item,version,expected):
        status,body=self.call(token,item)
        assert status==200
        if self.p.role=="web":
            body,=[r for r in body["items"] if r["id"]==item]
        assert body["id"]==item and body["version"]==version
        raw=base64.b64decode(body["ciphertext"])
        assert self.aes.decrypt(raw[:12],raw[12:],wire([item,version]))==expected
        return sha(raw)


def fresh(p):
    p.start()
    owner=ApiOwner(p)
    first=owner.login()
    item=uuid4().hex
    receipts=[]
    for version in (1,2,3):
        body,plain=owner.write_body(item,version-1 or None)
        status,result=owner.call(first,item,"PUT",body)
        assert status==200 and result["version"]==version
        receipts.append(result)
    before=p.observe()
    assert len(before["events"])==3 and before["cut"]["baseline_through_seq"]==0
    for i,row in enumerate(before["events"]):
        assert row["origin"]=="incremental" and row["precommit_utc"] and row["operation_id"]==receipts[i]["operationId"]
    cid=p.cid
    p.command("down");p.start()
    assert cid!=p.cid and p.observe()==before
    first=owner.login()
    read_sha=owner.read(first,item,3,plain)
    assert read_sha==receipts[2]["ciphertextSha256"]
    result={"AC01":{"beforeContainer":cid,"afterContainer":p.cid,"receipts":receipts,"reopened":before,"v3ReadSha256":read_sha,
                    "runningServices":sorted(p.command("ps","--services","--status","running").splitlines())}}
    new,expected=owner.write_body(item,3)
    with ThreadPoolExecutor(max_workers=2) as pool:
        p.fault("crash")
        job=pool.submit(owner.call,first,item,"PUT",new)
        assert until(p.observed,"writer reached event boundary")=="version-in-transaction:event-before-insert"
        p.command("kill","-s","SIGKILL",p.service)
        try: job.result(timeout=18)
        except (OSError,http.client.HTTPException): pass
        else: raise AssertionError("killed writer returned a receipt")
    p.command("down");p.start()
    assert p.observe()==before
    first=owner.login()
    assert owner.call(first,item,operation=new["operationId"])[0]==404 and owner.read(first,item,3,plain)==read_sha
    p.sql("ALTER TABLE item_backup_events ADD COLUMN test_padding BLOB")
    p.fault("full")
    status,_=owner.call(first,item,"PUT",new)
    reason=p.observed()
    assert status==503 and reason=="event-stage:SQLITE_FULL"
    p.fault("off")
    assert p.observe()==before and owner.call(first,item,operation=new["operationId"])[0]==404
    assert owner.read(first,item,3,plain)==read_sha
    p.fault("drop")
    try: owner.call(first,item,"PUT",new)
    except (OSError,http.client.HTTPException): pass
    else: raise AssertionError("client received a hidden reply")
    assert p.observed()=="durable-write:response-withheld"
    lookup=owner.call(first,item,operation=new["operationId"])
    assert lookup[0]==200 and lookup[1]["version"]==4
    assert owner.call(first,item,"PUT",new)==lookup
    altered,_=owner.write_body(item,3)
    assert owner.call(first,item,"PUT",{**altered,"operationId":new["operationId"]})[0]==409
    assert owner.call(first,"another-item",operation=new["operationId"])[0]==404
    assert owner.read(first,item,4,expected)==lookup[1]["ciphertextSha256"]
    second=owner.login()
    assert second!=first
    barrier=threading.Barrier(2)
    def compete(pair):
        label,token=pair
        claim,value=owner.write_body(item,4)
        barrier.wait(timeout=5)
        started=time.monotonic_ns()
        status,reply=owner.call(token,item,"PUT",claim)
        meta={"writer":label,"sessionSha256":sha(token.encode()),"operationId":claim["operationId"],
              "expectedVersion":claim["expectedVersion"],"ciphertextSha256":sha(base64.b64decode(claim["ciphertext"])),
              "requestStartMonotonicNs":started,"replyEndMonotonicNs":time.monotonic_ns(),"status":status,"reply":reply}
        return meta,value
    with ThreadPoolExecutor(max_workers=2) as pool:
        race=list(pool.map(compete,[("A",first),("B",second)]))
    assert sorted(r[0]["status"] for r in race)==[200,409]
    assert max(r[0]["requestStartMonotonicNs"] for r in race)<min(r[0]["replyEndMonotonicNs"] for r in race)
    won,=[r for r in race if r[0]["status"]==200]
    assert owner.read(first,item,5,won[1])==won[0]["ciphertextSha256"]
    assert owner.call(first,item,operation=new["operationId"])==lookup
    final=p.observe()
    assert len(final["events"])==5 and final["events"][:3]==before["events"]
    assert [r["operation_id"] for r in final["events"][3:]]==[new["operationId"],won[0]["operationId"]]
    result["AC02"]={"beforeRows":[3,3],"killedAt":"version-in-transaction:event-before-insert","afterKill":[3,3],
                    "capacityError":reason,"capacityHttp":status,"afterFull":[3,3],"uncommittedLookup":404,
                    "priorV3Sha256":read_sha,"droppedAfterCommit":True,"lookupAndReplay":lookup[1],
                    "alteredReplayStatus":409,"distinctAuthorizedSessions":2,
                    "writerScope":"same enrolled Owner key, independent authorized sessions",
                    "race":[r[0] for r in race],"final":final}
    return result


def web_ui(p,profile,master,versions,start,end):
    spec=importlib.util.spec_from_file_location("web_ui",ROOT/"tools/local-web/verify.py")
    ui=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ui)
    args=[CHROME,"--headless=new","--disable-extensions","--no-first-run","--disable-background-networking",
          "--disable-component-update","--disable-sync","--no-proxy-server",
          "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1",
          "--remote-debugging-port=0","--user-data-dir="+str(profile),"about:blank"]
    endpoint=profile/"DevToolsActivePort"
    endpoint.unlink(missing_ok=True)
    proc=subprocess.Popen(args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    tab=None
    try:
        dev_port=until(lambda:endpoint.read_text().splitlines()[0],"Chrome debugger")
        tab=ui.Tab("http://127.0.0.1:"+dev_port,p.origin)
        tab.login(master,create=start==0)
        def read(version):
            tab.until(f"document.getElementById('revision').textContent.includes('v{version}')")
            fields={k:tab.js(f"document.getElementById('{k}').value") for k in versions[version-1]}
            assert fields==versions[version-1]
            return sha(wire(fields))
        prior=read(start) if start else None
        for v in range(start+1,end+1):
            tab.click("add" if v==1 else "edit")
            for field,value in versions[v-1].items():
                tab.field(field,value)
            tab.click("save")
            tab.until(f"document.getElementById('notice').textContent.includes('v{v}')")
        if start!=end:
            tab.click("reload")
            tab.until("document.getElementById('notice').textContent.includes('拉取')")
        return {"browser":tab.js("navigator.userAgent"),"extensionsDisabled":True,"startVersion":start,
                "endVersion":end,"priorFieldsSha256":prior,"fieldsSha256":read(end)}
    finally:
        if tab:
            tab.ws.send(json.dumps({"id":999,"method":"Browser.close"}))
            tab.ws.close()
        try: proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.terminate();proc.wait(timeout=10)


def upgrade(tmp,role,old):
    # The published extension pins 18443 in its manifest. Test on that port with the unmodified ZIP.
    port=18443 if role=="extension" else random_port()
    with socket.socket() as available: available.bind(("127.0.0.1",port))
    original=Project(tmp,role,old,port)
    clone=Project(tmp,role,old,port)
    master=secrets.token_urlsafe(25)
    versions=[{"title":"本機驗收","site":"https://example.invalid","username":"合成帳號",
               "password":secrets.token_urlsafe(24)} for _ in range(4)]
    with tempfile.TemporaryDirectory(prefix="kg-event-profile-") as browser_dir:
        profile=Path(browser_dir)
        def browser(p,start,end):
            if role=="web":
                return web_ui(p,profile,master,versions,start,end)
            data={"binary":CHROME,"build":str(old/"packages"),"origin":p.origin,"profile":str(profile),
                  "master":master,"versions":versions,"codes":p.admin("codes"),
                  "pin":leaf_pin(p.trust,port),"start":start,"end":end}
            raw=subprocess.run(["node",str(HERE/"browser.mjs")],input=wire(data),stdout=subprocess.PIPE,check=True)
            return json.loads(raw.stdout)
        try:
            original.start()
            seed=browser(original,0,2)
            assert original.sql("SELECT version FROM item_versions ORDER BY version")==[[1],[2]]
            assert not original.sql("SELECT name FROM sqlite_master WHERE name='item_backup_events'")
            original.command("stop")
            clone.command("create")
            copy_code="""import sys,shutil,hashlib,json
from pathlib import Path
source,target=Path('/seed'),Path('/copy')
assert not list(target.iterdir())
files={}
for item in source.iterdir():
    assert item.is_file()
    copied=shutil.copy2(item,target/item.name)
    digest=hashlib.sha256(item.read_bytes()).hexdigest()
    assert hashlib.sha256(Path(copied).read_bytes()).hexdigest()==digest
    files[item.name]=digest
print(json.dumps(files))
"""
            source_volume=original.project+"_vault"
            copy_volume=clone.project+"_vault"
            copied=json.loads(original.run("docker","run","--pull=never","--rm","--network","none","--read-only",
                              "-v",source_volume+":/seed:ro","-v",copy_volume+":/copy",IMAGE,PYTHON,"-B","-c",copy_code))
            clone.start()
            pre=browser(clone,2,3)
            assert not clone.sql("SELECT name FROM sqlite_master WHERE name='item_backup_events'")
            pre_rows=clone.sql("SELECT item_id,version,operation_id,sha256 FROM item_versions ORDER BY version")
            assert [r[1] for r in pre_rows]==[1,2,3]
            clone.command("down")
            clone.tree=ROOT
            clone.start()
            at_cut=clone.observe()
            assert at_cut["cut"]["baseline_through_seq"]==3
            assert [(e["origin"],e["precommit_utc"]) for e in at_cut["events"]]==[("baseline",None)]*3
            assert [[e["item_id"],e["version"],e["operation_id"],e["ciphertext_sha256"]] for e in at_cut["events"]]==pre_rows
            post=browser(clone,3,4)
            joined=clone.observe()
            assert joined["events"][:3]==at_cut["events"] and len(joined["events"])==4
            assert joined["events"][3]["origin"]=="incremental" and joined["events"][3]["precommit_utc"]
            clone.command("down");clone.start()
            after=browser(clone,4,4)
            assert clone.observe()==joined
            assert pre["priorFieldsSha256"]==seed["fieldsSha256"]
            assert post["priorFieldsSha256"]==pre["fieldsSha256"] and after["fieldsSha256"]==post["fieldsSha256"]
            if role=="extension":
                assert len({s["deviceJkt"] for s in (seed,pre,post,after)})==1
                assert len({s["item"] for s in (seed,pre,post,after)})==1
            return {"originalVolume":source_volume,"independentCopyVolume":copy_volume,"copiedFileSha256":copied,
                    "baselineKitSha256":BASELINE_HASH,"legacyWrites":pre_rows,"firstUpgrade":at_cut,"secondUpgrade":joined,
                    "profileReopens":[seed,pre,post,after],"historyTime":"歷史版本，原提交時間未知"}
        finally:
            for p in (clone,original):
                p.command("down","--volumes")
                assert not p.run("docker","volume","ls","-q","--filter","name="+p.project)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    parser.add_argument("--case",choices=("all","transactions","upgrade"),default="all")
    args=parser.parse_args()
    if not __debug__ or args.output.exists():
        raise SystemExit("Run with assertions and choose a fresh output path")
    assert sha(BASELINE.read_bytes())==BASELINE_HASH
    report={"story":"SP04-04","startedUTC":utc(),"case":args.case,"image":IMAGE_ID,"baselineSha256":BASELINE_HASH,"sources":{}}
    with tempfile.TemporaryDirectory(prefix=".kg-event-",dir=ROOT) as work:
        tmp=Path(work)
        old=tmp/"accepted-kit"
        with zipfile.ZipFile(BASELINE) as z:
            for member in z.namelist():
                if member.startswith(("core/","clients/","packages/chromium/")):
                    z.extract(member,old)
        for role in ("extension","web"):
            port=random_port()
            results=report["sources"][role]={}
            if args.case in ("all","transactions"):
                p=Project(tmp,role,ROOT,port)
                try:
                    results.update(fresh(p))
                    results["project"]=p.project
                finally:
                    p.command("down","--volumes")
                assert not p.run("docker","volume","ls","-q","--filter","name="+p.project)
                print(role,"transaction tests passed",flush=True)
            if args.case in ("all","upgrade"):
                results["AC03"]=upgrade(tmp,role,old)
                print(role,"upgrade passed",flush=True)
    report["finishedUTC"]=utc()
    report["sourceSha256LF"]={f.relative_to(ROOT).as_posix():sha(f.read_bytes().replace(b"\r\n",b"\n")) for f in
        [ROOT/"core/server/items/store.py",ROOT/"core/server/items/entrypoint.py",ROOT/"core/infra/local/web-demo/server.py",
        ROOT/"core/infra/local/rancher/trial.py",HERE/"verify.py",HERE/"fixture/sitecustomize.py",HERE/"browser.mjs"] if f.exists()}
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open("x",encoding="utf-8") as out:
        json.dump(report,out,indent=2,ensure_ascii=False)
        out.write("\n")


if __name__=="__main__":
    main()
