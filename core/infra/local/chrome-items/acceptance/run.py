"""Drive the real Chrome editor against an isolated retained Vault and independent SP06 backup."""
import argparse
import base64
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import sys
from urllib.parse import urlsplit

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[4]
sys.path[:0]=[str(HERE.parent),str(ROOT/"clients/chrome-plugin/tests")]
import devices as device_test
import enable
from devices import (Client,act,control,encode,info,open_page,profile_file,receive,sponsor,
                     initialize_profile,trust_test_roots,enable_chain_observation,build,until,TracingBrowser)
from ops import Backup
from install import run_install
sys.path.insert(0,str(ROOT/"clients/shared/typed-items"))
from items import Items
from browser import Protocol

sha=lambda b:hashlib.sha256(b).hexdigest()
now=lambda:datetime.now(timezone.utc).isoformat()


class Scan:
    def __init__(self,markers,key):
        self.needles=[s.encode(fmt) for s in markers for fmt in ("utf8","utf-16le")]
        self.needles += [key,key.hex().encode(),base64.b64encode(key),base64.urlsafe_b64encode(key).rstrip(b"=")]
        self.keyhash=sha(key)
        self.totals={}

    def check(self,surface,data):
        stats=self.totals.setdefault(surface,{"buffers":0,"bytes":0,"hits":0})
        stats["buffers"]+=1;stats["bytes"]+=len(data)
        stats["hits"]+=sum(data.count(needle) for needle in self.needles)
        assert not stats["hits"],"synthetic marker or unwrapped key on "+surface


class Traffic(Protocol):
    def __init__(self,previous,scope,scan,ledger):
        super().__init__(previous.process,previous.session)
        self.serial=previous.serial
        self.origin=scope;self.scan=scan;self.ledger=ledger

    def call(self,method,args=None):
        self.serial+=1
        self.process.stdin.write(json.dumps(dict(id=self.serial,method=method,params=args or {},sessionId=self.session))+"\n")
        self.process.stdin.flush()
        while True:
            line=self.process.stdout.readline()
            if not line: raise RuntimeError("Chrome closed")
            packet=json.loads(line)
            if packet.get("sessionId")==self.session and packet.get("method")=="Network.requestWillBeSent":
                req=packet["params"]["request"]
                if req["url"].startswith(("https://","http://")):
                    assert req["url"].startswith(self.origin+"/")
                    self.scan.check("chromeRequests",encode(req))
                    row={"method":req["method"],"path":urlsplit(req["url"]).path}
                    if req.get("hasPostData"):
                        assert "postData" in req
                        body=json.loads(req["postData"])
                        if isinstance(body.get("ciphertext"),str):
                            cipher=base64.b64decode(body["ciphertext"],validate=True)
                            self.scan.check("decodedRequestCiphertexts",cipher)
                            row.update(operationId=body["operationId"],ciphertextSha256=sha(cipher),
                                       expectedVersion=body["expectedVersion"])
                    self.ledger.append(row)
            if packet.get("id")==self.serial:
                if "error" in packet: raise RuntimeError(method+" "+packet["error"]["message"])
                return packet["result"]


def setup_device(browser,owner,password,stack,binaries):
    trust=control.control(stack,"device-pair-trust",{})
    assert sponsor.setup(owner,password,trust,binaries)
    candidate=info(browser)
    req=act(browser,"start",{"master":password},output="out")["request"]
    for channel in ("sms","email"):
        answer=receive(stack,binaries,channel,req)
        assert act(browser,"check-"+channel,{channel:answer},output="out")["verified"]
    assert act(browser,"complete",output="out")["state"]=="pending"
    owner.login(stack.admin("codes"))
    decision=sponsor.approve(owner,password,req,candidate["signing"],candidate["recipient"])
    claim=act(browser,"receive-key",{"master":password,"delivery-approval":decision["approval"]},output="delivery-out")
    assert claim["state"]=="completed",claim
    return {"request":req,"approval":decision["approval"],"event":claim["event"],"reader":owner.device,
            "chrome":candidate["signing"],"extractable":candidate["signExtractable"]}


def editor(br,scan,traffic,owner):
    br.tab=Traffic(br.tab,owner.origin,scan,traffic)
    br.tab.call("Network.enable",{"maxPostDataSize":1048576})
    br.visit(br.origin+"/items.html")
    until(lambda:br.js("!document.getElementById('check').disabled"),"Chrome TLS initialized")
    br.js("document.getElementById('check').click()")
    until(lambda:br.js("!document.getElementById('login').hidden"),"fresh pin verification")


def action(br,id,inputs=None,custom=None,selector=None):
    br.js("""(([id,inputs,custom,selector])=>{
      for(const [k,v] of Object.entries(inputs)){
        const field=document.getElementById(k);field.value=v;field.dispatchEvent(new Event('input'));
      }
      if(custom!==null){
        for(const row of Array.from(document.querySelector('#custom').children))row.querySelector('button').click();
        for(const [k,v] of Object.entries(custom)){
          document.querySelector('#add-field').click();
          const [key,val]=document.querySelector('#custom').lastElementChild.querySelectorAll('input');
          key.value=k;val.value=v;
        }
      }
      const b=selector?document.querySelector(selector):document.getElementById(id);
      if(!b||b.disabled)throw Error('unavailable action '+id);b.click();return true;
    })(%s)"""%json.dumps([id,inputs or {},custom,selector]))
    until(lambda:br.js("document.querySelector('#work').getAttribute('aria-busy')!=='true'"),id,90)
    return br.js("document.getElementById('message').textContent")


def login(br,stack,password):
    c=stack.admin("codes")
    status=action(br,"unlock",dict(master=password,owner=c["ownerCode"],**{"daily-mfa":c["mfaCode"]}))
    assert status=="已解鎖",status


def form(br):
    return br.js("""(()=>{ const e=k=>document.getElementById(k);
        if(e('document').hidden)throw Error('detail closed: '+e('message').textContent);
        const [id,version,operationId,ciphertextSha256]=e('metadata').textContent.split(' · ');
        return {id,version:Number(version.slice(1)),operationId,ciphertextSha256,
          fields:Object.fromEntries([...e('standard').querySelectorAll('input,textarea')].map(k=>[k.id.slice(6),k.value])),
          custom:Object.fromEntries([...e('custom').children].map(r=>[...r.querySelectorAll('input')].map(i=>i.value))),
          masked:e('field-password')?.type==='password'};
    })()""")


def digest_fields(v):
    return {k:sha(encode(val)) for k,val in sorted(v.items())}


def proven(br,password,expected,typed):
    view=form(br)
    concealed=view["masked"]
    if expected["type"]=="login":
        assert concealed and view["fields"]["password"]==""
        assert action(br,"show-pass",{"confirm":password})=="本次密碼已揭示"
        view=form(br)
    assert view["fields"]==expected["fields"] and view["custom"]==expected["custom"]
    other=typed.get(view["id"])
    assert all(other[k]==expected[k] for k in ("type","fields","custom")) and other["version"]==view["version"]
    return dict(id=view["id"],version=view["version"],operationId=view["operationId"],
                ciphertextSha256=view["ciphertextSha256"],type=other["type"],masked=concealed,
                fields=digest_fields(other["fields"]),customMapSha256=sha(encode(sorted(other["custom"].items()))))


def verify_source(stack):
    sql="""import sqlite3,json
d=sqlite3.connect('file:/data/enrollment.sqlite?mode=ro',uri=True)
print(json.dumps([dict(id=i,version=v,operationId=o,ciphertextSha256=h,device=k,seq=s) for i,v,o,h,k,s in
  d.execute('SELECT v.item_id,v.version,v.operation_id,v.sha256,v.device,e.seq FROM item_versions v JOIN item_backup_events e USING(vault_result,item_id,version) ORDER BY e.seq')]))"""
    return json.loads(stack.compose("exec","-T","backend","/usr/bin/python3","-Bc",sql))


def remove_project(stack,name):
    assert stack.c["project"]==name and name.startswith("kg-sp0706-")
    stack.compose("down","--timeout","2","-v","--remove-orphans")
    volumes=build.stack.call(stack.docker+["volume","ls","-q","--filter","label=com.docker.compose.project="+name])
    for vol in volumes.splitlines():
        assert vol in (name+"_sms",name+"_email")
        build.stack.call(stack.docker+["volume","rm",vol])


def run(binary,binaries,dest,run_id):
    name="kg-sp0706-"+run_id
    folder=dest/"source";password=secrets.token_urlsafe(24)
    marker="private-"+secrets.token_hex(15)
    def values(kind,rev):
        tag=marker+"-"+kind+str(rev)
        fields={"title":marker+"-shared" if kind=="login" else tag+"-title"}
        fields.update({k:tag+"-"+k for k in (("username","password","site","notes") if kind=="login" else ("text",))})
        return {"type":kind,"fields":fields,"custom":{"自訂／"+marker:tag+"-custom"}}
    answers={k:[values(k,v) for v in (1,2,3,4)] for k in ("login","secure-note")}
    ev={"story":"SP07-06","run":run_id,"started":now(),"AC01":{},"AC02":{},"AC03":{},"requests":[]}
    a,b,c=ev["AC01"],ev["AC02"],ev["AC03"]
    with ExitStack() as clean:
        build.stack.call([sys.executable,"-B",str(build.LOCAL/"persistent-stack/stack.py"),"install",
                          str(folder),"--project",name,"--port",str(device_test.free_ports()[0])])
        stack=device_test.project_at(folder)
        clean.callback(remove_project,stack,name)
        ev["identity"]={**stack.c["identity"],"volume":stack.c["volume"],"project":name}
        ev["engine"]=build.stack.call(stack.docker+["info","--format","{{.OperatingSystem}} {{.ServerVersion}}"])
        profile,raw=profile_file(dest/"owner.enc",password,stack.c,True)
        owner=Client(stack.c,profile,raw,stack.c["caPem"])
        owner.enroll(stack.admin("codes"));owner.login(stack.admin("codes"))
        typed=Items(owner)
        assert not verify_source(stack)
        twin=typed.create("login",{"title":marker+"-shared","username":marker+"-unchanged"},{})
        twin_before=typed.get(twin["id"])
        cfg=dest/"backup.json"
        backup_name=name+"-backup"
        cfg.write_text(json.dumps(dict(project=backup_name,sourceVolume=stack.c["volume"],archiveVolume=backup_name+"_archive",
            database="enrollment.sqlite",sourceId=stack.c["identity"]["source"],vaultId=stack.c["vault"],
            baselineSeconds=3600,retentionSeconds=2592000)),encoding="utf8")
        backup=Backup(cfg)
        clean.callback(backup.run,"down","--timeout","2","-v","--remove-orphans")
        clean.callback(stack.compose,"rm","--stop","--force","backend")
        ev["backupInstallation"]=run_install(cfg,35,"install")
        control.enable(folder,binaries,dest/"base-package")
        inventory=enable.enable(folder,binaries,cfg,dest/"package")
        ev["buildSha256"]=inventory["chromium.zip"]
        # Isolate the HTTP-response-loss fixture from the shippable handler.
        pair=control.ROOT/"core/enrollment/pair-request"
        overlay=dest/"fault.json"
        overlay.write_text(json.dumps({"services":{"backend":{"command":["/usr/bin/python3","-Bu","/chrome-items/acceptance/fault.py"]}}}))
        cmd=stack.docker+["compose","-p",name]
        for file in [*build.stack.FILES,build.LOCAL/"chrome-binding/compose.yaml",pair/"compose.yaml",
                     control.HERE/"compose.yaml",HERE.parent/"compose.yaml",overlay]:cmd.extend(["-f",str(file)])
        env={**stack.env,"PAIR_SOURCE":str(pair),"PAIR_AUTHORITY":str((binaries/"authority").resolve()),
             "KG_ITEM_PROGRESS":backup_name+"_progress"}
        build.stack.call(cmd+["up","-d","--no-deps","--wait","backend"],env=env)
        owner.login(stack.admin("codes"))
        ext=(dest/"package/chromium").resolve();p=dest/"chrome"
        initialize_profile(binary,p);trust_test_roots(p,[stack.c]);enable_chain_observation(p)
        br=open_page(binary,p,ext)
        clean.callback(lambda:br.__exit__() if br.proc.poll() is None else None)
        ev["browser"]=br.version
        ev["devices"]=setup_device(br,owner,password,stack,binaries)
        print("Original SP06 Owner paired real Chrome",flush=True)
        scan=Scan([password,marker],raw)
        editor(br,scan,ev["requests"],owner);login(br,stack,password)
        owner.login(stack.admin("codes"))
        ids={}
        def save(value,expect_ok=True):
            fields={"field-"+k:v for k,v in value["fields"].items()}
            result=action(br,"save",{**fields,"confirm":password},value["custom"])
            if expect_ok: assert result=="已從 Gateway 拉取",result
            return result
        for kind,button in (("login","new-login"),("secure-note","new-note")):
            action(br,button)
            save(answers[kind][0]);v1=form(br);ids[kind]=v1["id"]
            v1proof=proven(br,password,answers[kind][0],typed)
            save(answers[kind][1]);action(br,"close")
            assert br.js("document.querySelector('#document').hidden")
            before=len(ev["requests"]);action(br,"select",selector='button[data-item="'+v1["id"]+'"]')
            assert any(row["method"]=="GET" and row["path"]=="/items/"+v1["id"]+"/record" for row in ev["requests"][before:])
            v2proof=proven(br,password,answers[kind][1],typed)
            assert v1proof["id"]==v2proof["id"] and (v1proof["version"],v2proof["version"])==(1,2)
            a[kind]=[v1proof,v2proof]
        assert typed.get(twin["id"])==twin_before
        a["sameTitleTwin"]={"receipt":twin,"contentSha256":sha(encode(twin_before)),"unchanged":True}
        print("AC01 matched both v2 records from original SP06 reader",flush=True)
        # Real optimistic concurrency: keep browser's v2 details open while the original SP06 Owner commits.
        item=ids["login"];action(br,"select",selector='button[data-item="'+item+'"]')
        assert form(br)["version"]==typed.get(item)["version"]==2
        winner=typed.modify(item,2,answers["login"][2]["fields"],answers["login"][2]["custom"])
        conflict=save(answers["login"][3],False)
        assert "版本衝突" in conflict
        action(br,"pull")
        v3=proven(br,password,answers["login"][2],typed)
        b["conflict"]={"sameBaseVersion":2,"winner":winner,"display":conflict,"afterPull":v3}
        backup.run("stop","-t","1","worker")
        # The handler closes the real connection just after the storage transaction commits.
        stack.compose("exec","-T","backend","/usr/bin/python3","-Bc","from pathlib import Path;Path('/tmp/test-drop-item-reply').touch()")
        uncertain=save(answers["login"][3],False)
        assert "尚未取得提交回執" in uncertain,uncertain
        pre=verify_source(stack)
        assert [r["version"] for r in pre if r["id"]==item]==[1,2,3,4]
        action(br,"retry")
        v4=proven(br,password,answers["login"][3],typed)
        pending=until(lambda:br.js("document.querySelector('#backup').textContent.includes('待備份') && document.querySelector('#backup').textContent"),"pending backup")
        backup.run("start","worker")
        ready=until(lambda:br.js("document.querySelector('#backup').textContent.startsWith('已備份') && document.querySelector('#backup').textContent"),"backup caught up")
        b.update(interrupted=uncertain,v4=v4,pending=pending,backedUp=ready)
        assert verify_source(stack)==pre
        puts=[r for r in ev["requests"] if r["method"]=="PUT" and r["operationId"]==v4["operationId"]]
        assert len(puts)==2 and puts[0]==puts[1]
        b["sameWireAttempts"]=puts;b["sourceFeed"]=pre
        jobs=json.loads(backup.run("exec","-T","worker","/usr/bin/python3","-B","/worker/worker.py","status"))["jobs"]
        b["backupReceipts"]=[{k:j[k] for k in ("seq","op","item","version","item_sha","receipt_sha")} for j in jobs]
        assert all(j["receipt_sha"] for j in jobs) and len(jobs)==len(pre)
        action(br,"select",selector='button[data-item="'+item+'"]')
        assert form(br)["masked"] and form(br)["fields"]["password"]==""
        assert "Master Password" in action(br,"show-pass")
        assert form(br)["masked"]
        assert action(br,"show-pass",{"confirm":password})=="本次密碼已揭示"
        assert not form(br)["masked"]
        def locked():
            return br.js("""(()=>({hidden:document.querySelector('#work').hidden,
                passwordInputs:document.querySelectorAll('#field-password').length,
                selectedFields:document.querySelector('#standard').children.length}))()""")
        def deny_locked():
            before=len(ev["requests"])
            for id in ("show-pass","save"): action(br,id)
            assert not any(r["method"]=="PUT" for r in ev["requests"][before:])
            st=locked();assert st=={"hidden":True,"passwordInputs":0,"selectedFields":0}
            return {**st,"newPUTs":0}
        action(br,"lock");c["manualLock"]=deny_locked();c["defaultPasswordMasked"]=True
        br.__exit__()
        br=TracingBrowser(binary,p,ext).__enter__()
        editor(br,scan,ev["requests"],owner)
        c["chromeRestart"]=deny_locked()
        status=action(br,"unlock",dict(master=password+"x",owner="unused",**{"daily-mfa":"unused"}))
        assert "失敗" in status and locked()["hidden"];c["wrongMaster"]=status
        login(br,stack,password);action(br,"select",selector='button[data-item="'+item+'"]')
        assert proven(br,password,answers["login"][3],typed)==v4
        action(br,"pull")
        assert form(br)["fields"]["password"]=="" and form(br)["masked"]
        edited={**answers["login"][3],"fields":{**answers["login"][3]["fields"],"notes":marker+"-notes-only"}}
        assert action(br,"save",{"field-notes":edited["fields"]["notes"],"confirm":password})=="已從 Gateway 拉取"
        kept=proven(br,password,edited,typed)
        assert kept["version"]==5 and kept["fields"]["password"]==v4["fields"]["password"]
        c["untouchedPassword"]={"emptyInputBeforeUse":True,"modifiedOnly":"notes","afterEdit":kept}
        other=br.browser.call("Target.createTarget",{"url":"about:blank"})["targetId"]
        br.browser.call("Target.activateTarget",{"targetId":other})
        until(lambda:br.js("document.hidden && document.querySelector('#work').hidden"),"tab switch locks revealed item")
        c["switchTab"]=deny_locked()
        br.browser.call("Target.closeTarget",{"targetId":other})
        br.tab.call("Page.bringToFront")
        login(br,stack,password)
        action(br,"select",selector='button[data-item="'+item+'"]')
        stack.compose("stop","-t","1","gateway")
        offline=action(br,"pull")
        assert "Gateway 連線失敗" in offline and br.js("document.querySelector('#document').hidden")
        c["offline"]={"display":offline,"detailsClosed":True}
        extid=br.origin.split("://")[1];br.__exit__()
        for role in ("backend","gateway","receiver","sms","email"):
            cid=control.compose(stack,binaries,"ps","-aq",role)
            scan.check("sourceLogs/"+role,subprocess.check_output(stack.docker+["logs",cid],stderr=subprocess.STDOUT))
        for role in ("worker","destination","reader","snapshot"):
            cid=backup.run("ps","-aq",role)
            scan.check("backupLogs/"+role,subprocess.check_output(stack.docker+["logs",cid],stderr=subprocess.STDOUT))
        default=p/"Default"
        stores=[default/"Local Extension Settings"/extid,default/"IndexedDB"/("chrome-extension_"+extid+"_0.indexeddb.leveldb"),
                default/"Local Storage",default/"Session Storage",default/"Sync Extension Settings"/extid,
                default/"CacheStorage",default/"Service Worker"/"CacheStorage"]
        c["profileStorage"]={}
        for s in stores:
            files=[f for f in s.rglob('*') if f.is_file()] if s.exists() else []
            c["profileStorage"][s.relative_to(default).as_posix()]=len(files)
            for f in files:scan.check("extensionStorage",f.read_bytes())
        assert c["profileStorage"][stores[0].relative_to(default).as_posix()] and c["profileStorage"][stores[1].relative_to(default).as_posix()]
        c["scan"]={"surfaces":scan.totals,"masterAndItemMarkers":2,"unwrappedKeySha256":scan.keyhash}
    ev["finished"]=now()
    return ev


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence",type=Path)
    parser.add_argument("--chrome",default=r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    parser.add_argument("--binaries",type=Path,default=ROOT/".trial/sp07-04-tools")
    args=parser.parse_args()
    if not __debug__ or args.evidence.exists():parser.error("use assertions and a new evidence file")
    run_id=secrets.token_hex(6);dest=ROOT/".trial/sp07-06"/run_id;dest.mkdir(parents=True)
    print("Local project kg-sp0706-"+run_id,flush=True)
    data=run(args.chrome,args.binaries.resolve(),dest,run_id)
    args.evidence.parent.mkdir(parents=True,exist_ok=True)
    with args.evidence.open("xb") as f:f.write(build.json_bytes(data))
    print("AC01, AC02, AC03 passed",run_id,flush=True)
