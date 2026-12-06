"""Exercise the original clients, worker, destination and recovery pages on one Rancher VM."""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
import secrets
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
sys.path.insert(0,str(HERE.parent/"backup-restore"))
from browser import Browser, Protocol, until
spec=importlib.util.spec_from_file_location("recovery_trial", HERE.parent/"backup-restore/verify.py")
dr=importlib.util.module_from_spec(spec)
spec.loader.exec_module(dr)
ev,wire,sha,b64=dr.events,dr.wire,dr.sha,dr.b64
DEST=dr.DEST
WORKER=DEST.parent/"backup-worker"
PY=dr.PY
FIELDS=("title","username","password","site")


def fingerprints():
    folders=[HERE,dr.RESTORE,dr.VERIFIER,DEST,WORKER,ROOT/"core/infra/local/web-demo",
        ROOT/"core/infra/local/rancher",ROOT/"core/server/items",ROOT/"clients/local-web",
        ROOT/"clients/shared/vault-editor",ROOT/"tools/backup-restore",ROOT/"tools/backup-events"]
    paths={p for base in folders for p in base.rglob("*") if p.is_file()
           and p.suffix in (".js",".mjs",".py",".yaml",".html",".css")
           and (base!=HERE or p.name in ("trial.py","probe.py","page.js"))}
    return {p.relative_to(ROOT).as_posix():sha(p.read_bytes().replace(b"\r\n",b"\n")) for p in sorted(paths)}


def fields():
    result={k:k+"-"+secrets.token_hex(8) for k in FIELDS}
    result["site"]="https://example.invalid/"+result["site"]
    return result


def oracle(a):
    return {"fields":{k:sha(v.encode()) for k,v in a["fields"].items()},"attachments":a["attachments"]}


def input_fields(browser, values):
    browser.js("Object.entries("+json.dumps(values)+").forEach(([k,v])=>document.getElementById(k).value=v);true")


def click(b,key):
    b.js("(()=>{const x=document.getElementById("+json.dumps(key)+");if(!x||x.hidden||x.disabled)throw Error('unavailable '+x?.id);x.click();return true})()")


def label(b,key):
    return b.js("document.getElementById("+json.dumps(key)+")?.textContent")


def checked_browser(format_, b, master, p, first=False):
    if format_=="web":
        b.visit(p.origin+"/")
        until(lambda:b.js("document.getElementById('enter') && !document.getElementById('enter').disabled"),"vault ready")
        input_fields(b,{"master":master,**({"confirm":master} if first else {})})
        click(b,"enter")
        until(lambda:b.js("!document.getElementById('desk').hidden"),"web unlocked")
    else:
        b.visit(b.origin+"/index.html")
        device=until(lambda:label(b,"device") if b.js("document.getElementById('device')?.textContent?.length>20") else None,"device")
        status,auth=p.http("POST","/login",{**p.admin("codes"),"device":device})
        assert status==200 and auth["device"]==device and auth["mfaVerified"]
        input_fields(b,{"master":master,"session":auth["connectionCode"]})
        click(b,"unlock")
        until(lambda:label(b,"state")=="已解鎖","extension unlocked")


class Trial(dr.Rehearsal):
    def __init__(self, folder, fmt, stack):
        super().__init__(folder,fmt,stack)
        self.stage_folder=self.work/"stage"; self.stage_folder.mkdir()
        self.export_parent=self.work/"exports"; self.export_parent.mkdir()
        self.ledger=[]
        self.expected={}
        self.config_orig=self.compose_file.read_bytes()
        self.p=self.source
        self.env.update(SOURCE_VOLUME=self.p.project+"_vault",SOURCE_DB_FILE=Path(self.p.db).name)
        cfg=json.loads(self.config_orig)
        def actor(command,mounts,env=None):
            return {"image":dr.IMAGE,"pull_policy":"never","network_mode":"none","read_only":True,
                "cap_drop":["ALL"],"security_opt":["no-new-privileges:true"],"tmpfs":["/tmp"],
                "command":[PY,"-Bu","/check/probe.py",command],
                "volumes":[dr.mount(HERE,"/check"),dr.mount(DEST,"/opt/backup"),*mounts],
                "environment":{"PYTHONPATH":"/opt/backup","SOURCE_DB":"/primary/"+Path(self.p.db).name,
                   "SOURCE_ID":"${SOURCE_ID}","VAULT_ID":"${VAULT_ID}",**(env or {})}}
        cfg["services"]["source-clock"]=actor("source",["source-data:/primary:ro"])
        cfg["services"]["archive-clock"]=actor("destination",["reader:/role:ro"])
        cfg["services"]["selection"]=actor("setup",["source-data:/primary",dr.mount(self.stage_folder,"/stage")])
        cfg["services"]["reader"]={"volumes":[{"type":"bind","source":str(self.export_parent),"target":"/exports"}]}
        control=self.work/"control";control.mkdir()
        self.control=control
        cfg["services"]["worker"]={"command":[PY,"-Bu","/acceptance/watch.py"],"volumes":[
            dr.mount(WORKER/"acceptance","/acceptance"),{"type":"bind","source":str(control),"target":"/control"}]}
        self.compose_file.write_bytes(wire(cfg))
        progress=self.project+"_progress"
        self.p.run("docker","volume","create","--label","com.docker.compose.project="+self.project,
                   "--label","com.docker.compose.volume=progress",progress)
        overlay={"volumes":{"status-progress":{"name":progress,"external":True}},
                 "services":{self.p.service:{"volumes":["status-progress:/backup-progress:ro"]}}}
        self.p.overlay.write_bytes(wire(overlay))
        self.client=None
        self.pin=None
        self.header=None
        self.evidence={"format":fmt,"project":self.project,"sourceProject":self.p.project,"image":ev.IMAGE_ID}
        self.web=fmt=="web"
        stack.callback(self.p.command,"down","--volumes")

    def compose(self,*args,body=None):
        return dr.run("docker","compose","-p",self.project,"-f",DEST/"compose.yaml","-f",WORKER/"compose.yaml",
            "-f",self.compose_file,*args,env=self.env,body=body)

    def probe(self, role, action):
        return json.loads(self.compose("exec","-T",role,PY,"-B","/check/probe.py",action))

    def start(self):
        self.p.start()
        if not self.web:
            build=self.work/"build"
            dr.run(sys.executable,"-B",ROOT/"clients/shared/vault-editor/build.py",build,"--origin",self.p.origin,"--integrated")
            self.client=build/"chromium"; self.pin=ev.leaf_pin(self.p.trust,self.p.port)
            dr.package.install(self.client,{"format":self.format,"authority":self.authority})
        return Browser(ev.CHROME,self.profile,self.client,self.pin)

    def configure(self,b):
        self.client_origin=self.web_origin if self.web else b.origin
        source=self.p.sql("SELECT source_id FROM item_backup_cut")[0][0]
        if self.web:
            self.header=self.p.http("GET","/api/vault")[1]["header"]
            vault=self.header["vault"];self.spki=self.header["publicKey"]
        else:
            vault=self.p.sql("SELECT vault FROM vaults")[0][0]
            raw=bytes.fromhex(self.p.sql("SELECT hex(public_key) FROM devices")[0][0])
            pub=dr.ec.EllipticCurvePublicKey.from_encoded_point(dr.ec.SECP256R1(),raw)
            self.spki=b64(pub.public_bytes(dr.ser.Encoding.DER,dr.ser.PublicFormat.SubjectPublicKeyInfo))
        self.env.update(SOURCE_ID=source,VAULT_ID=vault)
        self.scope={"source":source,"vault":vault}
        self.compose("run","--rm","--no-deps","selection")
        self.compose("up","-d","--wait","destination","worker","reader","source-clock")
        until(lambda:self.compose("exec","-T","reader",PY,"-Bc",
             "from api import request; print(request('GET','/baselines/0')[0])")=="200","signed empty baseline")
        self.compose("up","-d","archive-clock")
        for role in ("archive-clock","source-clock"):
            until(lambda:self.probe(role,"samples")[0].get("ready"),role)
        self.set_status("active")
        self.evidence.update(scope=self.scope,browser=b.version)
        self.prepare_browser(b)

    def prepare_browser(self,b):
        js=(dr.RESTORE/"archive.js").read_text("utf-8").replace("export ","")
        prepare=(HERE/"page.js").read_text("utf-8")
        settings=dict(format=self.format,password=self.master,header=self.header,**self.scope)
        b.js("(async()=>{"+js+"\n"+prepare+"\nreturn prepareOwner("+json.dumps(settings)+");})()")
        b.browser.call("Browser.setDownloadBehavior",{"behavior":"allow","downloadPath":str(self.stage_folder)})

    def save(self,b,item,v,size,group,add=False):
        choice=fields()
        operation=str(uuid4())
        seed=secrets.token_hex(32)
        started=time.monotonic_ns()
        spec=dict(item=item,version=v,size=size,seed=seed)
        prepared=b.js("prepareFile("+json.dumps(spec)+")")
        attachments=[]
        file=self.stage_folder/"cipher.bin"
        if prepared:
            until(lambda:file.exists() and file.stat().st_size==size+28,"ciphertext download",90)
            motif=bytes.fromhex(seed)
            block=motif*(1024*1024//len(motif)); original=hashlib.sha256()
            whole,tail=divmod(size,len(block))
            for _ in range(whole): original.update(block)
            original.update(block[:tail])
            assert prepared["plain"]==original.hexdigest()
            attachments=[dict(name="file",length=size,sha256=original.hexdigest())]
        setup=json.loads(self.compose("run","--rm","--no-deps","-T","selection",PY,"-B","/check/probe.py","stage",
            body=dict(op=operation,item=item,version=v,ref=prepared["ref"] if prepared else None)))
        if prepared:file.unlink()
        ready=time.monotonic_ns()
        if add: click(b,"add")
        elif self.web:click(b,"edit")
        input_fields(b,choice)
        ids=([item] if add else [])+[operation]
        b.js("""(ids=>{const original=crypto.randomUUID.bind(crypto);crypto.randomUUID=()=>{
          const id=ids.shift(); if(!ids.length)delete crypto.randomUUID;return id||original();};
          document.getElementById('save').click();return true;})("""+json.dumps(ids)+")")
        result=until(lambda:b.js("intReceipts.find(r=>r.operation==="+json.dumps(operation)+")"),"actual PUT "+operation)
        assert result["status"]==200,result
        assert result["reply"]["id"]==item and result["reply"]["version"]==v
        until(lambda:b.js("!document.getElementById('editor').inert" if self.web else "!document.getElementById('unlock').disabled"),"UI idle")
        answer={"fields":choice,"attachments":attachments}
        self.expected[operation]=answer
        row={"item":item,"version":v,"operation":operation,"size":size,"group":group,"receipt":result["reply"],
             "expected":oracle(answer),"upload":setup,"selectionToSaveReadyNs":ready-started,
             "selectionToWriteReplyNs":time.monotonic_ns()-started,"primary":label(b,"notice" if self.web else "primary")}
        self.ledger.append(row)
        return row

    def settle_view(self,b,row):
        text="已備份 · 可還原 v"+str(row["version"])
        row["backupUI"]=until(lambda:label(b,"backup") if text in (label(b,"backup") or "") else None,"backup UI",45)
        click(b,"reload" if self.web else "pull")
        until(lambda:"拉取" in (label(b,"notice" if self.web else "primary") or ""),"source pull")
        digest=b.js("Object.fromEntries("+json.dumps(FIELDS)+".map(k=>[k,document.getElementById(k).value]))")
        assert digest==self.expected[row["operation"]]["fields"]
        row["sourceReadFieldHashes"]={k:sha(v.encode()) for k,v in digest.items()}

    def competition(self,b,item,prior):
        # Two separately logged-in page sessions keep their own tokens and both
        # select the same committed predecessor before either PUT is dispatched.
        second=copy.copy(b)
        target=b.browser.call("Target.createTarget",{"url":"about:blank"})["targetId"]
        attached=b.browser.call("Target.attachToTarget",{"targetId":target,"flatten":True})
        second.tab=Protocol(b.proc,attached["sessionId"])
        candidates=[]
        for tab in (b,second):
            checked_browser(self.format,tab,self.master,self.p)
            self.prepare_browser(tab)
            if self.web:
                title=self.expected[self.ledger[-1]["operation"]]["fields"]["title"]
                tab.js("[...document.querySelectorAll('.item')].find(x=>x.firstChild.textContent==="+json.dumps(title)+").click();true")
                click(tab,"edit")
            else:
                tab.js("(()=>{const s=document.getElementById('items');s.value="+json.dumps(item)+";s.dispatchEvent(new Event('change'));return true})()")
                click(tab,"pull")
                until(lambda:label(tab,"version")=="v"+str(prior),"load shared predecessor")
            assert "v"+str(prior) in label(tab,"revision" if self.web else "version")
            candidates.append((tab,fields()))
        # Complete both logins first. A held first request must not spend its
        # normal transport timeout waiting for the second password derivation.
        for tab,choice in candidates:
            input_fields(tab,choice)
            tab.js("window.intRace={};document.getElementById('save').click();true")
            until(lambda:tab.js("window.intRace.ready"),"authenticated PUT ready")
        deadline=max(tab.js("Date.now()") for tab,_ in candidates)+500
        for tab,_ in candidates:
            tab.js(f"setTimeout(()=>intRace.release(),Math.max(0,{deadline}-Date.now()));true")
        shots=[]
        for tab,choice in candidates:
            reply=until(lambda:tab.js("intReceipts.at(-1)"),"race reply")
            op=reply["operation"]
            timing=tab.js("({session:intRace.sessionSha,start:intRace.start,end:intRace.end})")
            shots.append({**reply,**timing,"expectedVersion":prior})
            if reply["status"]==200:
                answer={"fields":choice,"attachments":[]}
                self.expected[op]=answer
                winner={"operation":op,"item":item,"version":prior+1,"size":None,"group":"normal",
                        "scenario":"concurrent-winner","expected":oracle(answer),"receipt":reply["reply"]}
                until(lambda:tab.js("!document.getElementById('editor').inert" if self.web else "!document.getElementById('unlock').disabled"),"winner idle")
                self.settle_view(tab,winner)
        assert sorted(r["status"] for r in shots)==[200,409] and shots[0]["session"]!=shots[1]["session"]
        assert winner["receipt"]["id"]==item and winner["receipt"]["version"]==prior+1
        assert all(r["reply"].get("error")=="version-conflict" for r in shots if r["status"]==409)
        self.ledger.append(winner)
        self.evidence["competition"]=shots
        b.browser.call("Target.closeTarget",{"targetId":target})

    def final_material(self,b):
        checked_browser(self.format,b,self.master,self.p)
        self.prepare_browser(b)
        seq=len(self.ledger)+1
        arm=self.control/"worker.arm"
        arm.write_bytes(wire({"mode":"before-manifest","seq":seq}))
        row=self.save(b,str(uuid4()),1,0,"fault",True)
        row["scenario"]="last-required-manifest"
        hit=until(lambda:json.loads((self.control/"worker.hit").read_bytes()) if (self.control/"worker.hit").is_file() else None,"manifest held")
        assert hit["seq"]==seq and hit["mode"]=="before-manifest"
        refs=self.compose("exec","-T","destination",PY,"-Bc",
            "import json,hashlib,sys;from pathlib import Path; print(json.dumps([hashlib.sha256((Path('/archive/objects')/r['sha256']).read_bytes()).hexdigest() for r in json.load(sys.stdin)]))",body=hit["objects"])
        assert json.loads(refs)==[r["sha256"] for r in hit["objects"]]
        time.sleep(5.1)
        missing=self.probe("archive-clock","inventory")
        assert seq not in missing["catalog"]["versions"] and "待備份" in label(b,"backup")
        self.evidence["missingFinal"]={"hit":hit,"observed":missing,"onlyManifestMissing":True,"ui":label(b,"backup")}
        arm.unlink()
        self.settle_view(b,row)

    def progress(self):
        return json.loads(self.compose("exec","-T","worker",PY,"-B","/worker/worker.py","status"))

    def disconnect(self,offline):
        a,c=("api.sock","detached.sock") if offline else ("detached.sock","api.sock")
        self.compose("exec","-T","destination",PY,"-Bc","from pathlib import Path;p=Path('/writer');(p/"+repr(a)+").rename(p/"+repr(c)+")")

    def sets(self):
        self.evidence.update(sourceEvents=self.p.observe(),sourceClock=self.probe("source-clock","samples"),
              archiveClock=self.probe("archive-clock","samples"),progress=self.progress(),writes=self.ledger)
        assert [x["operation"] for x in self.ledger]==[x["operation_id"] for x in self.evidence["sourceEvents"]["events"]]

    def source_hash(self):
        script="""from pathlib import Path
import hashlib,json
base=Path('/original')
def checksum(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for block in iter(lambda:f.read(1024*1024),b''):h.update(block)
 return h.hexdigest()
print(json.dumps({p.relative_to(base).as_posix():checksum(p) for p in base.rglob('*') if p.is_file()}))"""
        return json.loads(dr.run("docker","run","--pull=never","--rm","--network","none","--read-only",
            "-v",self.p.project+"_vault:/original:ro",dr.IMAGE,PY,"-Bc",script))

    def pin_recovery(self):
        rawsign=bytes.fromhex(self.compose("exec","-T","reader",PY,"-Bc","print(open('/role/trust.pub','rb').read().hex())"))
        self.pinned_archive=sha(rawsign)
        self.pinned_base=self.probe("archive-clock","samples")[0]["baseline"]
        signer=dr.ed25519.Ed25519PrivateKey.generate()
        (self.identity/"signer").write_bytes(signer.private_bytes(dr.ser.Encoding.Raw,dr.ser.PrivateFormat.Raw,dr.ser.NoEncryption()))
        verifykey=b64(signer.public_key().public_bytes(dr.ser.Encoding.Raw,dr.ser.PublicFormat.Raw))
        dr.package.install(self.static if self.web else self.client,dict(format=self.format,authority=self.authority,
            **self.scope,archivePublic=b64(rawsign),verifierPublic=verifykey,ownerSpki=self.spki,cut=0,baseline=self.pinned_base))
        (self.identity/"scope.json").write_bytes(wire({**self.scope,"ownerSpki":self.spki,"origin":self.client_origin}))
        self.evidence["pinsBeforeWrites"]={"archiveSigner":self.pinned_archive,"baseline":self.pinned_base,
                "verifierSigner":sha(verifykey.encode()),"ownerSpki":sha(self.spki.encode()),"time":ev.utc()}

    def isolate_and_read(self,mode):
        self.sets()
        self.compose("rm","-s","-f","worker","source-clock")
        self.p.command("down")
        assert not self.p.command("ps","-a","-q")
        volume=self.p.project+"_vault"
        assert not dr.run("docker","ps","-q","--filter","volume="+volume)
        before=self.source_hash()
        archive=json.loads(self.compose("exec","-T","reader",PY,"-B","reader.py","--export","/exports/fixed"))
        folder=self.export_parent/"fixed"
        self.evidence["archive"]=archive
        rawsign=(folder/"signer.pub").read_bytes()
        # Compare the portable public key and anchor with the original independently
        # captured read-role pins before authorizing the disaster page.
        assert sha(rawsign)==self.pinned_archive and archive["baselines"]["0"]["sha256"]==self.pinned_base
        self.set_status("active")
        self.compose("up","-d","verifier",*(["pages"] if self.web else []))
        self.evidence["reads"]=[]
        with Browser(ev.CHROME,self.profile,self.client) as b:
            b.visit(self.client_origin+"/restore.html")
            for r in self.evidence["sourceEvents"]["events"]:
                seq=r["seq"];op=r["operation_id"]
                target=dict(item=r["item_id"],version=r["version"],seq=seq)
                receipt=archive["versions"].get(str(seq))
                if receipt:
                    assert receipt["operation"]==op
                    recovered=b.open_version(folder,target,self.master,self.expected[op])
                    recovered["manifest"]=receipt["sha256"]
                else:
                    assert mode=="before"
                    recovered=b.open_version(folder,target,self.master)
                    assert "missing-increment" in recovered["status"]
                self.evidence["reads"].append({**recovered,"operation":op})
            target={k:self.evidence["reads"][0][k] for k in ("item","version","seq")}
            wrong=b.open_version(folder,target,self.master+"-wrong")
            self.set_status("revoked")
            revoked=b.open_version(folder,target,self.master)
            self.set_status("active")
            wrong_version=b.open_version(folder,{**target,"version":target["version"]+1},self.master)
            assert [x["status"].split("：")[-1] for x in (wrong,revoked,wrong_version)]==["local-unlock","device-revoked","requested-version"]
            # A disposable export with the selected item missing. Leave the signed archive untouched.
            import shutil
            flawed=self.export_parent/"incomplete"
            shutil.copytree(folder,flawed,copy_function=os.link)
            ref=next(r for r in archive["versions"]["1"]["objects"] if r["kind"]=="item")
            (flawed/"objects"/ref["sha256"]).unlink()
            missing=b.open_version(flawed,target,self.master)
            assert missing["status"].endswith("missing-item")
            self.evidence["refusals"]=[wrong,revoked,wrong_version,missing]
            assert all(x["fieldsDelivered"]==0 and not x["attachments"] for x in self.evidence["refusals"])
            urls=b.js("performance.getEntriesByType('resource').map(e=>e.name)")
            assert not any(u.startswith(self.p.origin+"/") for u in urls)
        after=self.source_hash()
        assert before==after and not dr.run("docker","ps","-q","--filter","volume="+volume)
        self.evidence["isolation"]=dict(sourceContainers=0,runningMounts=0,originalRequests=0,before=before,after=after,
               archiveSigner=self.pinned_archive,baseline=self.pinned_base,sourceVolume=volume)

    def execute(self,mode, rounds):
        with self.start() as b:
            checked_browser(self.format,b,self.master,self.p,True)
            self.configure(b)
            self.pin_recovery()
            if mode=="matrix":
                for rep in range(rounds):
                    for mib in (None,0,1,10,25,100):
                        print(self.format,"matrix",rep+1,mib,flush=True)
                        item=str(uuid4())
                        if not self.web:
                            # Renew the normal Portal session between size groups.
                            checked_browser(self.format,b,self.master,self.p)
                            self.prepare_browser(b)
                        for v in (1,2):
                            row=self.save(b,item,v,None if mib is None else mib*1024**2,"normal",v==1)
                            row["matrixRound"]=rep+1
                            self.settle_view(b,row)
                for v in (3,4):
                    self.settle_view(b,self.save(b,item,v,None,"normal"))
                self.competition(b,item,4)
                self.final_material(b)
            else:
                self.fault_writes(b,mode)
        if mode=="after":
            old=self.compose("ps","-q","worker")
            self.compose("up","-d","--no-deps","--force-recreate","worker")
            new=self.compose("ps","-q","worker")
            assert old!=new
            pending=self.progress()
            assert pending["pending"]==3
            self.evidence["unattended"]={"beforeWorker":old,"afterWorker":new,"pendingBeforeReconnect":pending["pending"],
                                        "browserClosed":True,"writesBeforeReconnect":len(self.p.observe()["events"])}
            self.disconnect(False)
            until(lambda:self.progress()["settled"]==4,"autonomous recovery",60)
        self.isolate_and_read(mode)

    def fault_writes(self,b,mode):
        item=str(uuid4())
        arm=self.control/"worker.arm"
        arm.write_bytes(wire({"mode":"before-settlement","seq":1}))
        first=self.save(b,item,1,None,"normal",True)
        until(lambda:(self.control/"worker.hit").is_file(),"settlement held")
        until(lambda:len(self.probe("archive-clock","samples"))>=2,"independent reader saw v1")
        time.sleep(5.1)
        first["heldView"]=label(b,"backup")
        assert "待備份" in first["heldView"]
        self.evidence["lateAckHit"]=json.loads((self.control/"worker.hit").read_bytes())
        arm.unlink()
        self.settle_view(b,first)
        self.disconnect(True)
        for item,v in [(item,2),(item,3),(str(uuid4()),1)]:
            row=self.save(b,item,v,None,"fault",v==1)
            expected="尚無可還原版本" if v==1 else "可還原 v1"
            row["backupUI"]=until(lambda:label(b,"backup") if expected in (label(b,"backup") or "")
                      and "待備份" in label(b,"backup") else None,"pending backup")
        time.sleep(5.15)
        self.evidence["outageCatalog"]=self.probe("archive-clock","inventory")
        assert self.evidence["outageCatalog"]["catalog"]["versions"]==[1]


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("format",choices=("web","extension"))
    parser.add_argument("mode",choices=("matrix","before","after"))
    parser.add_argument("output",type=Path)
    parser.add_argument("--rounds",type=int,default=3,choices=(1,3))
    args=parser.parse_args()
    assert __debug__ and not args.output.exists()
    assert "rancher" in dr.run("docker","info","--format","{{.OperatingSystem}}").lower()
    assert dr.run("docker","image","inspect",dr.IMAGE,"--format","{{.Id}}")==ev.IMAGE_ID
    inputs=fingerprints()
    with tempfile.TemporaryDirectory(prefix=".kg-int2-",dir=ROOT) as folder, ExitStack() as stack:
        t=Trial(Path(folder),args.format,stack)
        t.evidence.update(mode=args.mode,startedUtc=ev.utc(),sourcesSha256LF=inputs,
                          composeSha256=sha(t.compose_file.read_bytes()),rancherOS=dr.run("docker","info","--format","{{.OperatingSystem}} {{.ServerVersion}}"))
        try:
            t.execute(args.mode,args.rounds)
            assert fingerprints()==inputs,"inputs changed during rehearsal"
        except Exception as exc:
            t.evidence.update(incomplete=True,errorType=type(exc).__name__,completedWrites=t.ledger)
            for role,key in (("source-clock","sourceClock"),("archive-clock","archiveClock")):
                if key not in t.evidence and t.compose("ps","-q",role):
                    t.evidence[key]=t.probe(role,"samples")
            args.output.parent.mkdir(parents=True,exist_ok=True)
            partial=args.output.with_suffix(".partial-"+secrets.token_hex(3)+".json")
            with partial.open("x",encoding="utf-8") as f:
                json.dump(t.evidence,f,indent=2,ensure_ascii=False)
            raise
        t.evidence["completedUtc"]=ev.utc()
    assert not dr.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+t.project)
    t.evidence["cleaned"]=True
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open("x",encoding="utf-8") as f:
        json.dump(t.evidence,f,ensure_ascii=False,indent=2)
    print(args.output)

if __name__=="__main__":
    main()
