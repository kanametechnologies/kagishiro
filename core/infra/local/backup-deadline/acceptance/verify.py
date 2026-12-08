"""Join normal Gateway writes to independent source and destination timing and client-side recovery."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from uuid import uuid4

HERE=Path(__file__).resolve().parent
APP=HERE.parent
LOCAL=APP.parent
ROOT=LOCAL.parents[2]
for path in (APP,LOCAL/"persistent-stack",LOCAL/"persistent-restore",LOCAL/"backup-destination",
             LOCAL/"backup-attachments",ROOT/"tools/backup-timing"):
    sys.path.insert(0,str(path))
from cryptography.hazmat.primitives import serialization
from api import wire, sha
from attachment_format import derive, attachment_aad, encrypt_file
from client import Client,FIELDS,profile_file,packet,decode,encode
from judge import evaluate
from ops import Backup, DOCKER, IMAGE_ID
from stack import Stack

PY="/usr/bin/python3"


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def command(args):
    p=subprocess.run(args,capture_output=True,text=True,encoding="utf8",timeout=150)
    if p.returncode:
        raise RuntimeError(p.stderr[-900:])
    return p.stdout.strip()


def until(fn,description,timeout=45):
    start=time.monotonic()
    while time.monotonic()-start<timeout:
        value=fn()
        if value:
            return value
        time.sleep(.2)
    raise RuntimeError("timeout: "+description)


def public_fields(fields):
    return {k:sha(v.encode()) for k,v in fields.items()}


def fingerprints():
    files=[HERE/"verify.py",HERE/"compose.yaml",APP/"monitor.py",APP/"ops.py",APP/"compose.yaml",
           LOCAL/"persistent-stack/SHA256SUMS",LOCAL/"persistent-backup/install.py",LOCAL/"persistent-backup/compose.yaml",
           LOCAL/"backup-worker/worker.py",LOCAL/"backup-destination/reader.py",LOCAL/"backup-destination/store.py",
           LOCAL/"persistent-restore/native_reader.py",LOCAL/"persistent-restore/native-read.mjs",
           ROOT/"tools/backup-integration/probe.py",ROOT/"tools/backup-timing/judge.py"]
    return {p.relative_to(ROOT).as_posix():sha(p.read_bytes().replace(b"\r\n",b"\n")) for p in files}


class Round:
    def __init__(self,folder,mode,cleanup):
        self.folder=folder
        self.mode=mode
        self.cleanup=cleanup
        self.project="kg-sp0604-"+mode+"-"+secrets.token_hex(4)
        self.item=str(uuid4())
        self.secret=secrets.token_urlsafe(28)
        self.file=folder/"owner.enc"
        self.rows=[]
        self.study={"mode":mode,"startedUTC":utc(),"sourceProject":self.project,"item":self.item}

    def prepare(self, *, retain=False):
        d=DOCKER
        engine=command(d+["info","--format","{{.OperatingSystem}} {{.ServerVersion}}"])
        assert "Rancher Desktop" in engine and command(d+["image","inspect",IMAGE_ID,"--format","{{.Id}}"])==IMAGE_ID
        assert not command(d+["ps","-aq","--filter","label=com.docker.compose.project="+self.project])
        assert all(not n.startswith(self.project) for n in command(d+["volume","ls","-q"]).splitlines())
        self.study.update(engine=engine,compose=command(d+["compose","version","--short"]),image=IMAGE_ID)
        self.study["sourcesSha256LF"]=fingerprints()
        with socket.socket() as s:
            s.bind(("127.0.0.1",0))
            port=s.getsockname()[1]
        dst=self.folder/"install"
        initial=json.loads(command([sys.executable,"-B",str(LOCAL/"persistent-stack/stack.py"),"install",str(dst),
                                    "--project",self.project,"--port",str(port)]))
        self.c=json.loads((dst/"deployment.json").read_bytes())
        self.stack=Stack(self.c)
        if not retain:
            self.cleanup.callback(self.stack.compose,"down","-v")
        self.profile,self.raw=profile_file(self.file,self.secret,self.c,True)
        self.owner=Client(self.c,self.profile,self.raw,self.c["caPem"])
        self.owner.enroll(self.stack.admin("codes"))
        cfg=dict(project=self.project+"-backup",sourceVolume=initial["volume"],archiveVolume=self.project+"-archive",
                 sourceId=initial["source"],vaultId=initial["vault"],database=initial["database"],
                 baselineSeconds=3600,retentionSeconds=86400)
        self.study.update(deployment=initial["deployment"],scope={"source":cfg["sourceId"],"vault":cfg["vaultId"]},
                          sourceVolume=cfg["sourceVolume"],archiveVolume=cfg["archiveVolume"])
        config=self.folder/"backup.json"
        config.write_bytes(wire(cfg))
        self.backup=Backup(config)
        self.backup.compose+=["-f",str(HERE/"compose.yaml")]
        self.stage=self.folder/"stage"
        self.stage.mkdir()
        self.backup.env["STAGE_DIR"]=str(self.stage)
        self.export_dir=self.folder/"exports"
        self.export_dir.mkdir()
        self.backup.env["EXPORT_DIR"]=str(self.export_dir)
        if not retain:
            self.cleanup.callback(self.backup.run,"down","-v")
        self.backup.run("run","--rm","--no-deps","-T","selection")
        self.backup.run("up","-d","--wait","destination","reader","worker","snapshot","source-clock")
        self.cc=self.backup.run
        until(lambda:self.py("reader","from api import request;print(request('GET','/baselines/0')[0])")=="200","baseline zero")
        self.cc("up","-d","--no-deps","archive-clock")
        for role in ("source-clock","archive-clock"):
            until(lambda:self.py(role,"from pathlib import Path;print(int(Path('/tmp/samples.jsonl').exists()))")=="1","clock readiness")
        self.public=self.py("reader","import base64;print(base64.b64encode(open('/role/trust.pub','rb').read()).decode())")
        self.baseline=self.samples("archive-clock")[0]["baseline"]
        self.study["pinsBeforeWrites"]={"signerSha256":sha(base64.b64decode(self.public)),"baseline":self.baseline,"at":utc()}
        reg=next(x["mounts"]["/registry"] for x in initial["topology"] if x["role"]=="backend")
        inspect="""import sqlite3,json
db=sqlite3.connect('file:/registry/devices.sqlite?mode=ro',uri=True)
print(json.dumps(dict(revision=db.execute('SELECT coalesce(max(seq),0) FROM events').fetchone()[0],
                      active=db.execute("SELECT count(*) FROM devices WHERE state='active'").fetchone()[0])))
"""
        directory=json.loads(command(d+["run","--rm","--pull=never","--network","none","--read-only","-v",
            reg+":/registry:ro",IMAGE_ID,PY,"-Bc",inspect]))
        assert directory["active"]==1
        self.study["directory"]={**directory,"liveVolume":reg,"observedUTC":utc()}
        from native_reader import LocalVerifier
        der=self.owner.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        self.verifier=LocalVerifier(self.folder/"verifier",self.project+"-verifier",reg,
                    base64.b64encode(der).decode(),cfg["sourceId"],cfg["vaultId"],directory["revision"])
        auth=self.cleanup.enter_context(self.verifier)
        self.pins={**self.study["scope"],"cut":0,"baseline":self.baseline,"archivePublic":self.public,**auth}
        self.study["pinsBeforeWrites"]["verifierSha256"]=sha(base64.b64decode(auth["verifierPublic"]))

    def py(self,role,script):
        return self.backup.run("exec","-T",role,PY,"-Bc",script)

    def samples(self,role):
        return json.loads(self.backup.run("exec","-T",role,PY,"-B","/probe/probe.py","samples"))

    def archive(self,name):
        manifest=json.loads(self.cc("run","--rm","--no-deps","-T","exporter",PY,"-B","/destination/reader.py","--export","/exports/"+name))
        return manifest,self.export_dir/name

    def restore(self,destination,row):
        from native_reader import read_version
        target={"item":row.get("item",self.item),"version":row["version"],"seq":row.get("seq",row["version"])}
        start=time.monotonic_ns()
        r=read_version(destination,self.pins,target,self.c,self.file,self.secret)
        expected=row["expected"]
        assert (r["item"],r["seq"],r["version"])==(target["item"],target["seq"],target["version"])
        assert r["fieldHashes"]==expected["fields"] and r["attachments"]==expected["attachments"],r.keys()
        return {"item":r["item"],"seq":r["seq"],"version":r["version"],"manifest":r["manifest"],"fieldHashes":r["fieldHashes"],
                "attachments":r["attachments"],"authority":r["authority"],"elapsedNs":time.monotonic_ns()-start}

    def intent(self,version,mib):
        fields={k:secrets.token_hex(18) for k in FIELDS}
        head=self.profile["header"]
        sealed=encode(packet(head,"record",self.item,version,self.raw,decode(head[-1]),encode(["login",*[fields[k] for k in FIELDS]])))
        op=str(uuid4())
        body=dict(operationId=op,expectedVersion=version-1 or None,ciphertext=base64.b64encode(sealed).decode())
        attachments=[]
        preupload=None
        if mib is not None:
            plain=secrets.token_bytes(mib*1024**2)
            path=self.stage/"cipher.bin"
            aad=attachment_aad(self.study["scope"]["source"],self.c["vault"],self.item,version,"file")
            with path.open("xb") as ciphertext:
                size,digest=encrypt_file(io.BytesIO(plain),ciphertext,derive(self.raw),aad)
            ref=dict(kind="attachment",name="file",revision=version,size=size,sha256=digest)
            preupload=json.loads(self.cc("run","--rm","--no-deps","-T","selection",PY,"-B","/probe/probe.py","stage",
                    body=json.dumps(dict(op=op,item=self.item,version=version,ref=ref))))
            path.unlink()
            attachments.append(dict(name="file",length=len(plain),sha256=sha(plain)))
        row=dict(item=self.item,version=version,operation=op,cipherSha256=sha(sealed),preupload=preupload,
                 expected=dict(fields=public_fields(fields),attachments=attachments))
        return body,row

    def login(self):
        client=Client(self.c,self.profile,self.raw,self.c["caPem"])
        client.login(self.stack.admin("codes"))
        return client

    def commit(self,version,size=None,replay=False):
        body,row=self.intent(version,size)
        cli=self.login()
        status,receipt=cli.item("PUT",self.item,body=body)
        assert status==200 and receipt==dict(id=self.item,version=version,operationId=row["operation"],ciphertextSha256=row["cipherSha256"]),receipt
        row["receipt"]=receipt
        if replay:
            code,again=cli.item("PUT",self.item,body=body)
            assert code==200 and again==receipt
            self.study["replay"]={"http":code,"receipt":again}
        observed=cli.read(self.item)
        row["primaryRead"]=dict(version=observed["version"],fields=public_fields(observed["fields"]))
        assert observed["version"]==version and row["primaryRead"]["fields"]==row["expected"]["fields"]
        self.rows.append(row)

    def race(self):
        inputs=[self.intent(4,None) for _ in range(2)]
        clients=[self.login(),self.login()]
        start=threading.Barrier(2)
        def submit(i):
            start.wait(timeout=5)
            return clients[i].item("PUT",self.item,body=inputs[i][0])
        with ThreadPoolExecutor(2) as pool:
            replies=list(pool.map(submit,[0,1]))
        assert sorted(r[0] for r in replies)==[200,409],replies
        for i,(status,receipt) in enumerate(replies):
            row=inputs[i][1]
            if status==409:
                self.study["conflict"]=dict(operation=row["operation"],expectedVersion=3,http=status,reply=receipt)
                continue
            assert receipt==dict(id=self.item,version=4,operationId=row["operation"],ciphertextSha256=row["cipherSha256"])
            row["receipt"]=receipt
            read=clients[i].read(self.item)
            row["primaryRead"]=dict(version=read["version"],fields=public_fields(read["fields"]))
            assert row["primaryRead"]==dict(version=4,fields=row["expected"]["fields"])
            self.rows.append(row)

    def suspend(self,offline):
        a,b=("api.sock","test-disconnected.sock") if offline else ("test-disconnected.sock","api.sock")
        self.py("destination",f"from pathlib import Path; p=Path('/writer'); (p/{a!r}).rename(p/{b!r})")

    def first_version(self,size):
        self.commit(1,size)
        from install import run_install
        first=run_install(self.backup.path,35,"install")
        assert first["ready"] and first["cut"]==1 and first["signerSha256"]==self.study["pinsBeforeWrites"]["signerSha256"]
        self.study["installationReadback"]=first
        self.backup.verify_binding()
        self.cc("up","-d","--no-deps","monitor")
        until(lambda:self.py("monitor","from pathlib import Path; print(int(Path('/monitor/status.sqlite').exists()))")=="1","monitor started")

    def verify_status_binding(self):
        archive_service=self.cc("ps","-q","destination")
        command(DOCKER+["pause",archive_service])
        try:
            status=self.backup.status()
            logs=self.backup.alerts()
            assert status["pending"]==2 and all(r["operation"] in logs for r in self.rows[1:])
            checks=[]
            cfg_path=self.folder/"alternate.json"
            pin_path=cfg_path.with_name(cfg_path.name+".binding.json")
            source_pin=self.backup.binding()
            for name in ("sourceId","vaultId","sourceVolume","archiveVolume"):
                altered={**self.backup.c,name:self.backup.c[name]+"-wrong"}
                cfg_path.write_bytes(wire(altered))
                for matching_file in (False,True):
                    pin=json.loads(wire(source_pin))
                    if matching_file:
                        pin["binding"][name]=altered[name]
                    pin_path.write_bytes(wire(pin))
                    invalid=Backup(cfg_path)
                    for operation in ("status","alerts"):
                        try:
                            getattr(invalid,operation)()
                        except ValueError as error:
                            expected=("running monitor scope or mounts differ from backup configuration" if matching_file
                                      else "installed backup binding mismatch")
                            assert str(error)==expected
                            checks.append(dict(changed=name,matchingLocalBinding=matching_file,operation=operation,
                                               rejected=str(error),delivered=False))
                        else:
                            raise AssertionError("cross-scope status or logs returned")
            self.study["scopeRegression"]=dict(destinationPaused=archive_service,correctStatus=status,
                correctLogOperations=[r["operation"] for r in self.rows[1:]],wrongInputs=checks,at=utc())
        finally:
            command(DOCKER+["unpause",archive_service])

    def outage(self,check_scope):
        inventory,archive=self.archive("before")
        self.study["preOutageRead"]=self.restore(archive,self.rows[0])
        assert list(inventory["versions"])==["1"]
        self.suspend(True)
        disconnected=time.monotonic()
        time.sleep(5.2)
        self.study["writeCutBeforeV2Seconds"]=round(time.monotonic()-disconnected,3)
        self.commit(2)
        self.study["afterV2Status"]=until(lambda:(r if (r:=self.backup.status())["pending"]==1 and
                                r["items"][self.item]["lastVerified"]==1 else None),"pending v2 visible")
        self.commit(3)
        alerts=until(lambda:(r if (r:=self.backup.status())["pending"]==2 and len(r["alerts"])==2 else None),
                     "two pending warnings")
        assert alerts["items"][self.item]==dict(primary=3,lastVerified=1,observed=True,state="已儲存／待備份")
        self.study["outageStatus"]=alerts
        self.study["outageCatalog"]=json.loads(self.cc("exec","-T","archive-clock",PY,"-B","/probe/probe.py","inventory"))
        assert self.study["outageCatalog"]["catalog"]["versions"]==[1]
        catalog,copy=self.archive("outage")
        assert list(catalog["versions"])==["1"] and not any((copy/"versions"/f"{v}.json").exists() for v in (2,3))
        self.study["whileDisconnectedRead"]=self.restore(copy,self.rows[0])
        from native_reader import read_version
        refused={}
        for v in (2,3):
            try:
                read_version(copy,self.pins,{"item":self.item,"version":v,"seq":v},self.c,self.file,self.secret)
            except ValueError as error:
                if str(error)!="missing-increment":
                    raise
                refused[str(v)]=str(error)
            else:
                raise AssertionError("unpublished version was readable")
        self.study["whileDisconnectedMissingVersions"]=refused
        self.study["duringOutageSeconds"]=round(time.monotonic()-disconnected,3)
        self.study["monitorLog"]=[json.loads(line) for line in self.backup.alerts().splitlines()
                                  if "backup-unconfirmed-over-5s" in line]
        assert {v["operation"] for v in self.study["monitorLog"]}=={r["operation"] for r in self.rows[1:]}
        if check_scope:
            self.verify_status_binding()
        self.stack.compose("stop","-t","1","gateway","backend")
        assert not self.stack.compose("ps","-q","gateway") and not self.stack.compose("ps","-q","backend")
        before=self.cc("ps","-q","worker")
        self.cc("up","-d","--no-deps","--force-recreate","worker")
        after=self.cc("ps","-q","worker")
        assert before and after and before!=after
        waiting=self.backup.status()
        assert waiting["pending"]==2
        self.study["recovery"]=dict(writerClosed=True,beforeWorker=before,afterWorker=after,pendingBeforeReconnect=2,
                                    reconnectedUTC=utc())
        self.suspend(False)

    def finish(self):
        n=len(self.rows)
        until(lambda:len(self.samples("archive-clock"))==n+1,"archive saw every version",110)
        self.study["finalStatus"]=until(lambda:(r if (r:=self.backup.status())["pending"]==0 and
                            r["items"][self.item]["lastVerified"]==n else None),"autonomous verified convergence")
        src=self.samples("source-clock")
        dest=self.samples("archive-clock")
        self.study.update(sourceClock=src,archiveClock=dest,writes=self.rows)
        jobs=json.loads(self.cc("exec","-T","worker",PY,"-B","/worker/worker.py","status"))
        self.study["deliveries"]=[{k:j[k] for k in ("seq","op","item","version","receipt_sha","item_sha","tries","settled_ns")} for j in jobs["jobs"]]
        assert jobs["pending"]==0 and jobs["settled"]==n
        self.cc("stop","-t","1","monitor","source-clock","archive-clock","worker","snapshot")
        self.stack.compose("stop","-t","1")
        original=self.c["volume"]
        assert not command(DOCKER+["ps","-q","--filter","volume="+original])
        self.study["isolation"]={"activeSourceMounts":0,"original":original,"stopped":["source services","source-clock","worker","monitor","snapshot","archive-clock"]}
        self.study["isolation"]["activeReaderVolumes"]={}
        for role in ("reader","destination"):
            cid=self.cc("ps","-q",role)
            inspect=json.loads(command(DOCKER+["inspect",cid]))[0]
            self.study["isolation"]["activeReaderVolumes"][role]=[
                dict(name=m["Name"],target=m["Destination"],readOnly=not m["RW"])
                for m in inspect["Mounts"] if m["Type"]=="volume"]
        inv,directory=self.archive("isolated")
        assert inv["signer"]==self.study["pinsBeforeWrites"]["signerSha256"] and len(inv["versions"])==n
        self.study["readerInventory"]=inv
        self.study["isolatedReads"]=[self.restore(directory,row) for row in self.rows]
        self.study["timing"]=assess(self.study)
        self.study["sourceChangesDuringRun"]=[p for p,digest in fingerprints().items() if self.study["sourcesSha256LF"][p]!=digest]
        self.study["endedUTC"]=utc()
        return self.study


def assess(study):
    source=study["sourceClock"]
    dest=study["archiveClock"]
    boot=source[0]["boot"]
    assert dest[0]["boot"]==boot and dest[0]["baseline"]==study["pinsBeforeWrites"]["baseline"]
    clock="linux-monotonic-"+boot
    scope=study["scope"]
    target=study["archiveVolume"]
    run=dict(schema="kagishiro/backup-timing/1",runId=study["sourceProject"],referenceClock=clock,target=target,
             clocks={clock:dict(referenceClock=clock,referenceMinusLocalNs=0,maxErrorNs=1,
                                calibrationId=boot,sampleIntervalNs=25_000_000)},
             durableLedger=[],destinationObservations=[],isolatedRestores=[],attempts=[])
    def interval(name,times):
        return dict(id=name,clock=clock,loNs=times[0],hiNs=times[1])
    def key(row):
        return [scope["source"],scope["vault"],row.get("item",study["item"]),row["version"],row["operation"]]
    prefix=["baseline/"+dest[0]["baseline"]]
    for row,s,a,j,r in zip(study["writes"],source[1:],dest[1:],study["deliveries"],study["isolatedReads"],strict=True):
        v=row["version"]
        item=row.get("item",study["item"])
        seq=row.get("seq",v)
        op=row["operation"]
        m=a["body"]
        assert (seq,op,item,row["cipherSha256"])==(s["seq"],s["operation"],s["item"],s["sha256"])
        assert seq==a["seq"]==m["seq"]==j["seq"]==r["seq"]
        assert v==s["version"]==m["version"]==j["version"]==r["version"]
        assert (m["source"],m["vault"],m["item"],m["operation"])==(scope["source"],scope["vault"],item,op)
        assert op==j["op"] and j["item"]==item and j["item_sha"]==row["cipherSha256"]
        assert a["manifest"]==sha(wire(m))==j["receipt_sha"]==r["manifest"]==study["readerInventory"]["versions"][str(seq)]["sha256"]
        objects={o["kind"]:o for o in m["objects"]}
        assert set(objects)==({"item","keywrap","attachment"} if row["expected"]["attachments"] else {"item","keywrap"})
        assert objects["item"]["sha256"]==row["cipherSha256"] and objects["item"]["revision"]==v
        if row["expected"]["attachments"]:
            att=objects["attachment"]
            assert att["size"]==row["expected"]["attachments"][0]["length"]+28 and att["revision"]==v
        material="version/"+str(seq)
        prefix.append(material)
        required=prefix+[o["kind"]+"/"+o["sha256"] for o in objects.values()]
        k=key(row)
        group=row.get("group","fault" if study["mode"]=="fault" and v>1 else "normal")
        run["durableLedger"].append(dict(key=k,group=group,requiredMaterials=required,expectedContentSha256=sha(wire(row["expected"])),
              durableCommit=dict(**interval("commit-"+op,s["bounds"]),basis="commit-bracket")))
        bounds=list(a["bounds"])
        observation=dict(key=k,target=target,independentReader=True)
        if group=="fault":
            catalog=study["outageCatalog"]
            assert catalog["boot"]==boot and seq not in catalog["catalog"]["versions"]
            observation["missing"]=dict(material=material,observed=interval("absent-"+op,[catalog["start"],catalog["end"]]))
            bounds[0]=max(bounds[0],catalog["start"])
        observation["complete"]=dict(manifest=a["manifest"],materials=required,basis="last-missing-to-first-complete",
                                       observed=interval("archive-"+op,bounds))
        run["destinationObservations"].append(observation)
        actual=dict(fields=r["fieldHashes"],attachments=r["attachments"])
        run["isolatedRestores"].append(dict(key=k,actualKey=[m["source"],m["vault"],m["item"],m["version"],m["operation"]],
            target=target,id="native-reader-"+op,isolationId=study["sourceProject"]+"-offline",result="read",isolated=True,
            manifest=r["manifest"],contentSha256=sha(wire(actual)),elapsedNs=r["elapsedNs"]))
    if "replay" in study:
        redo=study["replay"]["receipt"]
        run["attempts"].append(dict(key=key(dict(version=redo["version"],operation=redo["operationId"])),outcome="replay"))
    if "conflict" in study:
        run["attempts"].append(dict(key=key(dict(version=4,operation=study["conflict"]["operation"])),outcome="conflict"))
    verdict=evaluate(run)
    assert not verdict["inventoryDiagnostics"] and all(r["fixedVersionRestored"] for r in verdict["rows"])
    return dict(input=run,verdict=verdict)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=["normal","fault"])
    parser.add_argument("output",type=Path)
    parser.add_argument("--check-status-binding",action="store_true",help="exercise status and logs with a paused destination during a fault run")
    args=parser.parse_args()
    if not __debug__ or args.output.exists() or (args.check_status_binding and args.mode!="fault"):
        raise ValueError("require assertions and a fresh output path")
    args.output.parent.mkdir(parents=True,exist_ok=True)
    temp=ROOT/".trial"/"sp06-04"
    temp.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=temp,prefix=args.mode+"-") as folder, ExitStack() as cleanup:
        trial=Round(Path(folder),args.mode,cleanup)
        print("Preparing",trial.project,flush=True)
        trial.prepare()
        trial.first_version(10 if args.mode=="normal" else None)
        if args.mode=="normal":
            trial.commit(2,25,replay=True)
            trial.commit(3,100)
            trial.race()
        else:
            trial.outage(args.check_status_binding)
        report=trial.finish()
    assert not command(DOCKER+["volume","ls","-q","--filter","label=com.docker.compose.project="+trial.project])
    assert not command(DOCKER+["volume","ls","-q","--filter","label=com.docker.compose.project="+trial.project+"-backup"])
    report["cleaned"]=True
    with args.output.open("x",encoding="utf8") as out:
        json.dump(report,out,indent=2,ensure_ascii=False)
        out.write("\n")
    print(json.dumps(report["timing"]["verdict"]["groups"]),flush=True)


if __name__=="__main__":
    main()
