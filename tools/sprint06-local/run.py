"""Independent integration run, on one retained local Rancher deployment."""
import argparse
import base64
from contextlib import ExitStack
import getpass
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
from uuid import uuid4

from bundle import ROOT, verify as verify_kit
from owner import dpapi

LOCAL=ROOT/"core/infra/local"
sys.path[:0]=[str(LOCAL/"backup-deadline/acceptance"),str(LOCAL/"volume-restore")]
from verify import Round, assess, until, public_fields, command, utc, sha, PY, DOCKER, IMAGE_ID
from client import Client, FIELDS, profile_file, password_key, encode, b64
from install import run_install
from native_reader import LocalVerifier, read_version
from ops import Backup
from recover import Recovery
from stack import Stack
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

spec=importlib.util.spec_from_file_location("recovery_cases",LOCAL/"volume-restore/acceptance.py")
cases=importlib.util.module_from_spec(spec)
spec.loader.exec_module(cases)


def save(path, value):
    tmp=path.with_suffix(".tmp")
    tmp.write_text(json.dumps(value,ensure_ascii=False,indent=2)+"\n",encoding="utf8")
    tmp.replace(path)


def load(path):
    return json.loads(path.read_bytes())


def terminal(t, op, item, version=None, fields=None):
    args=[sys.executable,"-B",str(LOCAL/"persistent-stack/client.py"),op,str(t.folder/"install"),
          str(t.file),"--item",item,"--input-json"]
    if version:
        args.extend(["--previous",str(version)])
    body={"codes":t.stack.admin("codes"),"master":t.secret,"fields":fields}
    child=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,encoding="utf8")
    out,err=child.communicate(json.dumps(body),timeout=35)
    if child.returncode:
        raise RuntimeError(f"client {op} failed (exit {child.returncode}): "+err[-250:])
    return json.loads(out),{"pid":child.pid,"exit":child.returncode,"finished":utc()}


class Integration(Round):
    def commit(self,version,size=None,replay=False):
        # The two terminal lifecycle writes and all outage writes use actual short-lived CLI processes.
        if size is None:
            fields={k:secrets.token_hex(14) for k in FIELDS}
            receipt,writer=terminal(self,"put",self.item,version-1,fields)
            read,reader=terminal(self,"get",self.item)
            expected=public_fields(fields)
            assert receipt["id"]==read["id"]==self.item and receipt["version"]==read["version"]==version
            assert read["fieldsSha256"]==expected and read["ciphertextSha256"]==receipt["ciphertextSha256"]
            self.rows.append(dict(item=self.item,version=version,operation=receipt["operationId"],
                cipherSha256=receipt["ciphertextSha256"],expected=dict(fields=expected,attachments=[]),receipt=receipt,
                primaryRead=dict(version=version,fields=expected),preupload=None,writer=writer,reader=reader))
        else:
            super().commit(version,size,replay)
        self.rows[-1]["seq"]=len(self.rows)
        self.rows[-1]["sizeMiB"]=size

    def confirmed(self):
        n=len(self.rows)
        until(lambda:len(self.samples("archive-clock"))==n+1,"complete independent publication",120)
        return until(lambda:(r if (r:=self.backup.status())["pending"]==0 and
                        r["items"][self.item]["lastVerified"]==self.rows[-1]["version"] else None),"backup confirmed",120)

    def prepare_secondary(self):
        self.bfile=self.folder/"secondary.enc"
        secondary,_=profile_file(self.bfile,self.secret,self.c,True)
        # Synthetic previously paired B has its own signing key and the very same Vault material.
        profile={**self.profile,"pem":secondary["pem"]}
        salt,iv=os.urandom(16),os.urandom(12)
        sealed=AESGCM(password_key(self.secret,salt)).encrypt(iv,encode(profile),
                          encode(["sp06-local-test-profile-v1",self.c["installation"]]))
        save(self.bfile,dict(salt=b64(salt),nonce=b64(iv),wrapped=b64(sealed)))
        self.other=Client(self.c,*profile_file(self.bfile,self.secret,self.c,False),self.c["caPem"])
        cases.seed_paired_device(self.stack,self.other,self.item)
        der=self.other.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        self.bauthority=LocalVerifier(self.folder,self.project+"-second",self.study["directory"]["liveVolume"],
            base64.b64encode(der).decode(),self.c["identity"]["source"],self.c["vault"],0,900)
        self.bpins={**self.pins,**self.cleanup.enter_context(self.bauthority)}
        inv,portable=self.archive("before-revoke")
        target={k:self.rows[1][k] for k in ("item","version","seq")}
        read=read_version(portable,self.bpins,target,self.c,self.bfile,self.secret)
        assert read["fieldHashes"]==self.rows[1]["expected"]["fields"] and read["manifest"]==inv["versions"]["2"]["sha256"]
        self.owner.login(self.stack.admin("codes"))
        receipt=cases.revoke_device(self.stack,self.owner,self.other)
        active,revoked=self.verifier.refresh(),self.bauthority.refresh()
        assert (active["status"],revoked["status"])==("active","revoked") and active["revision"]==revoked["revision"]
        return dict(positiveBeforeRevocation=read,receipt=receipt,liveOwner=active,liveSecondary=revoked)

    def normal(self):
        self.first_version(None)
        self.commit(2)
        before=self.stack.status()
        # Process that installs/recreates the stack exits. The next read starts a new CLI with the original encrypted profile.
        after=json.loads(command([sys.executable,"-B",str(LOCAL/"persistent-stack/stack.py"),"recreate",str(self.folder/"install")]))
        for key in ("vault","deployment","volume","source","caSha256","installation"):
            assert before[key]==after[key]
        old={s["role"]:s for s in before["topology"]}
        for s in after["topology"]:
            assert old[s["role"]]["container"]!=s["container"] and old[s["role"]]["mounts"]==s["mounts"] and s["health"]=="healthy"
        observed,process=terminal(self,"get",self.item)
        assert observed["id"]==self.item and observed["version"]==2 and observed["fieldsSha256"]==self.rows[1]["expected"]["fields"]
        self.e["AC01"]=dict(firstBackup=self.study["installationReadback"],before=before,after=after,
                            item=self.item,device=self.owner.device,terminalRead=observed,readProcess=process,
                            writeProcesses=[r["writer"] for r in self.rows])
        self.e["secondDevice"]=self.prepare_secondary()
        for size in (0,1,10,25,100):
            self.item=str(uuid4())
            for version in (1,2):
                self.commit(version,size)
                ready=self.rows[-1]["preupload"]
                assert ready["bytes"]==size*1024**2+28 and ready["readyNs"]>=ready["startNs"]
                # Record independent publication for each completed user action.
                self.confirmed()
            if size==1:
                self.continued=dict(self.rows[-1])
        assert len(self.rows)==12
        # Stage identity/trust while the original source is healthy. Recovery will select the later signed cut.
        self.recovery=Recovery(self.folder/"install",self.backup.path,self.owner.device,15,self.project+"_restored")
        self.e["recoveryPreparedBeforeOutage"]=self.recovery.worker("prepare")

    def fault(self):
        self.item=str(uuid4())
        self.commit(1)
        ready=self.confirmed()
        self.suspend(True)
        try:
            for version in (2,3):
                self.commit(version)
                self.rows[-1]["group"]="fault"
            expected_ops={r["operation"] for r in self.rows[-2:]}
            status=until(lambda:(r if (r:=self.backup.status())["pending"]==2 and
                        expected_ops=={e["operation"] for e in r["alerts"]} else None),"both overdue alerts")
            assert status["items"][self.item]["lastVerified"]==1 and status["items"][self.item]["primary"]==3
            logs=[json.loads(line) for line in self.backup.alerts().splitlines() if "backup-unconfirmed-over-5s" in line]
            assert expected_ops.issubset({line["operation"] for line in logs})
            catalog=json.loads(self.cc("exec","-T","archive-clock",PY,"-B","/probe/probe.py","inventory"))
            assert catalog["catalog"]["versions"]==list(range(1,14))
            self.study["outageCatalog"]=catalog
            self.stack.compose("stop","-t","1","gateway","backend")
            assert not self.stack.compose("ps","-q","gateway") and not self.stack.compose("ps","-q","backend")
            old=self.cc("ps","-q","worker")
            self.cc("up","-d","--no-deps","--force-recreate","worker")
            new=self.cc("ps","-q","worker")
            assert old and new and old!=new and self.backup.status()["pending"]==2
        finally:
            self.suspend(False)
        restored=self.confirmed()
        self.e["AC03"]=dict(item=self.item,v1Confirmed=ready,whileDisconnected=status,alerts=logs,
            lastCatalog=catalog,beforeWorker=old,afterWorker=new,pendingAfterReconnect=restored,
            faultWriteProcesses=[r["writer"] for r in self.rows[-2:]])

    def isolate_and_measure(self):
        cut=len(self.rows)
        checkpoint=run_install(self.backup.path,90,"install")
        assert checkpoint["cut"]==cut and checkpoint["signerSha256"]==self.study["pinsBeforeWrites"]["signerSha256"]
        src=self.samples("source-clock")
        dest=self.samples("archive-clock")
        jobs=json.loads(self.cc("exec","-T","worker",PY,"-B","/worker/worker.py","status"))
        assert jobs["settled"]==cut and not jobs["pending"]
        self.cc("stop","-t","1","worker","snapshot","source-clock","archive-clock","monitor")
        self.stack.compose("stop","-t","1")
        assert not command(DOCKER+["ps","-q","--filter","volume="+self.c["volume"]])
        assert not self.cc("ps","-q","worker")
        self.study["isolation"]={"activeSourceMounts":0,"workerStopped":True,"originalLoginStopped":True,
                                 "time":utc(),"registry":self.study["directory"]["liveVolume"]}
        inv,self.portable=self.archive("isolated")
        assert inv["baselines"][str(cut)]["sha256"]==checkpoint["baselineSha256"]
        reads=[self.restore(self.portable,row) for row in self.rows]
        self.study.update(sourceClock=src,archiveClock=dest,writes=self.rows,readerInventory=inv,isolatedReads=reads,
            deliveries=[{k:j[k] for k in ("seq","op","item","version","receipt_sha","item_sha","tries","settled_ns")} for j in jobs["jobs"]])
        self.study["timing"]=assess(self.study)
        verdict=self.study["timing"]["verdict"]
        by_op={r["key"][-1]:r for r in verdict["rows"]}
        matrix=[by_op[row["operation"]] for row in self.rows[:12]]
        counts={s:sum(r["status"]==s for r in matrix) for s in ("pass","fail","insufficient")}
        self.e["AC02"]=dict(counts=counts,slowestUpperNs=max(r["delayBoundsNs"][1] for r in matrix),
                            operations=[r["operation"] for r in self.rows[:12]],matrixRows=matrix)
        for bad,pins,profile,password,expected in [
                ("wrongPassword",self.pins,self.file,self.secret+"!", "local-unlock"),
                ("revokedDevice",self.bpins,self.bfile,self.secret,"device-revoked")]:
            try:
                read_version(self.portable,pins,{k:self.rows[-1][k] for k in ("item","seq","version")},self.c,profile,password)
            except ValueError as err:
                if str(err)!=expected:
                    raise
            else:
                raise AssertionError("unexpected disaster access")
            self.e["AC03"][bad]=dict(reason=expected,fieldsDelivered=0,attachmentsDelivered=0)
        self.stack.up()
        # Restore the original services on their original named volumes before handing off to 03B.
        self.cc("up","-d","--wait","destination","worker","snapshot","monitor")
        again,_=terminal(self,"get",self.item)
        assert again["id"]==self.item and again["version"]==3 and again["fieldsSha256"]==self.rows[-1]["expected"]["fields"]
        self.e["AC03"].update(originalRestored=self.stack.status(),originalRead=again,backupStatus=self.backup.status(),
                             isolatedReads=reads[-3:],faultTiming=[by_op[r["operation"]] for r in self.rows[-3:]])
        self.e["timingStudy"]=self.study

    def replace_volume(self):
        r=self.recovery
        target=self.continued
        self.cc("rm","--stop","--force","source-clock","archive-clock","monitor")
        fence=r.detach()
        origin=self.c["volume"]
        assert not r.docker("ps","-aq","--filter","volume="+origin)
        before=cases.audit_volume(r,origin)
        preview=r.worker("preview",self.portable)
        assert preview["mode"]=="read-write" and preview["recoverableCut"]==preview["trustedSourceHead"]==15
        assert preview["items"][target["item"]]==2
        changed=r.activate(self.portable,preview["confirmSha256"])
        self.c=load(self.folder/"install/deployment.json")
        self.stack=Stack(self.c)
        assert self.c["volume"]==changed["activeVolume"]!=origin
        read,_=terminal(self,"get",target["item"])
        assert read["id"]==target["item"] and read["version"]==2 and read["fieldsSha256"]==target["expected"]["fields"]
        assert read["ciphertextSha256"]==target["cipherSha256"]
        denied=cases.denied_session(self.stack,self.other)
        new_backup=self.folder/"replacement-backup.json"
        r.rebind_backup(new_backup)
        self.item=target["item"]
        self.commit(3)
        last=self.rows[-1]
        checkpoint=run_install(new_backup,90,"install")
        assert checkpoint["cut"]==last["seq"]==16 and checkpoint["signerSha256"]==preview["signerSha256"]
        backup=Backup(new_backup)
        backup.verify_binding()
        # Only the archive and the independent current device directory may serve the final v3 read.
        self.stack.compose("stop","-t","1")
        backup.run("stop","-t","1","worker","snapshot")
        assert not r.docker("ps","-q","--filter","volume="+self.c["volume"])
        exported=self.export_dir/"after-switch"
        inventory=r.exports(exported)
        recovered=self.restore(exported,last)
        prior=self.restore(exported,target)
        assert inventory["versions"]["16"]["sha256"]==recovered["manifest"]
        assert not r.docker("ps","-aq","--filter","volume="+origin) and cases.audit_volume(r,origin)==before
        self.stack.up()
        backup.run("up","-d","--wait","worker","snapshot","monitor")
        retained,_=terminal(self,"get",self.item)
        assert retained["fieldsSha256"]==last["expected"]["fields"]
        status=until(lambda:(s if (s:=backup.status())["pending"]==0 and
                        s["items"][self.item]["lastVerified"]==3 else None),"retained backup status")
        self.e["AC04"]=dict(fence=fence,cut=preview["recoverableCut"],confirmed=preview["confirmSha256"],
            expectedV2=target,restoredV2=read,backupReadV2=prior,postSwitchV3=last,backupReadV3=recovered,
            revoked=denied,originalVolume=origin,originalVolumeHash=before,originalUnchanged=True,
            originalMountsAfter=0,replacement=self.c["volume"],replacementMountsDuringFinalRead=0,checkpoint=checkpoint,
            retainedStatus=self.stack.status(),retainedBackup=status)
        # The AC02/03 ledger ends at cut 15; v3 on the replacement is recorded separately under AC04.
        self.study["writes"]=self.rows[:15]
        save(self.folder/"handoff.json",dict(project=self.project,continuedItem=self.item,version=3,
            deployment=self.c["identity"]["deployment"],vault=self.c["vault"],volume=self.c["volume"],
            backup=str(new_backup),gateway="https://127.0.0.1:"+str(self.c["port"])))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder",type=Path)
    p.add_argument("--reviewer",required=True)
    p.add_argument("--prompt-master",action="store_true")
    args=p.parse_args()
    if not __debug__:
        raise ValueError("enable assertions for acceptance")
    kit=verify_kit()
    folder=args.folder.resolve()
    folder.mkdir(parents=True,exist_ok=False)
    context,=json.loads(command(DOCKER+["context","inspect","default"]))
    if (not context["Endpoints"]["docker"]["Host"].startswith(("npipe://","unix://")) or
            "Rancher Desktop" not in command(DOCKER+["info","--format","{{.OperatingSystem}}"])):
        raise ValueError("local Rancher required")
    command(DOCKER+["load","--input",str(ROOT/"image.tar")])
    with ExitStack() as cleanup:
        t=Integration(folder,"integration",cleanup)
        t.project="kg-sp06int1-"+secrets.token_hex(5)
        t.study["sourceProject"]=t.project
        if args.prompt_master:
            t.secret=getpass.getpass("Synthetic Owner Master Password: ")
            if not t.secret: raise ValueError("empty Master Password")
        (folder/"owner.dpapi").write_text(dpapi(t.secret,True),encoding="ascii")
        t.e=dict(story="SP06-INT1",reviewer=args.reviewer,kit=kit,project=t.project,startedUTC=utc(),machine=sys.platform)
        evidence=folder/"evidence.json"
        try:
            for name,step in [("install",lambda:t.prepare(retain=True)),("normal",t.normal),
                              ("outage",t.fault),("isolated reads",t.isolate_and_measure),("switch",t.replace_volume)]:
                print(t.project,name,flush=True)
                step()
                save(evidence,t.e)
            assert verify_kit()==kit
            t.e["finishedUTC"]=utc()
            t.e["verdicts"]={"AC01":"pass","AC02":"pass" if t.e["AC02"]["counts"]["pass"]==12 else "review",
                             "AC03":"pass","AC04":"pass"}
            assert t.study["timing"]["verdict"]["groups"]["fault"]["fail"]==2
            save(evidence,t.e)
            print(json.dumps(t.e["verdicts"]),flush=True)
            return 0 if t.e["verdicts"]["AC02"]=="pass" else 2
        except Exception as err:
            t.e["interrupted"]={"step":name,"exceptionType":type(err).__name__,"time":utc()}
            save(evidence,t.e)
            raise


if __name__=="__main__":
    raise SystemExit(main())
