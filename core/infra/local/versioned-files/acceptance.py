"""Exercise one fresh local Rancher deployment with actual TLS file operations and an isolated reader."""
import argparse
import base64
from contextlib import ExitStack
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

HERE = Path(__file__).resolve().parent
LOCAL = HERE.parent
ROOT = LOCAL.parents[2]
sys.path.insert(0,str(LOCAL/"backup-deadline/acceptance"))
from verify import DOCKER, PY, Round, command, until, utc, wire
from file_client import commit, headers, open_version, plan, recover_version, sha, upload
from client import Client, new_profile
from stack import FILES, call


def pair(trial, first_item):
    sys.path.insert(0,str(LOCAL/"volume-restore"))
    spec = importlib.util.spec_from_file_location("paired_fixture", LOCAL/"volume-restore/acceptance.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    other = new_profile(trial.c,trial.secret)
    profile = {**trial.profile, "pem":other["pem"]}
    device = Client(trial.c,profile,trial.raw,trial.c["caPem"])
    module.seed_paired_device(trial.stack,device,first_item)
    assert device.device != trial.owner.device
    return device


def json_out(path,value):
    with path.open("x",encoding="utf8",newline="\n") as output:
        json.dump(value,output,ensure_ascii=False,indent=2)
        output.write("\n")


def independent_read(trial, row, portable, output, *, strict=True):
    try:
        result=recover_version(trial.owner,trial.secret,portable,trial.pins,row["item"],row["version"],row["seq"],output)
    except ValueError as error:
        if strict:
            raise
        assert not output.exists(), "unexpected plaintext release"
        return {"error":str(error),"filesDelivered":0}
    assert strict, "unexpected successful backup read"
    return result


def privacy_scan(trial, portable, markers):
    # Inspect physical SQLite files, source objects, and the published backup archive.
    script = """import json,sys
from pathlib import Path
markers=[bytes.fromhex(line) for line in json.load(sys.stdin)]
hits=0
files=0
for path in Path('/source').rglob('*'):
    if path.is_file() and not path.is_symlink():
        files+=1
        with path.open('rb') as f:
            tail=b''
            while part:=f.read(1024*1024):
                chunk=tail+part
                hits+=sum(m in chunk for m in markers)
                tail=chunk[-max(map(len,markers)):]
print(json.dumps(dict(files=files,hits=hits)))"""
    args=DOCKER+["run","--rm","--pull=never","--network","none","--read-only","-i","-v",
                 trial.c["volume"]+":/source:ro",trial.study["image"],PY,"-Bc",script]
    result=subprocess.run(args,input=json.dumps([m.hex() for m in markers]),capture_output=True,encoding="utf8",check=True)
    source=json.loads(result.stdout)
    hits=files=0
    for path in portable.rglob("*"):
        if path.is_file():
            files+=1
            with path.open("rb") as f:
                tail=b""
                while part:=f.read(1024*1024):
                    chunk=tail+part
                    hits+=sum(marker in chunk for marker in markers)
                    tail=chunk[-max(map(len,markers)):]
    logs=(trial.stack.compose("logs","--no-color")+trial.cc("logs","--no-color")).encode("utf8")
    results={"source":source,"archive":{"files":files,"hits":hits},"logs":{"bytes":len(logs),"hits":sum(m in logs for m in markers)},
             "markerDigests":[sha(m) for m in markers]}
    assert files and source["files"] and all(results[k]["hits"]==0 for k in ("source","archive","logs"))
    return results


def enable_overlay(trial):
    args=trial.stack.docker+["compose","-p",trial.project]
    for f in [*FILES,HERE/"compose.yaml"]:
        args.extend(["-f",str(f)])
    call(args+["up","-d","--no-deps","--force-recreate","--wait","backend"],env=trial.stack.env)


def legacy_history(trial, folder, file_item):
    """Recreate the already accepted INT1 sequence: attachment v2, legacy plain-login v3."""
    trial.stack.up(recreate=True)
    owner=trial.owner
    owner.login(trial.stack.admin("codes"))
    fields={k:secrets.token_hex(12) for k in ("title","username","password","site")}
    legacy=owner.write(file_item,2,fields)
    assert legacy["version"]==3 and owner.read(file_item)["fields"]==fields
    enable_overlay(trial)
    owner.login(trial.stack.admin("codes"))
    fields["title"]=secrets.token_hex(9)
    next_receipt=owner.write(file_item,3,fields)
    assert next_receipt["version"]==4 and owner.read(file_item)["fields"]==fields
    status,cipher=owner.item("GET",file_item)
    assert status==200
    replay={"operationId":next_receipt["operationId"],"expectedVersion":3,"ciphertext":cipher["ciphertext"]}
    source=folder/"compat-file.bin"
    source.write_bytes(os.urandom(128))
    staged=folder/"compat-sealed"
    record=dict(schema="kagishiro-item-v1",state="active",type="identity",fields={"title":"fixture"},custom={})
    body,_=plan(owner,file_item,4,record,source,staged)
    upload(owner,file_item,5,body["attachment"],staged)
    status,latest=commit(owner,file_item,5,body)
    assert status==200 and latest["version"]==5
    repeated,old=owner.item("PUT",file_item,body=replay)
    altered,conflict=owner.item("PUT",file_item,body={**replay,"expectedVersion":5})
    refused,denial=owner.item("PUT",file_item,body={**replay,"expectedVersion":5,"operationId":str(uuid4())})
    assert repeated==200 and old==next_receipt and altered==409 and refused==409
    assert denial["error"]=="file-commit-required"
    code,still=owner.item("GET",file_item)
    assert code==200 and still["version"]==5
    return dict(item=file_item,legacyV3=legacy,newLoginV4=next_receipt,fileV5=latest,
                replayHttp=repeated,identicalReceipt=True,changedReplayHttp=altered,changedReplayReason=conflict["error"],
                omitCurrentFileRefHttp=refused,reason=denial["error"],finalVersion=still["version"])


def exercises(trial, folder):
    trial.prepare()
    # The existing Gateway and enrolled source stay in place; only its backend gains file routes.
    enable_overlay(trial)
    c=trial.c
    trial.owner.login(trial.stack.admin("codes"))
    kind_names=("document","identity","document","identity","document")
    matrix=(0,4096,10*1024**2,25*1024**2,100*1024**2)
    marker="s06-private-"+secrets.token_hex(8)
    filenames=[marker+"-原件.bin",marker+"-附件.bin"]
    markers=[name.encode() for name in filenames]+[(marker+s).encode() for s in ("-title","-relation","-bytes")]
    rows=[]
    wire_hits=0
    other=None
    expected={}
    interrupted={}
    for index,(size,kind) in enumerate(zip(matrix,kind_names,strict=True)):
        item=str(uuid4())
        name=filenames[index%2]
        for version in (1,2):
            selection=folder/name
            with selection.open("wb") as output:
                count=size
                prefix=markers[-1]
                if count:
                    output.write(prefix)
                    count-=len(prefix)
                while count:
                    part=os.urandom(min(1024**2,count))
                    output.write(part)
                    count-=len(part)
            with selection.open("rb") as data:
                known=hashlib.file_digest(data,"sha256").hexdigest()
            planned=dict(schema="kagishiro-item-v1",state="active",type=kind,
                         fields={"title":marker+"-title"},custom={"relation":marker+"-relation"})
            trial.owner.login(trial.stack.admin("codes"))
            timings={}
            selected_at=time.perf_counter_ns()
            encrypted=folder/"selected.enc"
            body,private=plan(trial.owner,item,version-1 or None,planned,selection,encrypted)
            timings["encryptNs"]=time.perf_counter_ns()-selected_at
            ref=body["attachment"]
            digest=ref["sha256"]
            assert private["attachments"][0]["sha256"]==known and private["attachments"][0]["length"]==size
            if index==1 and version==1:
                path=f"/files/{item}/{version}/{digest}"
                con=http.client.HTTPSConnection("127.0.0.1",c["port"],context=trial.owner.tls,timeout=10)
                auth=headers(trial.owner,"PUT",path)
                con.putrequest("PUT",path)
                for key,val in {**auth,"Content-Length":str(ref["size"])}.items():
                    con.putheader(key,val)
                con.endheaders()
                with encrypted.open("rb") as f: con.send(f.read(37))
                con.close()
                status,refusal=commit(trial.owner,item,version,body)
                catalog=json.loads(trial.cc("exec","-T","archive-clock",PY,"-B","/probe/probe.py","inventory"))["catalog"]
                assert status==409 and refusal["error"]=="source-material-incomplete" and catalog["versions"]==list(range(1,len(rows)+1))
                interrupted={"operation":body["mutation"]["operationId"],"declared":ref["size"],"sent":37,
                             "commitHttp":status,"reason":refusal["error"],"recoverableSeqsBeforeRetry":catalog["versions"]}
                # Retry uses these identical bytes, slot, intent and operation. The select-to-ready
                # figure for this row includes the induced interruption and refusal observations.
            upload_start=time.perf_counter_ns()
            upload(trial.owner,item,version,ref,encrypted)
            timings["uploadNs"]=time.perf_counter_ns()-upload_start
            timings["selectToReadyNs"]=time.perf_counter_ns()-selected_at
            status,receipt=commit(trial.owner,item,version,body)
            assert status==200 and receipt["version"]==version and receipt["id"]==item
            wire_hits+=sum(m in wire(body) for m in markers)
            with encrypted.open("rb") as wire_file:
                tail=b""
                while part:=wire_file.read(1024**2):
                    wire_part=tail+part
                    wire_hits+=sum(m in wire_part for m in markers)
                    tail=wire_part[-max(map(len,markers)):]
            if index==1 and version==1:
                again,old=commit(trial.owner,item,version,body)
                assert again==200 and old==receipt
                interrupted.update(retryHttp=again,receiptEqual=True)
                bare_status,_=trial.owner.item("PUT",item,body={**body["mutation"],
                     "expectedVersion":version,"operationId":str(uuid4())})
                assert bare_status==409
                interrupted["genericWriteWithoutFileReferenceHttp"]=bare_status
            seq=len(rows)+1
            until(lambda:len(trial.samples("archive-clock"))==seq+1,"destination observed version",90)
            row=dict(item=item,seq=seq,version=version,operation=receipt["operationId"],role=kind,bytes=size,
                     filenameSha256=sha(name.encode()),plaintextSha256=known,slot=ref["name"],
                     ciphertextSha256=digest,itemCipherSha256=receipt["ciphertextSha256"],timing=timings)
            rows.append(row)
            expected[seq]=private
            if other is None:
                other=pair(trial,item)
            encrypted.unlink()
            selection.unlink()
        print("matrix completed",size,flush=True)
    assert wire_hits==0
    for r in rows:
        other.login(trial.stack.admin("codes"))
        out=folder/"primary-read.bin"
        start=time.perf_counter_ns()
        read=open_version(other,r["item"],r["version"],out)
        r["timing"]["primaryOpenNs"]=time.perf_counter_ns()-start
        with out.open("rb") as stream:
            assert hashlib.file_digest(stream,"sha256").hexdigest()==r["plaintextSha256"]
        assert read==expected[r["seq"]]
        r["primaryRead"]={"matchedAllPrivateFields":True,"length":out.stat().st_size,"sha256":r["plaintextSha256"]}
        out.unlink()
    src,dst=trial.samples("source-clock"),trial.samples("archive-clock")
    assert src[0]["boot"]==dst[0]["boot"] and len(src)==len(dst)==len(rows)+1
    jobs=json.loads(trial.cc("exec","-T","worker",PY,"-B","/worker/worker.py","status"))
    assert jobs["settled"]==len(rows) and jobs["pending"]==0
    interrupted["versionRowsForRetriedOperation"]=sum(s.get("operation")==interrupted["operation"] for s in src[1:])
    assert interrupted["versionRowsForRetriedOperation"]==1
    trial.cc("stop","-t","1","worker","snapshot","source-clock","archive-clock")
    trial.stack.compose("stop","-t","1")
    assert not command(DOCKER+["ps","-q","--filter","volume="+c["volume"]])
    inventory,portable=trial.archive("isolated")
    assert len(inventory["versions"])==len(rows)
    for r,s,d in zip(rows,src[1:],dst[1:],strict=True):
        n=r["seq"]
        manifest=d["body"]
        assert n==s["seq"]==d["seq"] and r["operation"]==s["operation"]==manifest["operation"]
        assert r["item"]==s["item"]==manifest["item"] and r["version"]==s["version"]==manifest["version"]
        assert manifest["source"]==trial.study["scope"]["source"] and manifest["vault"]==c["vault"]
        assert r["itemCipherSha256"]==s["sha256"] and inventory["versions"][str(n)]["sha256"]==d["manifest"]
        obj={ref["kind"]:ref for ref in manifest["objects"]}
        assert set(obj)=={"attachment","keywrap","item"} and obj["attachment"]["sha256"]==r["ciphertextSha256"]
        start=time.perf_counter_ns()
        out=folder/"isolated-read.bin"
        read=independent_read(trial,r,portable,out)
        r["timing"]["isolatedOpenNs"]=time.perf_counter_ns()-start
        with out.open("rb") as stream:
            assert hashlib.file_digest(stream,"sha256").hexdigest()==r["plaintextSha256"]
        out.unlink()
        assert read["authority"]==["restore-challenge","allowed","read-complete"]
        assert read["manifest"]==d["manifest"] and read["length"]==r["bytes"] and read["sha256"]==r["plaintextSha256"]
        assert read["filenameSha256"]==r["filenameSha256"] and read["type"]==r["role"]
        r["isolatedRead"]=read
        r["timing"]["sourceNs"]=s["bounds"]
        r["timing"]["readyNs"]=d["bounds"]
        lower=d["bounds"][0]-s["bounds"][1]-2
        upper=d["bounds"][1]-s["bounds"][0]+2
        r["timing"]["commitToBackupBoundsNs"]=[max(0,lower),upper]
        r["status"]="pass" if upper<=5_000_000_000 else "fail" if lower>5_000_000_000 else "insufficient"
    cases={}
    target,older=rows[3],rows[2]
    for case in ("swapped-object","corrupt-object","missing-object","swapped-manifest"):
        # A private independent copy preserves the last known-good backup.
        dest=folder/case
        shutil.copytree(portable,dest,copy_function=os.link)
        if case=="swapped-manifest":
            selected=dest/"versions"/f"{target['seq']}.json"
            selected.unlink()
            shutil.copyfile(dest/"versions"/f"{older['seq']}.json",selected)
        else:
            selected=dest/"objects"/target["ciphertextSha256"]
            selected.unlink()
            if case=="swapped-object":
                shutil.copyfile(dest/"objects"/older["ciphertextSha256"],selected)
            elif case=="corrupt-object":
                data=bytearray((portable/"objects"/target["ciphertextSha256"]).read_bytes())
                data[-1]^=1
                selected.write_bytes(data)
        cases[case]=independent_read(trial,target,dest,folder/"rejected.bin",strict=False)
        shutil.rmtree(dest)
    privacy=privacy_scan(trial,portable,markers)
    privacy["wire"]={"versions":len(rows),"hits":wire_hits}
    compatibility=legacy_history(trial,folder,rows[5]["item"])
    return dict(story="SP06-06",project=trial.project,startedUTC=trial.study["startedUTC"],finishedUTC=utc(),
                image=trial.study["image"],engine=trial.study["engine"],compose=trial.study["compose"],
                deployment=trial.study["deployment"],scope=trial.study["scope"],devices=[trial.owner.device,other.device],
                signerSha256=inventory["signer"],clockBoot=src[0]["boot"],clockErrorAllowanceNs=2,
                sourceVolume=c["volume"],archiveVolume=trial.study["archiveVolume"],activeSourceMounts=0,
                originalLoginStopped=True,workerStopped=True,versions=rows,interruption=interrupted,
                rejectedReads=cases,markerScan=privacy,observedClock={"source":src,"destination":dst},
                legacyCompatibility=compatibility)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("evidence",type=Path)
    a=parser.parse_args()
    if not __debug__ or a.evidence.exists():
        raise ValueError("use assertions and a new output file")
    home=ROOT/".trial/sp06-06"
    home.mkdir(parents=True,exist_ok=True)
    a.evidence.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=home) as work, ExitStack() as cleanup:
        trial=Round(Path(work),"files",cleanup)
        trial.project="kg-sp0606-"+secrets.token_hex(5)
        trial.study["sourceProject"]=trial.project
        print(trial.project,flush=True)
        def fingerprints():
            return {p.name:sha(p.read_bytes().replace(b"\r\n",b"\n")) for p in sorted(HERE.iterdir())
                    if p.suffix in {".py",".mjs",".yaml"}}
        before=fingerprints()
        evidence=exercises(trial,Path(work))
        assert before==fingerprints(), "implementation changed during acceptance"
        evidence["codeSha256LF"]=before
    json_out(a.evidence,evidence)
    print("completed",len(evidence["versions"]),"versions",flush=True)


if __name__=="__main__":
    main()
