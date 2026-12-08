"""SP06-09 independent Rancher project; all public output is counts, metadata and digests."""
import argparse
import errno
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import archive
import export
from export import Export, Client, ROOT, LOCAL, digest, wire, profile_file
from items import Items, active
from owner import provision
from file_client import plan, upload, commit
from stack import Stack, DIGEST, call

HERE=Path(__file__).resolve().parent


def utc():
    return datetime.now(timezone.utc).isoformat()


def sha_file(path):
    import hashlib
    with path.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()


def child():
    options=json.load(sys.stdin)
    run=Path(options["run"])
    cfg=json.loads((run/"install/deployment.json").read_bytes())
    device=Client(cfg,*profile_file(run/"owner.enc",options["master"],cfg,False),cfg["caPem"])
    device.login(options["codes"])
    target=Path(options["target"])
    task=Export(device,target)
    mode=options["mode"]
    if mode=="before-publish":
        with patch.object(os,"link",side_effect=lambda *_:os._exit(83)):
            task.save(options["master"],run/"policy.wrapped",True)
    elif mode=="during-write":
        original=zipfile._ZipWriteFile.write
        def interrupt(stream,data):
            if stream._zinfo.filename.startswith("objects/"):
                original(stream,data[:32])
                stream._fileobj.flush()
                os.fsync(stream._fileobj.fileno())
                os._exit(82)
            return original(stream,data)
        with patch.object(zipfile._ZipWriteFile,"write",interrupt):
            task.save(options["master"],run/"policy.wrapped",True)
    raise AssertionError("process did not terminate at requested point")


def expected_record(ident,version,value):
    return dict(id=ident,version=version,**value)


def independent_ledger(records):
    # Compute the expected answers from fixture inputs before they are exported.
    return [dict(id=r["id"],type=r["type"],version=r["version"],
                 fields={k:digest(v.encode()) for k,v in r["fields"].items()},
                 custom=[dict(key=digest(k.encode()),value=digest(v.encode())) for k,v in sorted(r["custom"].items())],
                 files=[dict(slot=v["slot"],name=digest(v["name"].encode()),bytes=v["length"],sha256=v["sha256"])
                        for v in r.get("attachments",[])]) for r in sorted(records,key=lambda r:r["id"])]


def seed(run,device,marker):
    items=Items(device)
    expected=[]
    fixtures={
        "login":{"title":marker+"登入","username":"登入名"+marker,"password":marker+"合成密碼","site":"https://example.invalid"},
        "password":{"title":marker+"獨立密碼","password":"另一組"+marker},
        "identity":{"title":marker+"同名證件","number":marker+"ID42","issuer":"合成乙"},
        "contact":{"title":marker+"聯絡","email":"t@example.invalid","name":"テスト"},
        "address":{"title":marker+"地址","street":"合成路\n三樓","locality":"京都"},
        "payment-card":{"title":marker+"卡","number":"synthetic-4400","expiry":"04/34"},
        "secure-note":{"title":marker+"筆記","text":marker+"第一行\n第二行"},
    }
    for kind,fields in fixtures.items():
        custom={"非標準欄"+marker:"多行\n"+marker}
        receipt=items.create(kind,fields,custom)
        if kind=="secure-note":
            fields={**fields,"text":fields["text"]+" v2"}
            receipt=items.modify(receipt["id"],1,fields,custom)
        expected.append(expected_record(receipt["id"],receipt["version"],active(kind,fields,custom)))
    removed=items.create("secure-note",{"title":"已刪 "+marker,"text":marker})
    items.remove(removed["id"],1)
    legacy=dict(title="legacy "+marker,username="合成",password=marker,site="https://test.invalid")
    receipt=device.write(str(uuid4()),None,legacy)
    expected.append(expected_record(receipt["id"],1,active("login",legacy)))
    for number,(kind,size) in enumerate([("identity",4096),("document",4096),("document",100*1024**2)]):
        ident=str(uuid4())
        selected=run/(marker+"同名檔.bin")
        name=selected.name
        revisions=(1,2) if number==0 else (1,)
        for version in revisions:
            with selected.open("xb") as stream:
                block=marker.encode()+secrets.token_bytes(1024-len(marker.encode()))
                for _ in range(size//(1024**2)):
                    stream.write(block*1024)
                if size<1024**2:
                    stream.write(block*(size//1024))
            plain_sha=sha_file(selected)
            fields={"title":marker+("同名證件" if kind=="identity" else "獨立文件")}
            if kind=="identity":
                fields["number"]=marker+"ID99"
            base=dict(schema="kagishiro-item-v1",state="active",type=kind,fields=fields,custom={"連結":marker+str(number)})
            ciphertext=run/"upload.enc"
            body,private=plan(device,ident,version-1 or None,base,selected,ciphertext)
            expected_file=dict(slot=body["attachment"]["name"],name=name,length=size,sha256=plain_sha)
            assert private["attachments"]==[expected_file]
            upload(device,ident,version,body["attachment"],ciphertext)
            status,ack=commit(device,ident,version,body)
            assert status==200 and ack["id"]==ident and ack["version"]==version
            selected.unlink()
            ciphertext.unlink()
        expected.append(expected_record(ident,version,{**base,"attachments":[expected_file]}))
    return expected,removed["id"]


def unavailable(label,fn,target):
    try:
        fn()
    except ValueError as error:
        reason=str(error)
    else:
        raise AssertionError(label+" did not refuse")
    assert not target.exists()
    return dict(case=label,reason=reason,outputExists=False)


def test_export(run,stack,device,master,result):
    policy=run/"policy.wrapped"
    provision(policy,device.profile,device,master)
    marker="s609-private-"+secrets.token_hex(10)
    expected,removed=seed(run,device,marker)
    ledger=independent_ledger(expected)
    result.update(expected=ledger,excludedTombstone=removed,testMarkerSha256=digest(marker.encode()))
    dest=run/"Owner Selected"
    dest.mkdir()
    alternate=run/"alternate-policy.wrapped"
    provision(alternate,device.profile,device,master+"!")
    # Observe all dedicated client working files, including the policy helper's temp directory.
    client_cwd,client_tmp=run/"client-cwd",run/"client-tmp"
    client_cwd.mkdir()
    client_tmp.mkdir()
    os.chdir(client_cwd)
    os.environ.update(TMP=str(client_tmp),TEMP=str(client_tmp),TMPDIR=str(client_tmp))
    tempfile.tempdir=str(client_tmp)
    def other_files():
        return {str(p.relative_to(run)):sha_file(p) for p in run.rglob("*")
                if p.is_file() and not p.is_relative_to(dest)}
    outside_before=other_files()
    def login():
        device.login(stack.admin("codes"))
    login()
    valid=dest/"existing.kgx"
    task=Export(device,valid)
    pin=digest(task.spki)
    preview=task.preview
    assert preview["scope"]["active"]==len(expected) and preview["scope"]["deleted"]==1
    print("fixture ready",len(expected),"current items",flush=True)
    denied=[]
    for label in ("cancelled","wrong-password","expired"):
        target=dest/(label+".kgx")
        trial=Export(device,target,ttl=1 if label=="expired" else 180)
        if label=="expired":
            time.sleep(1.1)
        denied.append(unavailable(label,lambda:trial.save(master+"!" if label=="wrong-password" else master,
                                                          policy,label!="cancelled"),target))
        assert list(dest.iterdir())==[]
    wrong=dest/"different-policy.kgx"
    denied.append(unavailable("substituted-policy-and-password",lambda:Export(device,wrong).save(master+"!",alternate,True),wrong))
    assert denied[-1]["reason"]=="original-master-password-required" and list(dest.iterdir())==[]
    task.save(master,policy,True)
    original=sha_file(valid)
    print("confirmed export, encrypted bytes",valid.stat().st_size,flush=True)
    result["AC01"]=dict(preview={**preview,"output":valid.name},selectedPathMatched=Path(preview["output"])==valid,
                        denied=denied,existingBytes=valid.stat().st_size,sha256=original,
                        policyLocal="SP06-07 password-protected P-256 key", signerSha256=pin)
    # A concurrent edit after confirmation must invalidate this preview and clean the provisional.
    target=dest/"moving.kgx"
    trial=Export(device,target)
    before=list(ledger)
    source_get=export.attachment
    mutated=False
    def edit_then_fetch(*args):
        nonlocal mutated
        if not mutated:
            mutated=True
            row=next(r for r in expected if r["type"]=="secure-note")
            row["fields"]={**row["fields"],"text":marker+"changed after preview"}
            receipt=Items(device).modify(row["id"],row["version"],row["fields"],row["custom"])
            row["version"]=receipt["version"]
        return source_get(*args)
    with patch.object(export,"attachment",edit_then_fetch):
        changed=unavailable("concurrent edit",lambda:trial.save(master,policy,True),target)
    assert changed["reason"]=="vault-changed-preview-again" and set(dest.iterdir())=={valid}
    result["AC01"]["concurrent"]=changed
    ledger=independent_ledger(expected)

    login()
    late_target=dest/"late-expiry.kgx"
    late=Export(device,late_target,ttl=20)
    inventory=export.inventory
    scans=[]
    def check_at_deadline(client):
        observed=inventory(client)
        scans.append(len(observed[1]))
        if len(scans)==3:  # End of the last live check immediately before public link.
            time.sleep(max(0,late.deadline-time.monotonic()+0.05))
        return observed
    with patch.object(export,"inventory",check_at_deadline):
        late_result=unavailable("expired during final live check",lambda:late.save(master,policy,True),late_target)
    assert len(scans)==3 and late_result["reason"]=="expired-confirmation" and set(dest.iterdir())=={valid}
    result["AC01"]["expiredAtPublish"]=dict(**late_result,completedSourceScans=len(scans),temporaryFilesAfter=0)

    target=dest/"retry.kgx"
    login()
    original_write=zipfile._ZipWriteFile.write
    def short_capacity(handle,data):
        if handle._zinfo.filename.startswith("objects/"):
            original_write(handle,data[:32])
            raise OSError(errno.ENOSPC,"synthetic local sink capacity")
        return original_write(handle,data)
    with patch.object(zipfile._ZipWriteFile,"write",short_capacity):
        try:
            Export(device,target).save(master,policy,True)
        except OSError as err:
            assert err.errno==errno.ENOSPC
        else:
            raise AssertionError("ENOSPC was ignored")
    assert set(dest.iterdir())=={valid} and sha_file(valid)==original
    crashes=[]
    for mode,exitcode in (("during-write",82),("before-publish",83)):
        cmd=[sys.executable,"-B",str(HERE/"acceptance.py"),"--child"]
        p=subprocess.run(cmd,input=wire(dict(run=str(run),master=master,codes=stack.admin("codes"),target=str(target),mode=mode)),
                         capture_output=True,timeout=180)
        if p.returncode!=exitcode:
            raise RuntimeError(f"fault driver exit {p.returncode}: "+p.stderr.decode(errors="replace")[-300:])
        part,=dest.glob("*.partial")
        assert not target.exists() and sha_file(valid)==original
        try:
            archive.inspect(part,master,pin)
        except ValueError as error:
            assert str(error)=="unpublished-export"
        else:
            raise AssertionError("unpublished partial was accepted")
        # Chunk overlap catches marker bytes spanning scan boundaries.
        hits=marker_hits(part,marker.encode())
        assert not hits
        crashes.append(dict(phase=mode,processExitCode=p.returncode,partialBytes=part.stat().st_size,
                            partialSha256=sha_file(part),publicRead="unpublished-export",partialMarkerHits=hits,
                            finalPathExists=False,previousSha256=original))
    login()
    Export(device,target).save(master,policy,True)
    assert set(dest.iterdir())=={valid,target} and sha_file(valid)==original
    try:
        Export(device,valid).save(master,policy,True)
    except FileExistsError:
        assert sha_file(valid)==original
    else:
        raise AssertionError("previous output overwritten")
    result["AC03"]=dict(enospc=dict(errno=errno.ENOSPC,finalPathExists=False,partialFilesAfterError=0,
                                    priorSha256=original),crashes=crashes,afterRetryFiles=sorted(p.name for p in dest.iterdir()),
                        existingSha256=sha_file(valid),retrySha256=sha_file(target),retryExpected=ledger,
                        publishedMarkerHits={p.name:marker_hits(p,marker.encode()) for p in dest.iterdir()})
    assert not any(result["AC03"]["publishedMarkerHits"].values())
    outside_after=other_files()
    assert outside_before==outside_after and not list(client_cwd.iterdir()) and not list(client_tmp.iterdir())
    result["AC03"]["localWriteScope"]=dict(preexistingFilesOutsideDestination=len(outside_before),
        changedOrAddedOutsideDestination=0,cwdEntriesAfter=0,tempEntriesAfter=0,
        observed="dedicated client workspace, working directory, temporary directory, selected destination")
    # Stop original data and login processes. The verifier receives only the export corpus and public pin.
    stack.compose("stop","-t","1")
    assert not stack.compose("ps","-q")
    assert not call(stack.docker+["ps","-q","--filter","volume="+stack.c["volume"]])
    print("source isolated, running separate offline reader",flush=True)
    corpus=run/"verifier-input"
    corpus.mkdir()
    os.link(valid,corpus/valid.name)
    os.link(target,corpus/target.name)
    make_mutations(corpus,valid,before)
    request=dict(master=master,pin=pin,valid=valid.name,retry=target.name)
    args=stack.docker+["run","--rm","--pull=never","--network","none","--read-only","-i","-v",str(HERE/"archive.py")+":/code/archive.py:ro",
                       "-v",str(corpus)+":/input:ro",DIGEST,"/usr/bin/python3","-B","-c",OFFLINE]
    p=subprocess.run(args,input=wire(request),capture_output=True,timeout=240)
    if p.returncode:
        raise RuntimeError("offline reader: "+p.stderr.decode(errors="replace")[-400:])
    off=json.loads(p.stdout)
    assert off["valid"]==before and off["retry"]==ledger and len(off["bytesFromReader"])==3
    assert {r["sha256"] for r in off["bytesFromReader"]}=={a["sha256"] for r in before for a in r["files"]}
    assert all(v["delivered"]==0 for v in off["refusals"].values())
    result["AC02"]=dict(**off,network="none",sourceContainers=0,sourceVolumeMounts=0,
                        readerMounts=["/code/archive.py:ro","/input:ro"],devicesSecretsMounted=0)


def marker_hits(path,marker):
    hits=0
    tail=b""
    with path.open("rb") as f:
        while part:=f.read(1024**2):
            block=tail+part
            hits+=block.count(marker)
            tail=block[-(len(marker)-1):]
    return hits


def make_mutations(folder,path,ledger):
    import shutil
    import struct
    corrupt=folder/"corrupt.kgx"
    shutil.copyfile(path,corrupt)
    with zipfile.ZipFile(path) as z:
        info=z.getinfo("records")
        with corrupt.open("r+b") as out:
            out.seek(info.header_offset+30+len("records")+21)
            bit=out.read(1)
            out.seek(-1,1)
            out.write(bytes([bit[0]^4]))
        # Replace a complete ciphertext block with a separately attached same-name/same-size block.
        # Keep every unrelated byte, including the detached signature, from the valid artifact.
        refs=[(r["id"],a) for r in ledger for a in r["files"]]
        indexes=[i for i,(_,a) in enumerate(refs,1) if a["bytes"]==4096]
        a,b=indexes
        names=[f"objects/{i}" for i in (a,b)]
        assert refs[a-1][1]["name"]==refs[b-1][1]["name"] and refs[a-1][1]["sha256"]!=refs[b-1][1]["sha256"]
        swapped=folder/"swapped.kgx"
        shutil.copyfile(path,swapped)
        target=z.getinfo(names[0])
        with swapped.open("r+b") as dest:
            dest.seek(target.header_offset+26)
            name_len,extra=struct.unpack("<HH",dest.read(4))
            dest.seek(target.header_offset+30+name_len+extra)
            dest.write(z.read(names[1]))


OFFLINE="""import sys,json,hashlib
from pathlib import Path
sys.path.insert(0,'/code')
from archive import inspect,field_digests
q=json.load(sys.stdin); p=Path('/input'); out={'refusals':{},'bytesFromReader':[]}
for label,name in [('valid',q['valid']),('retry',q['retry'])]:
 doc=inspect(p/name,q['master'],q['pin'])
 out[label]=field_digests(doc['records'])
 if label=='valid':
  for r in doc['records']:
   for f in r.get('attachments',[]):
    data=inspect(p/name,q['master'],q['pin'],select_file=(r['id'],f['slot']))
    out['bytesFromReader'].append(dict(item=r['id'],version=r['version'],slot=f['slot'],bytes=len(data),sha256=hashlib.sha256(data).hexdigest()))
for label,name,password,pin in [('wrongPassword',q['valid'],q['master']+'!',q['pin']),
   ('differentSigner',q['valid'],q['master'],'0'*64),('damaged','corrupt.kgx',q['master'],q['pin']),
   ('swapped','swapped.kgx',q['master'],q['pin'])]:
 try: inspect(p/name,password,pin)
 except ValueError as exc: out['refusals'][label]={'reason':str(exc),'delivered':0}
 else: raise AssertionError('failed to refuse')
print(json.dumps(out))
"""


def main():
    if sys.argv[1:]==["--child"]:
        child()
        return
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("evidence",type=Path)
    args=p.parse_args()
    args.evidence=args.evidence.resolve()
    if not __debug__ or args.evidence.exists():
        raise ValueError("enable assertions and use a new evidence path")
    project="kg-sp0609-"+secrets.token_hex(5)
    folder=ROOT/".trial/sp06-09"/project
    folder.mkdir(parents=True,exist_ok=False)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    install=folder/"install"
    boot=json.loads(call([sys.executable,"-B",str(LOCAL/"persistent-stack/stack.py"),"install",str(install),
                          "--project",project,"--port",str(port)]))
    cfg=json.loads((install/"deployment.json").read_bytes())
    stack=Stack(cfg)
    evidence=dict(story="SP06-09",startedUTC=utc(),project=project,deployment=boot["deployment"],
                  vault=boot["vault"],source=boot["source"],sourceVolume=boot["volume"],image=boot["image"],
                  engine=call(stack.docker+["info","--format","{{.OperatingSystem}} {{.ServerVersion}}"]))
    assert boot["project"]==project and boot["volume"]==project+"_vault"
    try:
        call([sys.executable,"-B",str(LOCAL/"versioned-files/files.py"),str(install),"enable"])
        master=secrets.token_urlsafe(32)
        device=Client(cfg,*profile_file(folder/"owner.enc",master,cfg,True),cfg["caPem"])
        device.enroll(stack.admin("codes"))
        device.login(stack.admin("codes"))
        test_export(folder,stack,device,master,evidence)
    finally:
        # Only the random project created and checked above.
        stack.compose("down","-v")
    evidence.update(finishedUTC=utc(),verdicts={"AC01":"pass","AC02":"pass","AC03":"pass"},
                    sourceSha256LF={p.name:digest(p.read_bytes().replace(b"\r\n",b"\n")) for p in HERE.glob("*.py")})
    args.evidence.parent.mkdir(parents=True,exist_ok=True)
    with args.evidence.open("x",encoding="utf8",newline="\n") as out:
        json.dump(evidence,out,ensure_ascii=False,indent=2)
        out.write("\n")
    print(project,evidence["verdicts"])


if __name__=="__main__":
    main()
