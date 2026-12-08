"""Single fresh synthetic Rancher deployment; no externally supplied destructive target."""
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
import sys
import time
from uuid import uuid4

from purge import LOCAL, ROOT, Items, overlay, selection, rpc, expected_intent, sign
from items import open_record
from file_client import plan, commit, upload, open_version, recover_version, headers
from owner import provision, message, send
from configure import public_config
sys.path.insert(0,str(LOCAL/"backup-deadline/acceptance"))
from verify import Round, PY, DOCKER, until, command, utc
from install import run_install
from stack import FILES, call
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def checked(reply):
    code,data=reply
    if code!=200:
        raise AssertionError((code,data))
    return data


def pair(t,first):
    spec=importlib.util.spec_from_file_location("file_cases",LOCAL/"versioned-files/acceptance.py")
    cases=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cases)
    return cases.pair(t,first)


def durable_set(t,directory):
    pub=(directory/"signer.pub").read_bytes()
    assert sha(pub)==t.study["pinsBeforeWrites"]["signerSha256"]
    key=Ed25519PublicKey.from_public_bytes(pub)
    def signed(path):
        row=json.loads(path.read_bytes())
        m=row["manifest"]
        raw=json.dumps(m,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
        key.verify(base64.b64decode(row["signature"],validate=True),raw)
        assert sha(raw)==row["sha256"] and (m["vault"],m["source"])==(t.c["vault"],t.study["scope"]["source"])
        return row
    paths=sorted((directory/"baselines").glob("*.json"),key=lambda p:int(p.stem))
    cut=signed(paths[-1])["manifest"]
    rows={}
    history=[]
    for seq,expected in enumerate(cut["versions"],1):
        receipt=signed(directory/"versions"/f"{seq}.json")
        m=receipt["manifest"]
        assert receipt["sha256"]==expected and m["seq"]==seq
        ref,=[r for r in m["objects"] if r["kind"]=="item"]
        blob=(directory/"objects"/ref["sha256"]).read_bytes()
        assert len(blob)==ref["size"] and sha(blob)==ref["sha256"]
        prior=rows.get(m["item"])
        assert m["version"]==(prior["version"]+1 if prior else 1) and m["previous"]==(prior["manifest"] if prior else None)
        val=open_record(t.owner,m["item"],m["version"],blob)
        rows[m["item"]]=dict(version=m["version"],state=val["state"],manifest=receipt["sha256"],
                             fields=sha(json.dumps(val.get("fields"),sort_keys=True).encode()),seq=seq)
        history.append({"item":m["item"],**rows[m["item"]]})
    return {"cut":cut["cut"],"current":rows,"history":history,
            "active":sorted(i for i,v in rows.items() if v["state"]=="active")}


def test(t,e,empty):
    t.prepare()
    cfg=t.c
    scope=t.study["scope"]
    e.update(engine=t.study["engine"],image=t.study["image"],project=t.project,source=scope["source"],vault=scope["vault"])
    args=t.stack.docker+["compose","-p",t.project]
    for f in (*FILES,LOCAL/"versioned-files/compose.yaml"):
        args.extend(["-f",str(f)])
    call(args+["up","-d","--wait","backend"],env=t.stack.env)
    def login(c):
        c.login(t.stack.admin("codes"))
    login(t.owner)
    owner=Items(t.owner)
    victim=owner.create("secure-note",{"title":"合成-"+secrets.token_hex(6),"text":"old"})["id"]
    target2=owner.modify(victim,1,{"title":"合成-"+secrets.token_hex(6),"text":"new"})
    control=owner.create("address",{"title":"例","street":"keep-"+secrets.token_hex(6)})["id"]
    file=str(uuid4())
    text=t.folder/"private.bin"
    content=secrets.token_bytes(4096)
    text.write_bytes(content)
    encrypted=t.folder/"staged"
    typed=dict(schema="kagishiro-item-v1",state="active",type="identity",fields={"title":"測試證件","number":"A100"},custom={})
    mutation,_=plan(t.owner,file,None,typed,text,encrypted)
    upload(t.owner,file,1,mutation["attachment"],encrypted)
    checked(commit(t.owner,file,1,mutation))
    other=pair(t,victim)
    login(other)
    independent=Items(other)
    assert independent.get(victim)["version"]==2
    current_control=independent.get(control)
    initial_ids=sorted([victim,control,file])
    t.keys_path=t.folder/"policy-key.json"
    public=provision(t.keys_path,t.profile,t.owner,t.secret)
    trust=t.folder/"trust.json"
    trust.write_text(json.dumps(public_config(scope["source"],scope["vault"],t.study["pinsBeforeWrites"]["signerSha256"],
                                            t.owner,public)),encoding="utf8")
    assert run_install(t.backup.path,60,"install")["cut"]==4
    t.backup.env.update(MANUAL_TRUST_FILE=str(trust),REGISTRY_VOLUME=t.study["directory"]["liveVolume"],
                        SOURCE_PROJECT=t.project,CONFIRM_TTL="45")
    t.backup.compose.extend(["-f",str(LOCAL/"manual-backup/compose.yaml")])
    t.cc("up","-d","--wait","manual","owner-channel","snapshot")
    def snap():
        login(t.owner)
        intent=["kg-sensitive-intent-v1",scope["source"],scope["vault"],t.owner.device,"manual-backup",scope["vault"],4,str(uuid4())]
        ch=send(t.backup.c["project"],message(t.owner,"begin",intent))["result"]["challenge"]
        sig=sign(ch,intent,t.secret,t.profile,t.keys_path,True)
        out=send(t.backup.c["project"],message(t.owner,"submit",intent,ch,sig))
        assert out["ok"] and out["result"]["cut"]==4
        return intent
    snap_a,snap_b=snap(),snap()
    def cp_copy(intent, name):
        cid=t.cc("ps","-q","manual")
        folder=t.folder/name
        command(DOCKER+["cp",cid+":/state/snapshots/"+intent[-1],str(folder)])
        return folder
    old=cp_copy(snap_b,"preexisting-offline-copy")
    read_old=durable_set(t,old)
    assert read_old["active"]==initial_ids
    old_file=recover_version(t.owner,t.secret,old,t.pins,file,1,4,t.folder/"first-file.bin")
    assert old_file["sha256"]==sha(content)
    retention=12 if empty else 85
    delete=overlay(t.stack,t.backup,trust,PURGE_COPY_RETENTION=str(retention),PURGE_CONFIRM_TTL="15",PURGE_INTERVAL="1.4")
    delete("up","-d","--force-recreate","--wait","backend")
    login(t.owner)
    login(other)
    e["fixture"]=dict(item=victim,attachmentItem=file,control=control,version2Receipt=target2,original=read_old,
                       deviceA=t.owner.device,deviceB=other.device,retentionSeconds=retention,confirmSeconds=15,
                       initialFileSha256=sha(content),copyA=snap_a[-1],copyB=snap_b[-1])

    def prepare(kind,target,ver):
        login(t.owner)
        sel,repl=selection(t.owner,kind,target,ver)
        prep=checked(rpc(t.owner,"preview",dict(selection=sel)))
        assert expected_intent(t.owner,sel,prep)==prep["challenge"][1]
        return prep,repl
    def payload(prep,repl,password=None):
        ch=prep["challenge"]
        intent=expected_intent(t.owner,prep["preview"]["selection"],prep)
        proof=sign(ch,intent,password or t.secret,t.profile,t.keys_path,True)
        return dict(operation=prep["operation"],selection=prep["preview"]["selection"],replacement=repl,challenge=ch,proof=proof)
    def stat(op):
        return checked(rpc(t.owner,"status",{"operation":op}))
    def wait(op):
        return until(lambda:(d if (d:=stat(op))["state"]=="completed" else None),"purge completion",130)
    def submit(kind,target,ver):
        prep,repl=prepare(kind,target,ver)
        body=payload(prep,repl)
        accepted=checked(rpc(t.owner,"submit",body))
        assert accepted["state"]=="pending"
        return prep["preview"],accepted,body
    def manual_status(intent):
        login(t.owner)
        reply=send(t.backup.c["project"],message(t.owner,"status",intent))
        assert reply["ok"]
        return reply["result"]
    if empty:
        jobs=[]
        for item,ver in [(victim,2),(control,1),(file,1)]:
            _,accepted,_=submit("item",item,ver)
            jobs.append(wait(accepted["operation"]))
        assert independent.list()==[]
        empty_plan,accepted,_=submit("vault",scope["vault"],7)
        assert empty_plan["head"]=={} and len(empty_plan["managedCopies"])==2
        final=wait(accepted["operation"])
        assert final["processed"]==2 and not final["pending"]
        assert all(manual_status(i)["available"] is False for i in (snap_a,snap_b))
        same,unused=selection(t.owner,"vault",scope["vault"],7)
        refusal=rpc(t.owner,"preview",{"selection":same})
        assert refusal==(410,{"error":"vault-retired"})
        e["emptyVault"]=dict(priorItemJobs=jobs,preview=empty_plan,final=final,secondRetirement=refusal,
                             dailyItemsAfter=independent.list(),bothManualCopiesRemoved=True)
        return
    def source_control():
        return {"ids":sorted(r["id"] for r in independent.list()),"controlFields":independent.get(control)["fields"]}
    def inventory_unchanged():
        got=source_control()
        assert got["ids"]==initial_ids and got["controlFields"]==current_control["fields"]
        assert t.py("manual","from pathlib import Path;print(len(list(Path('/state/snapshots').glob('*-*-*-*-*'))))")=="2"
        return dict(liveItemIds=got["ids"],controlFieldsSha256=sha(json.dumps(got["controlFields"],sort_keys=True).encode()),
                    managedCopyCount=2)
    # Actually read a managed, protected copy before expiry.
    p,a,body=submit("backup",snap_a[-1],4)
    deadline=next(s for s in a["pending"] if s["kind"]=="managed-snapshot")["eligibleAt"]
    assert deadline>time.time()
    protected_state=stat(a["operation"])
    copied=cp_copy(snap_a,"retention-before")
    assert durable_set(t,copied)==read_old
    retained_file=recover_version(t.owner,t.secret,copied,t.pins,file,1,4,t.folder/"retained-file.bin")
    assert retained_file["sha256"]==sha(content)
    assert manual_status(snap_a).get("available",True) and time.time()<deadline
    e["backupScope"]=dict(preview=p,immediate=protected_state,beforeExpiryRead=retained_file,beforeExpiryUTC=utc(),backupOperation=a["operation"])
    # Rejections before any source mutation.
    negatives=[]
    prep,r=prepare("item",victim,2)
    body=payload(prep,r)
    checked(rpc(t.owner,"cancel",{"operation":prep["operation"]}))
    denied=rpc(t.owner,"submit",body)
    assert denied==(409,{"error":"confirmation-cancelled"})
    negatives.append(dict(case="cancel",http=denied[0],reason=denied[1]["error"],inventory=inventory_unchanged(),processed=stat(prep["operation"])["processed"]))
    prep,r=prepare("item",victim,2)
    body=payload(prep,r)
    wrong_sel,_=selection(t.owner,"item",control,1)
    denied=rpc(t.owner,"submit",{**body,"selection":wrong_sel})
    assert denied==(409,{"error":"scope-changed"})
    negatives.append(dict(case="scope-substitution",http=denied[0],reason=denied[1]["error"],inventory=inventory_unchanged(),processed=stat(prep["operation"])["processed"]))
    try:
        payload(prep,r,t.secret+"!")
    except ValueError:
        negatives.append(dict(case="wrong-master-password",reason="local-password-confirmation",inventory=inventory_unchanged(),processed=stat(prep["operation"])["processed"]))
    else:
        raise AssertionError("wrong password signed")
    delay=prep["challenge"][2]-time.time()+.1
    if delay>0:
        time.sleep(delay)
    denied=rpc(t.owner,"submit",body)
    assert denied==(403,{"error":"confirmation-expired"})
    negatives.append(dict(case="expired",http=denied[0],reason=denied[1]["error"],inventory=inventory_unchanged(),processed=stat(prep["operation"])["processed"]))
    e["negatives"]=negatives
    print("scope refusals and protected copy verified",flush=True)

    p,a,_=submit("item",victim,2)
    result=wait(a["operation"])
    login(other)
    code,denied=other.item("GET",victim)
    assert code==410 and victim not in [v["id"] for v in independent.list()]
    normal=owner.create("password",{"title":"after-delete","password":secrets.token_hex(12)})
    normal_id=normal["id"]
    assert independent.get(normal_id)["version"]==1 and independent.get(control)==current_control
    probe="""import json,sqlite3,sys
db=sqlite3.connect('file:/data/state.sqlite?mode=ro',uri=True)
rows=db.execute('SELECT version,length(ciphertext),ciphertext=zeroblob(length(ciphertext)) FROM item_versions WHERE item_id=? ORDER BY version',(sys.argv[1],))
print(json.dumps([dict(version=v,bytes=n,overwritten=bool(z)) for v,n,z in rows]))"""
    probe=probe.replace('state.sqlite',t.backup.c["database"])
    source_bytes=json.loads(t.stack.compose("exec","-T","backend",PY,"-Bc",probe,victim))
    assert [r["overwritten"] for r in source_bytes]==[True,True,False] and all(r["bytes"]>0 for r in source_bytes)
    e["itemScope"]=dict(preview=p,result=result,reconnectedRead=dict(http=code,reason=denied["error"]),
                        newUnselectedReceipt=normal,controlMatched=True,sourceBytes=source_bytes)
    p,a,_=submit("attachment",file,1)
    result=wait(a["operation"])
    login(other)
    current=independent.get(file)
    assert current["version"]==2 and current["fields"]==typed["fields"] and "attachments" not in current
    path=f"/files/{file}/1"
    code,r=other.request("GET",path,headers=headers(other,"GET",path))
    assert code==410
    assert t.stack.compose("exec","-T","backend",PY,"-Bc","from pathlib import Path;print(Path('/data/objects',__import__('sys').argv[1]).exists())",mutation["attachment"]["sha256"])=="False"
    e["attachmentScope"]=dict(preview=p,result=result,originalRoute=dict(http=code,reason=r["error"]),
        fileOnPrimary=False,parentVersion=current["version"],parentFieldsEqual=True,controlUnchanged=independent.get(control)==current_control)
    def published(name,cut):
        until(lambda:len(t.samples("archive-clock"))>=cut+1,"archive settle")
        expectation=t.cc("exec","-T","snapshot",PY,"-B","/app/checkpoint.py","expected")
        t.cc("exec","-T","snapshot",PY,"-B","/app/checkpoint.py","initial",body=expectation)
        _,archive=t.archive(name)
        return archive,durable_set(t,archive)
    archive,state=published("after-item-and-file",7)
    assert state["active"]==sorted([control,normal_id,file]) and state["current"][victim]["state"]=="deleted"
    assert state["history"][:4]==read_old["history"]
    assert state["current"][normal_id]["version"]==1 and state["current"][file]["version"]==2
    original_file=recover_version(t.owner,t.secret,archive,t.pins,file,1,4,t.folder/"still-incremental.bin")
    assert original_file["sha256"]==sha(content)
    e["afterPartial"]=dict(verifiedLatest=state,incrementalHistoricalAttachment=original_file)
    # The earlier selected managed copy is cleared automatically when its minimum retention elapses.
    login(t.owner)
    backup_final=wait(e["backupScope"]["backupOperation"])
    assert time.time()>=deadline
    assert backup_final["processed"]==1 and not next(s for s in backup_final["managedCopies"] if s["id"]==snap_a[-1])["available"]
    cleared=manual_status(snap_a)
    assert cleared["available"] is False and cleared["state"]=="permanently-deleted"
    assert t.py("manual",f"from pathlib import Path;print(Path('/state/snapshots/{snap_a[-1]}').exists())")=="False"
    unchanged_copy=cp_copy(snap_b,"sibling-after-expiry")
    assert durable_set(t,unchanged_copy)==read_old
    e["backupScope"].update(afterExpiryUTC=utc(),afterExpiry=backup_final,original07Status=cleared,
                            directoryStillExists=False,unselectedCopyOpened=True)
    # Restart the serving process after some durable steps, then discard the real final status response.
    p,a,submitted=submit("vault",scope["vault"],7)
    op=a["operation"]
    half=until(lambda:(s if 0<(s:=stat(op))["processed"]<len(s["steps"]) else None),"partial progress")
    before=delete("ps","-q","backend")
    delete("stop","-t","1","backend")
    delete("up","-d","--no-deps","--force-recreate","--wait","backend")
    after=delete("ps","-q","backend")
    assert before and after and before!=after
    login(t.owner)
    # Wait using only the job ledger on the operator side. The Owner's first
    # completed response below is deliberately lost before reading its body.
    progress_probe="""import sqlite3,sys
db=sqlite3.connect('file:/data/enrollment.sqlite?mode=ro',uri=True)
print(db.execute('SELECT count(*) FROM purge_steps WHERE op=? AND done=0',(sys.argv[1],)).fetchone()[0])"""
    until(lambda:t.stack.compose("exec","-T","backend",PY,"-Bc",progress_probe,op)=="0",
          "server finished before first final Owner response",130)
    bound="/purge/status"
    conn=http.client.HTTPSConnection("127.0.0.1",cfg["port"],context=t.owner.tls,timeout=10)
    conn.request("POST",bound,json.dumps({"operation":op}),{"Content-Type":"application/json",**headers(t.owner,"POST",bound)})
    res=conn.getresponse()
    assert res.status==200
    conn.close()  # Lose the result body after headers; open a new connection to query the durable job.
    final=stat(op)
    repeated=stat(op)
    assert repeated==final and all(s["processed"]==1 for s in final["steps"]) and not final["pending"]
    denied=rpc(t.owner,"submit",submitted)
    assert denied==(409,{"error":"confirmation-accepted"}) and stat(op)==final
    login(other)
    assert independent.list()==[]
    daily={i:other.item("GET",i)[0] for i in [victim,control,normal_id,file]}
    assert set(daily.values())=={410}
    archive,finished=published("latest-after-vault",10)
    assert not finished["active"] and set(finished["current"])=={victim,control,normal_id,file}
    assert finished["history"][:7]==state["history"]
    actual_old=recover_version(t.owner,t.secret,archive,t.pins,file,1,4,t.folder/"incremental-after-vault.bin")
    offline=recover_version(t.owner,t.secret,old,t.pins,file,1,4,t.folder/"offline-after-vault.bin")
    assert actual_old["sha256"]==offline["sha256"]==sha(content)
    sibling=manual_status(snap_b)
    assert sibling["available"] is False
    e["vaultScope"]=dict(preview=p,partial=half,previousBackend=before,replacementBackend=after,
        result=final,droppedFirstCompletedBody=True,droppedResultBody=True,requeryEqual=True,resubmittedHttp=denied[0],dailyAfterReconnect=daily,
        restoredLatest=finished,historicalArchiveFile=actual_old,offlineCopyFile=offline,remaining07Status=sibling)
    print("all scopes and independent readbacks verified",flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work",type=Path)
    parser.add_argument("evidence",type=Path)
    parser.add_argument("--empty-heads",action="store_true",help="additional retirement after the last item was purged")
    args=parser.parse_args()
    if not __debug__ or args.evidence.exists():
        raise ValueError("fresh output and enabled assertions required")
    folder=args.work.resolve()
    folder.mkdir(parents=True,exist_ok=False)
    with ExitStack() as ctx:
        t=Round(folder,"purge",ctx)
        t.project="kg-sp0608-"+secrets.token_hex(5)
        e=dict(story="SP06-08",startUTC=utc())
        print(t.project,flush=True)
        test(t,e,args.empty_heads)
    e["finishUTC"]=utc()
    e["verdicts"]=dict.fromkeys(("empty-heads",) if args.empty_heads else ("AC01","AC02","AC03"),"pass")
    args.evidence.parent.mkdir(parents=True,exist_ok=True)
    with args.evidence.open("x",encoding="utf8",newline="\n") as out:
        json.dump(e,out,indent=2,ensure_ascii=False)
        out.write("\n")
    print(e["verdicts"])


if __name__=="__main__":
    main()
