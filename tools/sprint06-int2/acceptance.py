"""End-to-end witness on one fresh Rancher project and a single chain of commits."""
import argparse
import csv
from contextlib import ExitStack
import hashlib
import importlib.util
import json
from pathlib import Path
import secrets
import subprocess
import sys
import time
from uuid import uuid4
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
LOCAL = ROOT/"core/infra/local"
SHARED = ROOT/"clients/shared"
sys.path[:0] = [str(p) for p in (LOCAL/"scoped-delete", LOCAL/"backup-deadline/acceptance",
                                  SHARED/"vault-export", SHARED/"import-csv")]
from verify import Round, until, utc, DOCKER, command, PY
from purge import overlay, selection, rpc, expected_intent
from install import run_install
from owner import provision, send, message, sign
from configure import public_config
from items import Items, active
from file_client import plan, upload, commit, open_version, recover_version, headers
from client import Client, profile_file
from export import Export, digest, wire
from convert import CsvExport
from native_reader import read_version
from stack import call
from cryptography.hazmat.primitives import serialization


def load_test(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT/relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


typed = load_test("accepted_typed_tests", "clients/shared/typed-items/acceptance.py")
purges = load_test("accepted_purge_tests", "core/infra/local/scoped-delete/acceptance.py")


def load(path):
    return json.loads(path.read_bytes())


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()


def inputs():
    reports = ROOT/"docs/reports"
    kit = reports/"sp06-int1/sp06-int1-local.zip"
    assert file_hash(kit) == load(reports/"sp06-int1/witness.json")["archiveSha256"]
    with ZipFile(kit) as z:
        for name in ("core/infra/local/persistent-stack/stack.py","core/infra/local/persistent-backup/install.py",
                     "core/infra/local/backup-deadline/acceptance/verify.py","core/infra/local/persistent-restore/native-read.mjs"):
            assert z.read(name) == (ROOT/name).read_bytes().replace(b"\r\n", b"\n")
    dirs = {"05":SHARED/"typed-items","06":LOCAL/"versioned-files","07":LOCAL/"manual-backup",
            "08":LOCAL/"scoped-delete","09":SHARED/"vault-export","10":SHARED/"import-csv"}
    sources = {str(p.relative_to(ROOT).as_posix()):digest(p.read_bytes().replace(b"\r\n",b"\n"))
               for folder in dirs.values() for p in folder.iterdir() if p.suffix in (".py",".mjs",".yaml")}
    return dict(kitSha256=file_hash(kit), sourceSha256LF=sources,
                reportSha256={k:file_hash(reports/("sp06-"+k)/"README.md") for k in dirs})


def pause_source(t, backup_roles):
    t.stack.compose("stop","-t","1")
    t.cc("stop","-t","1",*backup_roles)
    mounts = command(DOCKER+["ps","-q","--filter","volume="+t.c["volume"]]).splitlines()
    running = t.stack.compose("ps","-q").splitlines()
    assert mounts == running == []
    return dict(sourceVolumeMounts=len(mounts), runningSourceContainers=len(running), checkedUTC=utc())


def snapshot(t, cut):
    intent = ["kg-sensitive-intent-v1", t.c["identity"]["source"], t.c["vault"], t.owner.device,
              "manual-backup", t.c["vault"], cut, str(uuid4())]
    project = t.backup.c["project"]
    challenge = send(project,message(t.owner,"begin",intent))["result"]["challenge"]
    proof = sign(challenge,intent,t.secret,t.profile,t.keys,True)
    result = send(project,message(t.owner,"submit",intent,challenge,proof))
    assert result["ok"] and result["result"]["cut"] == cut
    return intent, result["result"]


def copy_manual(t, intent, name):
    dst = t.folder/name
    command(DOCKER+["cp", t.cc("ps","-q","manual")+":/state/snapshots/"+intent[-1],str(dst)])
    return dst


def record_read(t, archive, pin, row):
    rc = row["receipt"]
    args = (t.owner, t.secret, archive, pin, rc["id"], rc["version"], row["seq"])
    restored = recover_version(*args)
    assert restored["record"] == row["expected"]
    manifest = load(archive/"versions"/f"{row['seq']}.json")
    m = manifest["manifest"]
    assert (m["seq"],m["item"],m["version"],m["operation"],m["source"],m["vault"]) == (
        row["seq"],rc["id"],rc["version"],rc["operationId"],pin["source"],pin["vault"])
    item_obj, = [ref for ref in m["objects"] if ref["kind"]=="item"]
    assert item_obj["sha256"]==rc["ciphertextSha256"] and restored["manifest"]==manifest["sha256"]
    result = dict(seq=row["seq"],item=rc["id"],version=rc["version"],operation=rc["operationId"],
                  itemCipherSha256=rc["ciphertextSha256"], manifest=restored["manifest"],
                  expectedRecordSha256=digest(wire(row["expected"])), actualRecordSha256=digest(wire(restored["record"])),
                  state=restored["record"]["state"], authority=restored["authority"])
    if row["expected"].get("attachments"):
        dest=t.folder/("recovered-"+str(uuid4()))
        actual=recover_version(*args, dest)
        ref,=row["expected"]["attachments"]
        assert actual["manifest"]==result["manifest"] and dest.stat().st_size==ref["length"]
        assert actual["sha256"]==file_hash(dest)==ref["sha256"]==row["originalFileSha256"]
        result["file"] = dict(bytes=dest.stat().st_size, slot=ref["slot"], expected=row["originalFileSha256"], actual=file_hash(dest))
        dest.unlink()
    return result


def pinned(t, path, cut, checksum):
    manifest=load(path/"baselines"/f"{cut}.json")
    assert manifest["sha256"]==checksum and len(manifest["manifest"]["versions"])==cut
    return {**t.pins,"cut":cut,"baseline":checksum}


def inventory(t):
    live=[r["id"] for r in Items(t.other).list()]
    return sorted(live)


def init_data(t,e):
    t.prepare()
    e.update(run=t.project, deployment=t.study["deployment"], scope=t.study["scope"], engine=t.study["engine"],
             image=t.study["image"],sourceVolume=t.c["volume"],archiveVolume=t.study["archiveVolume"])
    t.owner.login(t.stack.admin("codes"))
    marker="I2-"+secrets.token_hex(12)
    fields=dict(title="Web "+marker,username=marker,password=marker+' "甲",',site="https://web.example.invalid/")
    first=t.owner.write(t.item,None,fields)
    t.history=[]
    def record(rc, value, **extra):
        t.history.append(dict(seq=len(t.history)+1,receipt=rc,expected=value,**extra))
    record(first,active("login",fields))
    init=run_install(t.backup.path,60,"install")
    assert init["cut"]==1 and init["signerSha256"]==t.study["pinsBeforeWrites"]["signerSha256"]
    _,path=t.archive("first")
    isolation=pause_source(t,["worker","snapshot","source-clock"])
    pin=pinned(t,path,1,init["baselineSha256"])
    opened=read_version(path,pin,dict(item=t.item,version=1,seq=1),t.c,t.file,t.secret)
    assert opened["fieldHashes"]=={k:digest(v.encode()) for k,v in fields.items()}
    e["initial"]=dict(backup=init,emptyCut=0,firstRead=opened,isolation=isolation)
    t.cc("start","worker","snapshot","source-clock")
    t.stack.compose("start")
    call([sys.executable,"-B",str(LOCAL/"versioned-files/files.py"),str(t.folder/"install"),"enable"])
    t.owner.login(t.stack.admin("codes"))
    t.other=typed.make_b(t.folder,t.c,t.secret,t.owner)
    typed.volume_cases.seed_paired_device(t.stack,t.other,t.item)
    a,b=Items(t.owner),Items(t.other)
    assert a.client.device!=b.client.device and b.get(t.item)["fields"]==fields
    changed={**fields,"password":fields["password"]+"乙"}
    second=b.modify(t.item,1,changed)
    assert a.get(t.item)["fields"]==b.get(t.item)["fields"]==changed
    record(second,active("login",changed))
    t.cc("stop","-t","1","worker")
    both=typed.race(a,b,t.item,2,changed,t.stack)
    t.cc("start","worker")
    winner=both["winner"]
    value=active("login",{**changed,"password":changed["password"]+winner})
    record(both["writes"][winner]["reply"],value)
    e["race"]=both
    t.alias={"web":t.item}
    details=[
        ("app-web","login",dict(title=marker+" App",site="https://app.example.invalid/",username=marker,password=marker+"!",notes="甲\n乙"),{"bundleID":"invalid.example.app"}),
        ("native-only","login",dict(title=marker+" native",site="app://invalid.example.only",username=marker,password=marker+"?"),{}),
        ("password","password",dict(title=marker+" 獨立密碼",password=marker),{}),
        ("contact","contact",dict(title=marker+" 人",email="a@example.invalid"),{}),
        ("address","address",dict(title=marker+" 地址",street="街道\n三樓"),{}),
        ("card","payment-card",dict(title=marker+" 卡",number="4111111111111111",expiry="04/34",holder="測試人",securityCode="007",issuer="測試發卡機構",notes="測試"),{}),
        ("note","secure-note",dict(title=marker+" 註",text='多行,"甲"\n乙'),{"memo":"合成資料"}),
    ]
    for alias,kind,fields,custom in details:
        rc=a.create(kind,fields,custom)
        t.alias[alias]=rc["id"]
        assert b.get(rc["id"])==dict(id=rc["id"],version=1,**active(kind,fields,custom))
        record(rc,active(kind,fields,custom))
    note=t.alias["note"]
    edited={"title":marker+" 註","text":'第二版,"值"\r\n第三行'}
    rc=b.modify(note,1,edited,{"memo":"合成資料"})
    assert b.get(note)==a.get(note) and a.get(note)["fields"]==edited
    record(rc,active("secure-note",edited,{"memo":"合成資料"}))
    files=[]
    for kind,sizes in [("identity",[4096]),("document",[65536,1048576])]:
        ident=t.alias[kind]=str(uuid4())
        for version,size in enumerate(sizes,1):
            writer,reader=(t.owner,t.other) if version==1 else (t.other,t.owner)
            selected=t.folder/"同名文件.bin"
            selected.write_bytes(secrets.token_bytes(size))
            expected=file_hash(selected)
            staged=t.folder/f"staged-{kind}-{version}"
            head=dict(schema="kagishiro-item-v1",state="active",type=kind,fields={"title":marker+kind},custom={"說明":"版本"+str(version)})
            body,private=plan(writer,ident,version-1 or None,head,selected,staged)
            upload(writer,ident,version,body["attachment"],staged)
            rc=purges.checked(commit(writer,ident,version,body))
            selected.unlink()
            opened=t.folder/"opened.bin"
            observed=open_version(reader,ident,version,opened)
            assert observed==private and expected==file_hash(opened)==private["attachments"][0]["sha256"]
            opened.unlink()
            record(rc,private,originalFileSha256=expected)
            files.append(dict(id=ident,version=version,bytes=size,sha256=expected,writer=writer.device,reader=reader.device))
    # B re-fetches the updated file as well, through the normal signed route.
    final_file=t.folder/"b-refetch.bin"
    open_version(t.other,t.alias["document"],2,final_file)
    assert file_hash(final_file)==files[-1]["sha256"]
    final_file.unlink()
    e["online"]=dict(deviceA=t.owner.device,deviceB=t.other.device,aliases=t.alias,files=files,
                     bRefetchSha256=files[-1]["sha256"], latestIds=inventory(t))
    assert set(e["online"]["latestIds"])==set(t.alias.values())


def export_data(t,e):
    t.keys=t.folder/"policy.wrapped"
    binding=provision(t.keys,t.profile,t.owner,t.secret)
    t.trust=t.folder/"public-trust.json"
    t.trust.write_bytes(wire(public_config(t.study["scope"]["source"],t.c["vault"],
                                          t.study["pinsBeforeWrites"]["signerSha256"],t.owner,binding)))
    t.owner.login(t.stack.admin("codes"))
    t.selected=t.folder/"owner-selected"
    t.selected.mkdir()
    t.corpus=t.folder/"encrypted-only"
    t.corpus.mkdir()
    encrypted=Export(t.owner,t.corpus/"vault.kgx")
    e["export"]=encrypted.save(t.secret,t.keys,True)
    e["export"]["output"]="encrypted-only/vault.kgx"
    e["export"]["sha256"]=file_hash(encrypted.output)
    spki=t.owner.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    t.signer=digest(spki)
    assert e["export"]["signerSha256"]==t.signer
    t.latest={}
    for row in t.history:
        rc=row["receipt"]
        t.latest[rc["id"]]=dict(id=rc["id"],version=rc["version"],**row["expected"])
    fields_map={"title":"Title","site":"URL","username":"Username","password":"Password","notes":"Notes",
                "holder":"Cardholder","number":"Card Number","expiry":"Expiry","securityCode":"Verification Number","text":"Notes"}
    e["csv"]={}
    for target in ("1password","apple-passwords"):
        path=t.selected/(target+".csv")
        denied=CsvExport(t.owner,path,target)
        before=sorted(p.name for p in t.selected.iterdir())
        try:
            denied.save(t.secret,t.keys,None)
        except ValueError as exc:
            assert str(exc)=="cancelled" and not path.exists() and sorted(p.name for p in t.selected.iterdir())==before
        else:
            raise AssertionError("cancel produced CSV")
        job=CsvExport(t.owner,path,target)
        receipt=job.save(t.secret,t.keys, digest(wire(job.preview)))
        assert file_hash(path)==receipt["sha256"]
        with path.open(encoding="utf8",newline="") as stream:
            reader=csv.DictReader(stream,strict=True)
            rows=list(reader)
            columns=reader.fieldnames
        incl={"web","app-web"} | ({"card","note"} if target=="1password" else set())
        assert len(rows)==len(incl)==receipt["rows"] and len(job.preview["mapping"])==len(t.alias)
        check=[]
        for alias,ident in t.alias.items():
            expected=t.latest[ident]
            observed,=[r for r in job.preview["mapping"] if r["id"]==ident]
            mapped={k:fields_map[k] for k in expected["fields"] if k in fields_map and alias in incl}
            assert observed["mapped"]==mapped and observed["version"]==expected["version"]
            assert observed["omittedFields"]==sorted(expected["fields"].keys()-mapped.keys())
            assert observed["omittedCustom"]==sorted(expected["custom"])
            assert [r["slot"] for r in observed["omittedAttachments"]]==[r["slot"] for r in expected.get("attachments",[])]
            if alias in incl:
                values={column:expected["fields"][k] for k,column in mapped.items()}
                assert rows[observed["csvRecord"]-2]=={k:values.get(k,"") for k in columns}
            else:
                assert observed["csvRecord"] is None and observed["skipReason"]
            check.append(dict(alias=alias,**observed))
        e["csv"][target]=dict(rows=len(rows),mappedFields=sum(len(x["mapped"]) for x in check),
                              sha256=receipt["sha256"],operation=receipt["operation"],mapping=check,
                              cancelledFilesAdded=0, targetReadback=None)


def manual_and_purge(t,e):
    cut=len(t.history)
    binding=run_install(t.backup.path,90,"install")
    assert binding["cut"]==cut
    t.backup.env.update(MANUAL_TRUST_FILE=str(t.trust),REGISTRY_VOLUME=t.study["directory"]["liveVolume"],
                        SOURCE_PROJECT=t.project,CONFIRM_TTL="60")
    t.backup.compose+=["-f",str(LOCAL/"manual-backup/compose.yaml")]
    t.cc("up","-d","--wait","manual","owner-channel")
    # Prevent creation of the final scheduled cut until both daily clients are offline.
    t.cc("stop","-t","1","snapshot")
    delete=overlay(t.stack,t.backup,t.trust,PURGE_COPY_RETENTION="90",PURGE_INTERVAL="1.5",PURGE_CONFIRM_TTL="60")
    delete("up","-d","--force-recreate","--wait","backend")
    for device in (t.owner,t.other):
        device.login(t.stack.admin("codes"))
    intent,receipt=snapshot(t,cut)
    t.manual=copy_manual(t,intent,"manual-offline-copy")
    t.manual_pin=pinned(t,t.manual,cut,receipt["baselineSha256"])
    e["manual"]=dict(operation=intent[-1],cut=cut,baseline=receipt["baselineSha256"],signer=binding["signerSha256"])
    def prepare(kind,target,version):
        sel,replacement=selection(t.owner,kind,target,version)
        prep=purges.checked(rpc(t.owner,"preview",dict(selection=sel)))
        policy=expected_intent(t.owner,sel,prep)
        proof=sign(prep["challenge"],policy,t.secret,t.profile,t.keys,True)
        return dict(operation=prep["operation"],selection=sel,replacement=replacement,challenge=prep["challenge"],proof=proof)
    def status(op):
        return purges.checked(rpc(t.owner,"status",{"operation":op}))
    def completed(op):
        return until(lambda:(s if (s:=status(op))["state"]=="completed" else None),"delete completion",150)
    def current_file():
        path=t.folder/("control-"+str(uuid4()))
        open_version(t.other,t.alias["document"],2,path)
        value=file_hash(path)
        path.unlink()
        assert value==e["online"]["bRefetchSha256"]
        return value
    doc=t.alias["document"]
    denied=[]
    for case in ("cancel","wrong-scope"):
        body=prepare("item",doc,2)
        op=body["operation"]
        if case=="cancel":
            purges.checked(rpc(t.owner,"cancel",{"operation":op}))
        else:
            body["selection"],_=selection(t.owner,"item",t.alias["card"],1)
        http,reply=rpc(t.owner,"submit",body)
        assert http==409 and reply["error"]=={"cancel":"confirmation-cancelled","wrong-scope":"scope-changed"}[case]
        assert status(op)["processed"]==0 and inventory(t)==e["online"]["latestIds"]
        denied.append(dict(case=case,http=http,reason=reply["error"],processed=0,bFileSha256=current_file()))
    body=prepare("item",doc,2)
    op=body["operation"]
    purges.checked(rpc(t.owner,"submit",body))
    partial=until(lambda:(s if 0<(s:=status(op))["processed"]<len(s["steps"]) else None),"partially completed job")
    old=delete("ps","-q","backend")
    delete("stop","-t","1","backend")
    delete("up","-d","--no-deps","--force-recreate","--wait","backend")
    new=delete("ps","-q","backend")
    assert old and new and old!=new
    for device in (t.owner,t.other):
        device.login(t.stack.admin("codes"))
    done=completed(op)
    again=rpc(t.owner,"submit",body)
    assert again==(409,{"error":"confirmation-accepted"}) and status(op)==done
    assert all(s["processed"]==1 for s in done["steps"]) and not done["pending"]
    route=f"/files/{doc}/2"
    assert t.other.item("GET",doc)[0]==410 and t.other.request("GET",route,headers=headers(t.other,"GET",route))[0]==410
    assert set(inventory(t))==set(t.alias.values())-{doc}
    assert Items(t.other).get(t.alias["card"])==t.latest[t.alias["card"]]
    e["purge"]=dict(refusals=denied,documentOperation=op,partial=partial,done=done,retryHttp=again[0],
                    containerBefore=old,containerAfter=new,secondaryItemHttp=410,secondaryFileHttp=410,
                    unselectedCardMatches=True,remainingIds=inventory(t))
    def append_deletes(operation, expected_ids):
        tail=[]
        for ident in expected_ids:
            data=typed.source_history(t.stack,ident)["feed"][-1]
            expected_op=digest(wire([operation,ident]))
            assert data["operation_id"]==expected_op and data["version"]==t.latest[ident]["version"]+1
            tail.append(dict(seq=data["seq"],receipt=dict(id=ident,version=data["version"],operationId=expected_op,
                             ciphertextSha256=data["ciphertext_sha256"]),expected={"schema":"kagishiro-item-v1","state":"deleted"}))
        for row in sorted(tail,key=lambda r:r["seq"]):
            assert row["seq"]==len(t.history)+1
            t.history.append(row)
    append_deletes(op,[doc])
    until(lambda:len(t.samples("archive-clock"))>=len(t.history)+1,"document tombstone archived")
    # Retire only the newly created synthetic Vault. Its retained managed snapshot is an explicit pending step.
    t.owner.login(t.stack.admin("codes"))
    vault=prepare("vault",t.c["vault"],len(t.history))
    accepted=purges.checked(rpc(t.owner,"submit",vault))
    protec,=[c for c in accepted["managedCopies"] if c["id"]==intent[-1]]
    assert protec["available"] and protec["selected"] and time.time()<protec["retainUntil"]
    protected=copy_manual(t,intent,"observed-during-retention")
    recovered=record_read(t,protected,t.manual_pin,next(r for r in t.history if r["receipt"]["id"]==doc and r["receipt"]["version"]==2))
    assert time.time()<protec["retainUntil"]
    observed=utc()
    append_deletes(vault["operation"],set(t.alias.values())-{doc})
    t.other.login(t.stack.admin("codes"))
    denied_ids={i:t.other.item("GET",i)[0] for i in t.alias.values()}
    assert set(denied_ids.values())=={410} and not inventory(t)
    # A fresh daily session also permits querying the durable administrative job after the wait.
    time.sleep(max(0,protec["retainUntil"]-time.time()+.2))
    t.owner.login(t.stack.admin("codes"))
    retired=completed(vault["operation"])
    manual_status=send(t.backup.c["project"],message(t.owner,"status",intent))
    path_gone=t.py("manual",f"from pathlib import Path; print(not Path('/state/snapshots/{intent[-1]}').exists())")
    assert path_gone=="True" and manual_status["ok"] and manual_status["result"]["available"] is False
    assert all(s["processed"]==1 for s in retired["steps"])
    e["retirement"]=dict(operation=vault["operation"],managedDuringRetention=protec,readBeforeExpiryUTC=observed,
                         managedRead=recovered,afterExpiryUTC=utc(),managedDirectoryGone=True,
                         originalBackupReceipt=manual_status["result"],processed=retired["processed"],
                         remaining=retired["pending"],dailyAfter=denied_ids,
                         incrementalPolicy=retired["incrementalArchive"],externalPolicy=retired["externalCopies"])


def offline_export(t):
    program = """
import hashlib,json,sys
from pathlib import Path
sys.path.insert(0,'/reader')
from archive import inspect,field_digests
q=json.load(sys.stdin)
file=Path('/input/vault.kgx')
manifest=inspect(file,q['password'],q['pin'])
files=[]
for item in manifest['records']:
    for ref in item.get('attachments',[]):
        content=inspect(file,q['password'],q['pin'],select_file=(item['id'],ref['slot']))
        files.append(dict(item=item['id'],version=item['version'],slot=ref['slot'],length=len(content),sha256=hashlib.sha256(content).hexdigest()))
denied={}
for case,path,password,pin in [('wrong-password',file,q['password']+'!',q['pin']),('wrong-signer',file,q['password'],'0'*64),
                               ('damaged-signature',Path('/input/damaged.kgx'),q['password'],q['pin'])]:
    try: inspect(path,password,pin)
    except ValueError as exc: denied[case]=str(exc)
    else: raise AssertionError(case)
print(json.dumps(dict(records=field_digests(manifest['records']),files=files,denied=denied,source=manifest['source'],vault=manifest['vault'])))
"""
    raw=bytearray((t.corpus/"vault.kgx").read_bytes())
    raw[-1]^=1
    (t.corpus/"damaged.kgx").write_bytes(raw)
    cmd=DOCKER+["run","--rm","--pull=never","--network","none","--read-only","-i",
                "-v",str(SHARED/"vault-export/archive.py")+":/reader/archive.py:ro",
                "-v",str(t.corpus)+":/input:ro",t.study["image"],PY,"-B","-c",program]
    output=subprocess.run(cmd,input=wire(dict(password=t.secret,pin=t.signer)),capture_output=True,check=True,timeout=100)
    actual=json.loads(output.stdout)
    # Build answers from pre-write fixtures independently of the reader's field_digests routine.
    expected=[]
    fs=[]
    for ident,r in sorted(t.latest.items()):
        fields={k:digest(v.encode()) for k,v in r["fields"].items()}
        custom=[dict(key=digest(k.encode()),value=digest(v.encode())) for k,v in sorted(r["custom"].items())]
        attachments=[]
        for ref in r.get("attachments",[]):
            attachments.append(dict(slot=ref["slot"],name=digest(ref["name"].encode()),bytes=ref["length"],sha256=ref["sha256"]))
            fs.append(dict(item=ident,version=r["version"],slot=ref["slot"],length=ref["length"],sha256=ref["sha256"]))
        expected.append(dict(id=ident,version=r["version"],type=r["type"],fields=fields,custom=custom,files=attachments))
    assert actual["records"]==expected and actual["files"]==fs and actual["source"]==t.study["scope"]["source"] and actual["vault"]==t.c["vault"]
    assert actual["denied"]=={"wrong-password":"wrong-password-or-record-authentication","wrong-signer":"untrusted-export-device",
                              "damaged-signature":"invalid-device-signature"}
    actual.update(network="none", mounts=["archive.py:ro","encrypted-only:ro"], expectedCleartextLedgerSha256=digest(wire(expected)))
    return actual


def final_reads(t,e):
    final_cut=len(t.history)
    until(lambda:len(t.samples("archive-clock"))==final_cut+1,"all tombstones delivered")
    # Close both online clients and public endpoints; only the background scheduler may create this final baseline.
    for device in (t.owner,t.other):
        device.token=None
        device.cookie=None
    t.stack.compose("stop","-t","1")
    t.cc("stop","-t","1","owner-channel","manual")
    assert not t.stack.compose("ps","-q") and not t.cc("ps","-q","owner-channel")
    closed=utc()
    catalog=json.loads(t.py("reader","from api import checked;print(checked('GET','/catalog').decode())"))
    assert final_cut not in catalog["baselines"]
    t.backup.env["BASELINE_SECONDS"]="2"
    t.cc("up","-d","--no-deps","--wait","snapshot")
    def scheduled():
        logs=t.cc("logs","--no-color","--no-log-prefix","snapshot")
        for line in logs.splitlines():
            if line.startswith("{"):
                event=json.loads(line)
                if event.get("scheduledCut")==final_cut:
                    return event
    event=until(scheduled,"scheduled final baseline",65)
    policy=json.loads(t.cc("exec","-T","snapshot",PY,"-B","/app/checkpoint.py","policy"))
    witness,=[rec for rec in policy if rec["cut"]==final_cut and rec["trigger"]=="scheduled"]
    inv,backup=t.archive("scheduled-final")
    pin=pinned(t,backup,final_cut,witness["digest"])
    assert inv["baselines"][str(final_cut)]["sha256"]==pin["baseline"]
    isolation=pause_source(t,["worker","snapshot","source-clock","manual","owner-channel"])
    e["schedule"]=dict(clientsClosedUTC=closed,cutAbsentBefore=True,ownerChannelContainers=0,event=event,
                       policy=witness,isolation=isolation)
    # Use a newly reopened encrypted profile for the offline reader. Both daily sessions remain closed.
    t.owner=Client(t.c,*profile_file(t.file,t.secret,t.c,False),t.c["caPem"])
    rows=[record_read(t,backup,pin,r) for r in t.history]
    assert len(set(r["operation"] for r in rows))==final_cut
    latest={r["item"]:r["state"] for r in rows}
    assert set(latest)==set(t.alias.values()) and set(latest.values())=={"deleted"}
    manual_reads=[record_read(t,t.manual,t.manual_pin,r) for r in t.history[:t.manual_pin["cut"]]]
    assert manual_reads==rows[:len(manual_reads)]
    e["scheduledVersionReads"]=rows
    e["manual"]["independentVersionReads"]=manual_reads
    e["export"]["offlineAfterRetirement"]=offline_export(t)
    for target,entry in e["csv"].items():
        path=t.selected/(target+".csv")
        with path.open(encoding="utf8",newline="") as f:
            assert len(list(csv.DictReader(f)))==entry["rows"]
        assert file_hash(path)==entry["sha256"]
        entry["readableAfterRetirement"]=True
    # Negative control: a new attempt to read the retained manual archive with the wrong secret must fail.
    r=t.history[t.manual_pin["cut"]-1]
    try:
        recover_version(t.owner,t.secret+"!",t.manual,t.manual_pin,r["receipt"]["id"],r["receipt"]["version"],r["seq"])
    except ValueError as exc:
        e["manual"]["wrongPassword"]=dict(delivered=0,reason=str(exc))
    else:
        raise AssertionError("wrong Master Password accepted")


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("evidence",type=Path)
    args=cli.parse_args()
    if args.evidence.exists() or not __debug__:
        raise ValueError("use a new evidence path with assertions enabled")
    project="kg-sp06int2-"+secrets.token_hex(5)
    folder=ROOT/".trial/sp06-int2"/project
    folder.mkdir(parents=True,exist_ok=False)
    e=dict(story="SP06-INT2",startedUTC=utc(),inputs=inputs())
    with ExitStack() as cleanup:
        t=Round(folder,"int2",cleanup)
        t.project=project
        for name,fn in [("empty installation and two-device edits",init_data),("full and compatible exports",export_data),
                        ("manual recovery and confirmed deletion",manual_and_purge),("isolated verification",final_reads)]:
            print(t.project,name,flush=True)
            fn(t,e)
            (folder/"progress.json").write_bytes(wire(e))
    assert not command(DOCKER+["ps","-aq","--filter","name="+project])
    # Docker may skip a backup volume during down while the purge backend still holds its reference.
    # Remove only volumes positively identified by this run's random Compose project labels.
    for label in (project,project+"-backup"):
        volumes=command(DOCKER+["volume","ls","-q","--filter","label=com.docker.compose.project="+label]).splitlines()
        for vol in volumes:
            assert vol.startswith(project) and not command(DOCKER+["ps","-aq","--filter","volume="+vol])
            command(DOCKER+["volume","rm",vol])
    assert not [v for v in command(DOCKER+["volume","ls","-q"]).splitlines() if v.startswith(project)]
    e.update(finishedUTC=utc(),testContainersRemaining=0,testVolumesRemaining=0,
             verdicts=dict(AC01="pass",AC02="pass",AC03="partial-target-imports-pending"))
    args.evidence.parent.mkdir(parents=True,exist_ok=True)
    with args.evidence.open("x",encoding="utf8",newline="\n") as f:
        json.dump(e,f,ensure_ascii=False,indent=2)
        f.write("\n")
    print(e["verdicts"])


if __name__=="__main__":
    main()
