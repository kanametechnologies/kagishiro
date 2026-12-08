"""Two independent Rancher histories. No original source is mounted by recovery operations."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import socket
import sys
import time
from uuid import uuid4
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import recover
from recover import BACKUP, DIGEST, PY, Recovery, Stack, cmd, read, result
from client import Client, FIELDS, decode, encode, jwk, make_proof, packet, profile_file
sys.path.insert(0,str(BACKUP.parent/"persistent-restore"))
from native_reader import LocalVerifier, read_version


def wire(x):
    return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()


def sha(x):
    return hashlib.sha256(x).hexdigest()


def write(path,data):
    with path.open("x",encoding="utf8") as out:
        json.dump(data,out,indent=2)


def b64(x):
    return base64.b64encode(x).decode()


def utc():
    from datetime import datetime,timezone
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def attach(stack,cli,item,version):
    # Fixed pre-disaster SP04 attachment material, populated before the backup worker starts.
    name="file-"+str(version)
    aad={"kind":"attachment","source":stack.c["identity"]["source"],"vault":stack.c["vault"],"item":item,
         "version":version,"name":name,"revision":version}
    key=HKDF(algorithm=hashes.SHA256(),length=32,salt=b"",info=b"kagishiro-backup-attachment-v1").derive(cli.raw)
    plain=secrets.token_bytes(257*version)
    nonce=secrets.token_bytes(12)
    data=nonce+AESGCM(key).encrypt(nonce,plain,wire(aad))
    ref={"kind":"attachment","name":name,"revision":version,"sha256":sha(data),"size":len(data)}
    populate="""import sqlite3,sys,json,base64
from pathlib import Path
r=json.loads(sys.argv[1]); d=Path('/data/objects'); d.mkdir(exist_ok=True)
(d/r['sha256']).write_bytes(base64.b64decode(sys.argv[2]))
db=sqlite3.connect('/data/enrollment.sqlite'); result,key=db.execute('SELECT result,envelope FROM vaults').fetchone()
db.execute('CREATE TABLE IF NOT EXISTS attachment_version_materials(vault_result TEXT,item_id TEXT,version INTEGER,refs_json BLOB NOT NULL,keywrap BLOB NOT NULL,PRIMARY KEY(vault_result,item_id,version))')
db.execute('INSERT INTO attachment_version_materials VALUES(?,?,?,?,?)',(result,sys.argv[3],r['revision'],json.dumps([r],sort_keys=True,separators=(",",":")).encode(),key));db.commit()"""
    stack.compose("exec","-T","backend",PY,"-Bc",populate,json.dumps(ref),b64(data),item)
    return {"name":name,"length":len(plain),"sha256":sha(plain)}


def seed_paired_device(s,other,item):
    public=other.key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.CompressedPoint).hex()
    seed="""import sqlite3,sys
db=sqlite3.connect('/data/enrollment.sqlite'); db.execute("ATTACH DATABASE '/data/devices.sqlite' AS registry");db.execute('BEGIN IMMEDIATE')
result,=db.execute('SELECT result FROM vaults').fetchone()
db.execute("INSERT INTO registry.devices VALUES(?,?,?,CURRENT_TIMESTAMP,NULL,'active')",(sys.argv[1],'Synthetic B','cli'))
db.execute('INSERT INTO paired_devices VALUES(?,?,?,?,?,1)',(sys.argv[1],bytes.fromhex(sys.argv[2]),sys.argv[1],result,'test-pair'));db.commit()"""
    s.compose("exec","-T","backend",PY,"-Bc",seed,other.device,public)
    other.login(s.admin("codes"))
    assert other.item("GET",item)[0]==200


def revoke_device(s,owner,other):
    owner.post("/login",{**s.admin("codes"),"device":owner.device})
    intent=owner.post("/prepare",{"action":"revoke","target":other.device,"name":"","op":str(uuid4())})
    proof=jwt.encode({"iss":owner.device,"aud":owner.origin,"iat":int(time.time()),"exp":intent["expires"],"intent":intent},
                     owner.key,algorithm="ES256",headers={"typ":"device-management+jwt","jwk":jwk(owner.key.public_key())})
    return owner.post("/apply",{"nonce":intent["nonce"],"proof":proof})["receipt"]


def pair_and_revoke(s,owner,other,item):
    seed_paired_device(s,other,item)
    return revoke_device(s,owner,other)


def denied_session(s,cli):
    ident=cli.post("/identity/login",{**s.admin("codes"),"device":cli.device})["id_token"]
    status,msg=cli.request("POST","/session/open",{"id_token":ident},{"DPoP":make_proof(cli.key,"POST",cli.origin+"/session/open",ident)})
    assert (status,msg.get("error"))==(403,"device-revoked")
    return {"status":status,"reason":msg["error"],"device":cli.device}


def audit_volume(r,vol):
    audit="""import hashlib,json
from pathlib import Path
def f(p):
 with p.open('rb') as h: return hashlib.file_digest(h,'sha256').hexdigest()
root=Path('/audit'); print(json.dumps({p.relative_to(root).as_posix():(str(p.readlink()) if p.is_symlink() else f(p)) for p in root.rglob('*') if p.is_file() or p.is_symlink()}))"""
    rows=json.loads(r.docker("run","--rm","--network","none","--read-only","--mount",
              "type=volume,source="+vol+",target=/audit,readonly",DIGEST,PY,"-Bc",audit))
    return {"files":len(rows),"digest":sha(wire(rows))}


def run(folder, gap):
    folder.mkdir(parents=True,exist_ok=False)
    project="kg-sp0603b-"+secrets.token_hex(5)
    setup=folder/"deployment"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    boot=json.loads(result(cmd([sys.executable,"-B",recover.STACK/"stack.py","install",setup,"--project",project,"--port",port])))
    conf=read(setup/"deployment.json")
    original=conf["volume"]
    s=Stack(conf)
    master=secrets.token_urlsafe(30)
    profile=folder/"owner.encrypted.json"
    params=profile_file(profile,master,conf,True)
    owner=Client(conf,*params,conf["caPem"])
    other=Client(conf,*profile_file(folder/"other.encrypted.json",master,conf,True),conf["caPem"])
    owner.enroll(s.admin("codes"))
    owner.login(s.admin("codes"))
    item=str(uuid4())
    ops=[]
    expected={}
    atts={}
    for v in (1,2):
        fields={k:secrets.token_hex(16) for k in FIELDS}
        expected[v]={k:sha(w.encode()) for k,w in fields.items()}
        ops.append(owner.write(item,v-1 or None,fields))
        atts[v]=attach(s,owner,item,v)
    revoked=pair_and_revoke(s,owner,other,item)
    bconf={"project":project+"-b","sourceVolume":original,"archiveVolume":project+"_archive","database":"enrollment.sqlite",
           "sourceId":boot["source"],"vaultId":boot["vault"],"retentionSeconds":3600,"baselineSeconds":300}
    bp=folder/"backup.json"
    write(bp,bconf)
    initial=json.loads(result(cmd([sys.executable,"-B",BACKUP/"install.py","install",bp])))
    assert initial["cut"]==2
    replacement=project+"_recovered"
    r=Recovery(setup,bp,owner.device,2,replacement)
    prep=r.worker("prepare")
    portable=folder/"backup-fixed"
    inventory=r.exports(portable)
    fixed={k:inventory[k] for k in ("versions","baselines","signer")}
    base=inventory["baselines"]["2"]["sha256"]
    key=(portable/"signer.pub").read_bytes()
    assert base==initial["baselineSha256"] and sha(key)==initial["signerSha256"]
    vpub=b64(owner.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))
    extended=[]
    events=[]
    with LocalVerifier(folder,project+"-verifier",project+"_registry",vpub,boot["source"],boot["vault"],1,1800) as verifier:
        pins={**verifier,"archivePublic":b64(key),"source":boot["source"],"vault":boot["vault"],"cut":2,"baseline":base}
        events.append([utc(),"trusted-verifier-and-destination-pinned-before-cutover"])
        if gap:
            r.backup_compose("stop","worker","snapshot")
            owner.login(s.admin("codes"))
            fields={k:secrets.token_hex(16) for k in FIELDS}
            ops.append(owner.write(item,2,fields))
            assert owner.read(item)["fields"]==fields
        fenced=r.detach()
        events.append([utc(),"original-gateway-stopped-and-source-unmounted"])
        before=audit_volume(r,original)
        def mounts_left():
            return r.docker("ps","-aq","--filter","volume="+original).splitlines()
        assert not mounts_left()
        def source_closed():
            with socket.socket() as sock:
                sock.settimeout(1)
                return sock.connect_ex(("127.0.0.1",port))!=0
        assert source_closed()
        negative=[]
        def reject(case,action,why):
            try: action()
            except ValueError as err:
                assert why in str(err),(case,str(err))
                assert source_closed()
                negative.append({"case":case,"reason":str(err),"gatewayClosed":True})
            else: raise AssertionError("expected rejection: "+case)
        saved=r.c["vault"]
        r.c["vault"]="wrong-vault"
        reject("wrong-vault",lambda:r.worker("preview",portable),"scope mismatch")
        r.c["vault"]=saved
        broken=folder/"incomplete"
        shutil.copytree(portable,broken)
        missing=next(o["sha256"] for o in inventory["versions"]["2"]["objects"] if o["kind"]=="attachment")
        (broken/"objects"/missing).unlink()
        reject("signed-manifest-missing-object",lambda:r.worker("preview",broken),"missing or corrupt attachment")
        def available(value):
            r.docker("run","--rm","--network","none","--mount","type=volume,source="+project+"_registry,target=/registry",
                     DIGEST,PY,"-Bc","import sqlite3;d=sqlite3.connect('/registry/devices.sqlite');d.execute('UPDATE authority_availability SET live=?',("+str(value)+",));d.commit()")
        available(0)
        try: reject("unavailable-current-authorization",lambda:r.worker("preview",portable),"authority unavailable")
        finally: available(1)
        preview=r.worker("preview",portable)
        assert preview["recoverableCut"]==2 and preview["trustedSourceHead"]==(3 if gap else 2)
        assert preview["mode"]==("read-only" if gap else "read-write")
        events.append([utc(),"confirmed-preview-"+preview["confirmSha256"]])
        badconfirm="0"*64
        reject("wrong-confirmation",lambda:r.activate(portable,badconfirm),"confirmation differs")
        partial=r.activate(portable,preview["confirmSha256"],1)
        partial_count=int(r.docker("run","--rm","--network","none","--mount","type=volume,src="+replacement+",dst=/target,readonly",
                      DIGEST,PY,"-Bc","import sqlite3;print(sqlite3.connect('file:/target/enrollment.build?mode=ro',uri=True).execute('SELECT count(*) FROM item_versions').fetchone()[0])"))
        assert partial_count==1 and source_closed() and not mounts_left()
        events.append([utc(),"interrupted-process-no-gateway-one-durable-staging-row"])
        volume_commit=r.worker("restore",portable,preview["confirmSha256"])
        assert source_closed() and read(setup/"deployment.json")["volume"]==original
        events.append([utc(),"durable-volume-switch-before-updating-host-config"])
        reject("different-confirmation-after-commit",lambda:r.activate(portable,badconfirm),"another cut already committed")
        restored=r.activate(portable,preview["confirmSha256"])
        assert restored["alreadyCommitted"] and volume_commit["confirmed"]==restored["confirmed"]
        events.append([utc(),"replacement-only-activated"])
        assert restored["restoredEvents"]==2 and restored["activeVolume"]==replacement and not mounts_left()
        fresh=Stack(read(setup/"deployment.json"))
        rejected=denied_session(fresh,other)
        new=Client(fresh.c,*profile_file(profile,master,fresh.c,False),fresh.c["caPem"])
        new.login(fresh.admin("codes"))
        row=new.read(item)
        fields={k:sha(w.encode()) for k,w in row["fields"].items()}
        assert row["version"]==2 and fields==expected[2]
        modes={"readV2":{"version":row["version"],"ciphertext":row["ciphertextSha256"],"fields":fields}}
        if gap:
            header=new.profile["header"]
            alt=encode(["login",*[secrets.token_hex(15) for _ in FIELDS]])
            encrypted=encode(packet(header,"record",item,3,new.raw,decode(header[-1]),alt))
            operation=str(uuid4())
            status,msg=new.item("PUT",item,body={"operationId":operation,"expectedVersion":2,"ciphertext":b64(encrypted)})
            assert (status,msg["error"])==(409,"recovery-history-gap-read-only")
            assert new.read(item)["version"]==2
            modes["writeDenied"]={"status":status,"reason":msg["error"],"expectedVersion":2,"attemptedVersion":3,
                                  "operation":operation,"ciphertextSha256":sha(encrypted),"versionAfterDenial":2}
        else:
            bnew=folder/"replacement-backup.json"
            r.rebind_backup(bnew)
            values={k:secrets.token_hex(16) for k in FIELDS}
            expected[3]={k:sha(v.encode()) for k,v in values.items()}
            new.login(fresh.admin("codes"))
            ops.append(new.write(item,2,values))
            assert new.read(item)["fields"]==values
            verified=json.loads(result(cmd([sys.executable,"-B",BACKUP/"install.py","install",bnew])))
            assert verified["cut"]==3 and verified["signerSha256"]==initial["signerSha256"]
            final=folder/"backup-v3"
            r.exports(final)
            # Keep the pre-disaster cut-2 pin and verify the v3 increment through 03A.
            for v in (2,3):
                verdict=read_version(final,pins,{"seq":v,"item":item,"version":v},fresh.c,profile,master)
                assert verdict["fieldHashes"]==expected[v]
                assert verdict["attachments"]==([atts[2]] if v==2 else [])
                extended.append(verdict)
            modes.update(v3ReadAfterWrite=True,backupCut3=verified)
        db=fresh.compose("exec","-T","backend",PY,"-Bc","import sqlite3,json;d=sqlite3.connect('/data/enrollment.sqlite'); print(json.dumps(d.execute('SELECT seq,item_id,version,operation_id,ciphertext_sha256 FROM item_backup_feed ORDER BY seq').fetchall()))")
        committed=json.loads(db)
        assert len(committed)==(2 if gap else 3) and len({i[3] for i in committed})==len(committed)
        for i,entry in enumerate(committed):
            assert entry==[i+1,item,i+1,ops[i]["operationId"],ops[i]["ciphertextSha256"]]
        # Try actual stale SP06-01 activation: preflight must refuse without replacing the live gateway.
        stale=folder/"stale";stale.mkdir();write(stale/"deployment.json",conf)
        denied=cmd([sys.executable,"-B",recover.STACK/"stack.py","up",stale])
        assert denied.returncode and "source fencing mismatch" in denied.stderr and not mounts_left()
        last=audit_volume(r,original)
        assert last==before
        active=fresh.status()
        pubs=[x for x in active["topology"] if x["ports"]]
        assert len(pubs)==1 and pubs[0]["role"]=="gateway"
        events.append([utc(),"original-audited-read-only-original-mount-count-zero"])
        data={"story":"SP06-03B","case":"gap" if gap else "complete","rancher":r.docker("info","--format","{{.OperatingSystem}} / {{.ServerVersion}}"),"digest":DIGEST,
              "project":project,"original":original,"replacement":replacement,"initialDeployment":boot["deployment"],"scope":{"source":boot["source"],"vault":boot["vault"]},
              "inputInventory":fixed,"prepared":prep,"pinnedReaderBeforeLoss":pins,"precutReceipts":ops,
              "revocation":revoked,"owner":owner.device,"timeline":events,"originalFence":fenced,"negative":negative,
              "preview":preview,"partial":{**partial,"durableRows":partial_count,"gatewayClosed":True},"restored":restored,
              "revokedSession":rejected,"fieldsAndReadback":modes,"originalHashBefore":before,"originalHashAfter":last,
              "originalMountsAfter":mounts_left(),"staleConfig":"source fencing mismatch","singlePublishedGateway":pubs[0],
              "expectedFieldDigests":expected,"expectedAttachments":atts,"databaseRows":committed,"independentReads":extended}
    fresh.compose("down")
    r.backup_compose("down")
    return data


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("work",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("--case",choices=["gap","complete"],required=True)
    args=p.parse_args()
    write(args.output,run(args.work,args.case=="gap"))
    print("passed",args.case)
