"""Run SP06-01 with disposable synthetic clients; retain only non-secret evidence."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import socket
import subprocess
import sys
import time
import jwt
from datetime import datetime, timezone
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from client import Client, FIELDS, jwk, profile_file
from stack import DIGEST, HERE, Stack, call


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def record(path, value):
    with path.open("x",encoding="utf8") as out:
        json.dump(value,out,ensure_ascii=False,indent=2)
        out.write("\n")


def run(args):
    folder=args.output.resolve()
    folder.mkdir(parents=True,exist_ok=False)
    deployment=folder/"installation"
    lifecycle=[sys.executable,"-B",str(HERE/"stack.py")]
    profile_path=folder/"owner.encrypted.json"
    master=secrets.token_urlsafe(28)
    env={**os.environ,"PYTHONUTF8":"1"}
    project="kg-sp0601-"+secrets.token_hex(5)
    port=args.port
    if not port:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1",0))
            port=probe.getsockname()[1]

    def cli(op,*more,ok=True,location=deployment):
        proc=subprocess.run(lifecycle+[op,str(location),*more],capture_output=True,encoding="utf8",env=env)
        if ok:
            if proc.returncode:
                raise RuntimeError(f"{op}: {proc.stderr.strip()[-750:]}")
            return json.loads(proc.stdout)
        if proc.returncode==0:
            raise AssertionError("unexpected activation")
        return proc.stderr.strip().splitlines()[-1]

    started=now()
    initial=cli("install","--project",project,"--context",args.context,"--port",str(port))
    conf=json.loads((deployment/"deployment.json").read_text(encoding="utf8"))
    stack=Stack(conf)
    assert all(s["restart"]=="unless-stopped" and s["health"]=="healthy" for s in initial["topology"])
    initial_state=stack.admin("state")
    assert initial_state["counts"]==[0,0,0,0]
    engine=call(stack.docker+["info","--format","{{.OperatingSystem}} / {{.ServerVersion}} / {{.ID}}"])
    report={"story":"SP06-01","started":started,"host":platform.platform(),"engine":engine,
            "compose":call(stack.docker+["compose","version","--short"]),"initial":initial,"initialCounts":initial_state["counts"]}

    def owner(op,*extra,fields=None):
        codes=stack.admin("codes")
        body={"codes":codes,"master":master}
        if fields: body["fields"]=fields
        proc=subprocess.run([sys.executable,"-B",str(HERE/"client.py"),op,str(deployment),str(profile_path),
                            "--input-json",*extra],input=json.dumps(body),capture_output=True,encoding="utf8",env=env)
        if proc.returncode:
            raise RuntimeError(proc.stderr[-650:])
        return json.loads(proc.stdout)

    report["owner"]=owner("enroll")
    item=str(uuid4())
    values=[{k:secrets.token_hex(14) for k in FIELDS} for _ in range(2)]
    expected=[{k:hashlib.sha256(v.encode()).hexdigest() for k,v in row.items()} for row in values]
    report["expectedFieldsSha256"]=expected
    report["receipts"]=[owner("put","--item",item,fields=values[0]),
                        owner("put","--item",item,"--previous","1",fields=values[1])]

    def verify_read():
        row=owner("get","--item",item)
        assert row["id"]==item and row["version"]==2 and row["fieldsSha256"]==expected[1]
        assert row["ciphertextSha256"]==report["receipts"][1]["ciphertextSha256"]
        return row

    report["independentClientRead"]=verify_read()
    owner_profile,key=profile_file(profile_path,master,conf,False)
    active=Client(conf,owner_profile,key,conf["caPem"])
    def no_proof():
        active.login(stack.admin("codes"))
        missing={}
        for method in ("GET","PUT"):
            status,msg=active.item(method,item,proof=False,body={} if method=="PUT" else None)
            assert status==403 and "ciphertext" not in msg
            missing[method]={"status":status,"error":msg["error"]}
        return missing
    report["noDeviceProof"]=no_proof()
    # Supply a previously paired synthetic public key to the dedicated acceptance project only.
    # All subsequent identity, item and revocation decisions use the same deployed normal routes.
    bprofile,bkey=profile_file(folder/"other.encrypted.json",master,conf,True)
    other=Client(conf,bprofile,bkey,conf["caPem"])
    public=other.key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.CompressedPoint).hex()
    seed=("import sqlite3,sys; db=sqlite3.connect('/data/enrollment.sqlite');"
          "db.execute(\"ATTACH DATABASE '/data/devices.sqlite' AS registry\");db.execute('BEGIN IMMEDIATE');"
          "row,=db.execute('SELECT result FROM vaults');"
          "db.execute(\"INSERT INTO registry.devices VALUES(?,?,?,CURRENT_TIMESTAMP,NULL,'active')\",(sys.argv[1],'Synthetic B','cli'));"
          "db.execute('INSERT INTO paired_devices VALUES(?,?,?,?,?,1)',(sys.argv[1],bytes.fromhex(sys.argv[2]),sys.argv[1],row[0],'synthetic-previous-pair'));db.commit()")
    stack.compose("exec","-T","backend","/usr/bin/python3","-Bc",seed,other.device,public)
    other.login(stack.admin("codes"))
    status,positive=other.item("GET",item)
    assert status==200 and positive["ciphertextSha256"]==report["receipts"][1]["ciphertextSha256"]
    active.post("/login",{**stack.admin("codes"),"device":active.device})
    intent=active.post("/prepare",{"action":"revoke","target":other.device,"name":"","op":str(uuid4())})
    signed=jwt.encode({"iss":active.device,"aud":active.origin,"iat":int(time.time()),
                       "exp":intent["expires"],"intent":intent},active.key,algorithm="ES256",
                      headers={"typ":"device-management+jwt","jwk":jwk(active.key.public_key())})
    revoked=active.post("/apply",{"nonce":intent["nonce"],"proof":signed})
    report["revocation"]={"device":other.device,"previouslyAuthorized":status,"receipt":revoked["receipt"]}

    def denied():
        observed={}
        for method in ("GET","PUT"):
            st,val=other.item(method,item,body={} if method=="PUT" else None)
            assert st==403 and "ciphertext" not in val
            observed[method]={"status":st,"error":val["error"]}
        ident=other.post("/identity/login",{**stack.admin("codes"),"device":other.device})["id_token"]
        from protocol import make_proof
        st,err=other.request("POST","/session/open",{"id_token":ident},
                             {"DPoP":make_proof(other.key,"POST",other.origin+"/session/open",ident)})
        assert st==403 and err.get("error")=="device-revoked"
        observed["freshSession"]={"status":st,"error":err["error"]}
        return observed

    report["beforeRestartDenials"]=denied()
    report["registeredBefore"]=stack.admin("state")
    cli("stop")
    wrong={}
    for name,char,val in (("wrong-vault","vault","vault-"+secrets.token_hex(10)),
                          ("wrong-volume","volume",project+"_inbox")):
        location=folder/name
        location.mkdir()
        record(location/"deployment.json",{**conf,char:val})
        wrong[name]=cli("up",location=location,ok=False)
        assert "mismatch" in wrong[name] or "missing" in wrong[name],wrong[name]
        assert not stack.compose("ps","--status","running","-q","gateway")
    report["preflightRejectedWhileStopped"]=wrong
    resumed=cli("up")
    twice=cli("up")
    assert [s["container"] for s in resumed["topology"]]==[s["container"] for s in twice["topology"]]
    rebuilt=cli("recreate")
    for a,b in zip(twice["topology"],rebuilt["topology"]):
        assert a["container"]!=b["container"] and a["mounts"]==b["mounts"]
    for k in ("project","volume","vault","source","deployment","caSha256","packageSha256","image"):
        assert initial[k]==rebuilt[k]==resumed[k]==twice[k]
    report.update(resumed=resumed,repeatedUp=twice,recreated=rebuilt,afterRecreateRead=verify_read(),
                  afterRecreateDenials=denied(),afterRecreateNoProof=no_proof(),registeredAfter=stack.admin("state"))
    assert report["registeredBefore"]==report["registeredAfter"] and report["registeredAfter"]["counts"]==[1]*4
    report["engineRestart"]={"verdict":"not-run","reason":"shared Rancher engine; no restart requested in this run"}
    if args.engine_witness:
        record(folder/"ready-for-engine-restart.json",{"project":project,"port":port,"at":now(),"engine":engine})
        deadline=time.monotonic()+900
        first_down=None
        auto_up=None
        while time.monotonic()<deadline:
            result=subprocess.run(stack.docker+["info","--format","{{.ID}}"],capture_output=True,timeout=15)
            if result.returncode and not first_down:
                first_down=now()
                record(folder/"engine-offline-observed.json",{"at":first_down})
            if result.returncode==0 and first_down:
                if auto_up is None:
                    auto_up=time.monotonic()
                try:
                    auto=stack.status()
                    if all(x["health"]=="healthy" for x in auto["topology"]):
                        break
                except (RuntimeError,ValueError):
                    pass
            time.sleep(.5)
        else:
            raise RuntimeError("independent engine did not complete offline/online health cycle")
        recovered=verify_read()
        for last,actual in zip(rebuilt["topology"],auto["topology"]):
            assert last["container"]==actual["container"] and last["started"]!=actual["started"] and last["mounts"]==actual["mounts"]
        report["engineRestart"]={"verdict":"passed","observedOffline":first_down,"readableAt":now(),
                                "secondsFromFirstEngineReturnToRead":round(time.monotonic()-auto_up,3),
                                "autoRecovered":auto,"read":recovered,"denials":denied(),"missingProof":no_proof()}
    report["finished"]=now()
    record(folder/"evidence.json",report)
    print(json.dumps({k:report[k] for k in ("story","started","finished")}),flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    parser.add_argument("--port",type=int,default=0)
    parser.add_argument("--context",default="default")
    parser.add_argument("--engine-witness",action="store_true")
    run(parser.parse_args())
