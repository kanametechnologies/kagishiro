"""Preview, confirm and inspect a local deletion using the original Owner device."""
import argparse
import base64
import getpass
import hashlib
import json
from pathlib import Path
import sys
import time

HERE=Path(__file__).resolve().parent
LOCAL=HERE.parent
ROOT=LOCAL.parents[2]
sys.path[:0]=[str(LOCAL/"manual-backup"),str(LOCAL/"versioned-files"),str(ROOT/"clients/shared/typed-items"),
              str(LOCAL/"persistent-stack"),str(LOCAL/"backup-deadline")]
from owner import sign
from client import Client, profile_file, make_proof, packet, decode, encode
from items import Items
from ops import Backup
from stack import Stack, FILES, call, check_package, locked


def overlay(stack,backup,trust,**settings):
    args=stack.docker+["compose","-p",stack.c["project"]]
    for path in [*FILES,HERE/"compose.yaml"]:
        args.extend(["-f",str(path)])
    env={**stack.env,"PURGE_TRUST_FILE":str(trust.resolve()),"PURGE_BACKUP_PROJECT":backup.c["project"],
         "PURGE_COPY_RETENTION":str(backup.c["retentionSeconds"]),**settings}
    return lambda *command:call(args+list(command),env=env)


def rpc(client,verb,body):
    path="/purge/"+verb
    return client.request("POST",path,body,{"Authorization":"DPoP "+client.token,
        "DPoP":make_proof(client.key,"POST",client.origin+path,client.token)})


def expected_intent(client, select, prepared):
    plan=prepared["preview"]
    identity=client.config["identity"]
    if plan["selection"]!=select or (plan["source"],plan["vault"])!=(identity["source"],identity["vault"]):
        raise ValueError("preview differs from requested deployment or selection")
    canonical=json.dumps(plan,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
    return ["kg-sensitive-intent-v1",identity["source"],identity["vault"],client.device,"permanent-delete",
            hashlib.sha256(canonical).hexdigest(),select["version"],prepared["operation"]]


def selection(client,kind,target,version):
    select=dict(kind=kind,target=target,version=version)
    if kind in ("item","vault"):
        if kind=="item":
            records=[(target,version)]
        else:
            code,inventory=rpc(client,"inventory",{})
            if code!=200:
                raise ValueError(inventory)
            records=inventory["heads"].items()
        sealed={}
        head=client.profile["header"]
        for item,current in records:
            value=encode(packet(head,"record",item,current+1,client.raw,decode(head[-1]),
                                encode({"schema":"kagishiro-item-v1","state":"deleted"})))
            sealed[item]=value
        select["tombstoneSha256"]={i:hashlib.sha256(v).hexdigest() for i,v in sealed.items()}
        return select,{i:base64.b64encode(v).decode() for i,v in sealed.items()}
    if kind!="attachment":
        return select,""
    record=Items(client).get(target)
    if record["version"]!=version or len(record.get("attachments",[]))!=1:
        raise ValueError("one current attachment required")
    head=client.profile["header"]
    updated={key:record[key] for key in ("schema","state","type","fields","custom")}
    sealed=encode(packet(head,"record",target,version+1,client.raw,decode(head[-1]),encode(updated)))
    select.update(slot=record["attachments"][0]["slot"],replacementSha256=hashlib.sha256(sealed).hexdigest())
    return select,base64.b64encode(sealed).decode()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("deployment",type=Path,help="SP06-01 installation directory")
    sub=p.add_subparsers(dest="action",required=True)
    for action in ("enable","stop","recreate"):
        lifecycle=sub.add_parser(action)
        lifecycle.add_argument("backup",type=Path)
        lifecycle.add_argument("public_trust",type=Path,help="SP06-07 pinned public-trust.json")
    for cmd in ("inventory","remove","status"):
        q=sub.add_parser(cmd)
        q.add_argument("profile",type=Path)
        if cmd=="status":
            q.add_argument("operation")
        elif cmd=="remove":
            q.add_argument("wrapped_policy_key",type=Path)
            q.add_argument("kind",choices=["item","attachment","backup","vault"])
            q.add_argument("target")
            q.add_argument("version",type=int,help="exact current item version or backup/Vault cut")
    args=p.parse_args()
    config=json.loads((args.deployment/"deployment.json").read_bytes())
    if args.action in ("enable","stop","recreate"):
        backup=Backup(args.backup)
        if args.action!="stop":
            backup.verify_binding()
        trust=json.loads(args.public_trust.read_bytes())
        if (trust["source"],trust["vault"],trust["archiveSha256"],backup.c["sourceVolume"])!=(
            config["identity"]["source"],config["vault"],backup.binding()["signerSha256"],config["volume"]):
            raise ValueError("wrong source/backup/trust binding")
        stack=Stack(config)
        check_package()
        compose=overlay(stack,backup,args.public_trust)
        with locked(args.deployment):
            if args.action=="stop":
                compose("stop","gateway","backend","receiver")
                return
            stack.preflight()
            flags=["--force-recreate"] if args.action=="recreate" else []
            compose("up","-d","--wait",*flags,"backend","receiver")
            actual=stack.admin("binding")
            if any(actual.get(key)!=value for key,value in config["identity"].items()):
                compose("stop","gateway","backend")
                raise ValueError("installed deployment identity mismatch")
            compose("up","-d","--no-deps","--wait",*flags,"gateway")
        return
    password=getpass.getpass("Unlock original Owner profile: ")
    client=Client(config,*profile_file(args.profile,password,config,False),config["caPem"])
    client.login({"ownerCode":getpass.getpass("Owner login code: "),"mfaCode":getpass.getpass("MFA code: ")})
    if args.action=="inventory":
        code,result=rpc(client,"inventory",{})
    elif args.action=="status":
        code,result=rpc(client,"status",{"operation":args.operation})
    else:
        select,replacement=selection(client,args.kind,args.target,args.version)
        code,prepared=rpc(client,"preview",{"selection":select})
        if code!=200:
            raise ValueError(prepared)
        expected=expected_intent(client,select,prepared)
        if prepared["challenge"][1]!=expected:
            raise ValueError("challenge differs from the displayed selection")
        print(json.dumps({"operation":prepared["operation"],"preview":prepared["preview"]},indent=2,ensure_ascii=False))
        op=prepared["operation"]
        if input("Apply exactly this scope [yes/no]? ").strip()!="yes":
            code,result=rpc(client,"cancel",dict(operation=op))
        else:
            ch=prepared["challenge"]
            proof=sign(ch,expected,getpass.getpass("Re-enter Master Password for permanent deletion: "),
                       client.profile,args.wrapped_policy_key,True)
            code,result=rpc(client,"submit",dict(operation=op,selection=select,challenge=ch,proof=proof,replacement=replacement))
    print(json.dumps(result,ensure_ascii=False,indent=2))
    if code!=200:
        raise SystemExit(1)


if __name__=="__main__":
    main()
