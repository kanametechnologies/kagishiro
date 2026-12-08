"""Owner CLI for this local Rancher file-version overlay. Keep the prepared operation to retry."""
import argparse
import getpass
import json
from pathlib import Path
import sys

from file_client import HERE, commit, open_version, plan, recover_version, upload
from client import Client, profile_file
from stack import FILES, Stack, call, check_package


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deployment", type=Path, help="SP06-01 installation directory")
    sub=parser.add_subparsers(dest="action",required=True)
    sub.add_parser("enable",help="activate file routes on this local deployment")
    prep=sub.add_parser("prepare",help="encrypt a selected file and item record into a fresh operation directory")
    prep.add_argument("profile",type=Path)
    prep.add_argument("item")
    prep.add_argument("previous",type=int,help="0 to create, exact current version to update")
    prep.add_argument("record",type=Path,help="private UTF-8 JSON typed item")
    prep.add_argument("file",type=Path)
    prep.add_argument("operation",type=Path)
    send=sub.add_parser("send",help="submit or retry the identical prepared ciphertext and operation")
    send.add_argument("profile",type=Path)
    send.add_argument("operation",type=Path)
    get=sub.add_parser("get",help="read an exact version into a new local file")
    get.add_argument("profile",type=Path)
    get.add_argument("item")
    get.add_argument("version",type=int)
    get.add_argument("output",type=Path)
    record=sub.add_parser("recover-record",help="read a typed item or deletion marker from a signed backup")
    record.add_argument("--show-fields",action="store_true",help="display the verified private record on this terminal")
    recover=sub.add_parser("recover",help="open a signed backup version via the independent authorized reader")
    for reader in (record,recover):
        reader.add_argument("profile",type=Path)
        reader.add_argument("archive",type=Path)
        reader.add_argument("pins",type=Path,help="previously trusted reader public configuration")
        reader.add_argument("item")
        reader.add_argument("version",type=int)
        reader.add_argument("sequence",type=int)
    recover.add_argument("output",type=Path)
    args=parser.parse_args()
    config=json.loads((args.deployment/"deployment.json").read_bytes())
    if args.action=="enable":
        stack=Stack(config)
        check_package()
        stack.preflight()
        cmd=stack.docker+["compose","-p",config["project"]]
        for file in [*FILES,HERE/"compose.yaml"]:
            cmd.extend(["-f",str(file)])
        print(call(cmd+["up","-d","--wait","backend","receiver","gateway"],env=stack.env))
        return
    password=getpass.getpass("Master Password: ")
    profile,key=profile_file(args.profile,password,config,False)
    device=Client(config,profile,key,config["caPem"])
    if args.action in ("recover","recover-record"):
        result=recover_version(device,password,args.archive,json.loads(args.pins.read_bytes()),
                               args.item,args.version,args.sequence,getattr(args,"output",None))
        if args.action=="recover-record" and not args.show_fields:
            private=result.pop("record")
            result.update(state=private["state"],type=private.get("type"))
        print(json.dumps(result,ensure_ascii=False))
        return
    if args.action=="prepare":
        if not 0<=args.previous<999999999:
            raise ValueError("invalid previous version")
        args.operation.mkdir(exist_ok=False)
        body,_=plan(device,args.item,args.previous or None,json.loads(args.record.read_bytes()),
                    args.file,args.operation/"cipher.bin")
        metadata={"item":args.item,"version":args.previous+1,"source":config["identity"]["source"],
                  "vault":config["vault"],"device":device.device,"body":body}
        (args.operation/"operation.json").write_text(json.dumps(metadata),encoding="utf8")
        print(body["mutation"]["operationId"])
        return
    codes={"ownerCode":getpass.getpass("Local Owner code: "),"mfaCode":getpass.getpass("Local MFA code: ")}
    device.login(codes)
    if args.action=="get":
        fields=open_version(device,args.item,args.version,args.output)
        print(json.dumps({"id":args.item,"version":args.version,"attachment":fields["attachments"][0]},ensure_ascii=False))
        return
    op=json.loads((args.operation/"operation.json").read_bytes())
    if (op["source"],op["vault"],op["device"])!=(config["identity"]["source"],config["vault"],device.device):
        raise ValueError("prepared operation belongs to another source or device")
    item,version,body=op["item"],op["version"],op["body"]
    upload(device,item,version,body["attachment"],args.operation/"cipher.bin")
    status,receipt=commit(device,item,version,body)
    if status!=200:
        raise ValueError("file version commit refused: "+str(receipt.get("error",status)))
    print(json.dumps(receipt))


if __name__=="__main__":
    main()
