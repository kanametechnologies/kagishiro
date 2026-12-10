"""Provision a local Chrome DR authority while the original source and separate backup are healthy."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys
import time

import documents
from documents import LOCAL
sys.path[:0]=[str(LOCAL/"backup-deadline"),str(LOCAL/"persistent-restore")]
from native_reader import LocalVerifier
from ops import Backup
from install import CheckFailed
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def checkpoint(backup):
    py="/usr/bin/python3"
    def check(role,cmd,body=None):
        return json.loads(backup.run("exec","-T",role,py,"-B","/app/checkpoint.py",cmd,body=body))
    expected=check("snapshot","expected")
    if expected["cut"]<1:
        raise ValueError("save at least one version before pinning a recovery checkpoint")
    source=json.dumps(expected)
    deadline=time.monotonic()+90
    while True:
        try:
            check("snapshot","initial",source)
            break
        except CheckFailed as error:
            if "baseline-cut-incomplete" not in str(error) or time.monotonic()>=deadline:
                raise
            time.sleep(.3)
    verified=check("reader","verify",source)
    def read(script):
        return backup.run("exec","-T","reader",py,"-Bc",script)
    public=read("import base64;print(base64.b64encode(open('/role/trust.pub','rb').read()).decode())")
    receipt=json.loads(read("from api import checked;print(checked('GET','/baselines/'+str("+str(expected["cut"])+")).decode())"))
    if (verified["cut"]!=expected["cut"] or receipt["manifest"]!=expected or receipt["sha256"]!=verified["baselineSha256"]
            or hashlib.sha256(base64.b64decode(public,validate=True)).hexdigest()!=verified["signerSha256"]):
        raise ValueError("independent backup did not match original source")
    return verified,public,receipt


def descriptor(pins,scope,device,verified,public,receipt):
    return {**pins,**{key:scope[key] for key in ("source","vault","deployment")},"device":device,
            "cut":verified["cut"],"baseline":verified["baselineSha256"],"archivePublic":public,"receipt":receipt}


def spki(jwk):
    if (jwk.get("kty"),jwk.get("crv"))!=("EC","P-256") or "d" in jwk:
        raise ValueError("provide only the enrolled Chrome device's public JWK")
    def coord(key):
        return int.from_bytes(base64.urlsafe_b64decode(jwk[key]+"=="),"big")
    public=ec.EllipticCurvePublicNumbers(coord("x"),coord("y"),ec.SECP256R1()).public_key()
    return base64.b64encode(public.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def serve(installation,target,backup_config,extension,key,work):
    pins=documents.control.binding.prepare(installation)
    if json.loads((target/"chromium/deployment.json").read_bytes())!=pins:
        raise ValueError("wrong extension package")
    c=json.loads((installation/"deployment.json").read_bytes())
    project=documents.control.binding.stack.Stack(c)
    backup=Backup(backup_config)
    prior=backup.binding()
    if (backup.c["sourceVolume"],backup.c["sourceId"],backup.c["vaultId"])!=(c["volume"],pins["source"],pins["vault"]):
        raise ValueError("wrong backup installation")
    verified,archive_public,receipt=checkpoint(backup)
    if prior["signerSha256"]!=verified["signerSha256"]:
        raise ValueError("backup signer changed")
    topology=project.status()["topology"]
    registry=next(row["mounts"]["/registry"] for row in topology if row["role"]=="backend")
    verifier=LocalVerifier(work,c["project"]+"-file-reader",registry,spki(key),pins["source"],pins["vault"],0,
                           extension_origin=extension)
    with verifier as authority:
        state=verifier.refresh()
        if state["status"]!="active":
            raise ValueError("selected device is not authorized")
        trust=descriptor(authority,pins,verifier.device,verified,archive_public,receipt)
        print("Device",verifier.device,"checkpoint",verified["cut"],"package",documents.package(target,trust)["chromium.zip"],flush=True)
        print("Reload the same extension path and pin the reader while the source is available. Press Ctrl+C to stop.",flush=True)
        while True:
            time.sleep(60)
            verifier.refresh()


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("installation","target","backup_config"):
        p.add_argument(name,type=Path)
    p.add_argument("extension",help="chrome-extension:// plus this installed extension ID")
    p.add_argument("public_jwk",type=Path,help="public JWK copied from the enrolled device page")
    p.add_argument("work",type=Path,help="private verifier working directory")
    args=p.parse_args()
    try:serve(args.installation,args.target,args.backup_config,args.extension,json.loads(args.public_jwk.read_bytes()),args.work)
    except KeyboardInterrupt:pass
