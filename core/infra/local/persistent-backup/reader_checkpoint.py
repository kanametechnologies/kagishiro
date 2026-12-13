"""Verify a fixed cut against the independent archive before disconnecting the source."""
import base64
import hashlib
import json
import time

from install import CheckFailed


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
