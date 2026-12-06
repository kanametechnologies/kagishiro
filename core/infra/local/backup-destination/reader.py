"""Verify pinned destination receipts and export portable ciphertext files through the read role."""
import argparse
import hashlib
import json
import tempfile
from pathlib import Path

from api import Connection, checked, sha, verify_receipt, wire


def fetch_object(seq, ref, directory):
    digest=ref["sha256"]
    target=directory/"objects"/digest if directory else None
    conn=Connection("localhost",timeout=30)
    length=0
    fingerprint=hashlib.sha256()
    stream=target.open("wb") if target else None
    try:
        conn.request("GET",f"/versions/{seq}/objects/{digest}",
                     headers={"Authorization":"Bearer "+Path("/role/token").read_text()})
        response=conn.getresponse()
        if response.status!=200:
            raise ValueError("referenced object unavailable")
        for block in iter(lambda:response.read(256*1024),b""):
            length+=len(block)
            fingerprint.update(block)
            if stream:
                stream.write(block)
    finally:
        conn.close()
        if stream:
            stream.close()
    if (length,fingerprint.hexdigest())!=(ref["size"],digest):
        raise ValueError("ciphertext verification failed")


def inventory(directory=None):
    catalog=json.loads(checked("GET","/catalog"))
    versions={}
    by_item={}
    for seq in catalog["versions"]:
        r=verify_receipt(checked("GET","/versions/"+str(seq)))
        m=r["manifest"]
        parent=by_item.get(m["item"])
        expected=(parent[0]+1,parent[1]) if parent else (1,None)
        if m["seq"]!=seq or (m["version"],m["previous"])!=expected:
            raise ValueError("version locator or predecessor mismatch")
        by_item[m["item"]]=(m["version"],r["sha256"])
        for ref in m["objects"]:
            fetch_object(seq,ref,directory)
        versions[str(seq)]={"sha256":r["sha256"],"operation":m["operation"],"objects":m["objects"]}
        if directory:
            (directory/"versions"/(str(seq)+".json")).write_bytes(wire(r))
    bases={}
    for cut in catalog["baselines"]:
        r=verify_receipt(checked("GET","/baselines/"+str(cut)))
        if r["manifest"]["cut"]!=cut or r["manifest"]["versions"]!=[versions[str(i)]["sha256"] for i in range(1,cut+1)]:
            raise ValueError("cut inventory mismatch")
        bases[str(cut)]={"sha256":r["sha256"],"versions":r["manifest"]["versions"]}
        if directory:
            (directory/"baselines"/(str(cut)+".json")).write_bytes(wire(r))
    public=Path("/role/trust.pub").read_bytes()
    if directory:
        (directory/"signer.pub").write_bytes(public)
    return {"signer":sha(public),"versions":versions,"baselines":bases}


def export(target):
    if target.exists():
        raise ValueError("use a fresh export path")
    with tempfile.TemporaryDirectory(dir=target.parent) as staging:
        contents=Path(staging)/"verified"
        for kind in ("versions","objects","baselines"):
            (contents/kind).mkdir(parents=True)
        result=inventory(contents)
        contents.rename(target)
    return result


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export",type=Path)
    out=parser.parse_args().export
    print(json.dumps(export(out) if out else inventory()))
