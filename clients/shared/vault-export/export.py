"""Create a portable encrypted export of the current active local Vault."""
import argparse
import base64
import getpass
import http.client
import hmac
import json
import os
import re
import secrets
import sys
import time
import zipfile
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from archive import FORMAT, SCOPE, MAX_OBJECT_BYTES, MAX_RECORDS_BYTES, PREFIX, TRAILER, _read, context, derive, digest, nonce, require, signed_digest, wire

ROOT=Path(__file__).resolve().parents[3]
LOCAL=ROOT/"core/infra/local"
sys.path[:0]=[str(ROOT/"clients/shared/typed-items"),str(LOCAL/"versioned-files"),str(LOCAL/"manual-backup"),str(LOCAL/"persistent-stack")]
from items import open_record
from file_client import attachment_aad, derive as attachment_key, headers
from client import Client, profile_file, decode, packet, password_key
from owner import sign


def inventory(device):
    code, result=device.request("GET","/items",headers=headers(device,"GET","/items"))
    require(code==200 and isinstance(result.get("items"),list), "cannot-list-vault")
    ids=result["items"]
    require(all(isinstance(i,str) and re.fullmatch("[A-Za-z0-9_-]{1,128}",i) for i in ids) and
            len(set(ids))==len(ids), "invalid-catalog")
    records, heads=[], []
    for ident in sorted(ids):
        code, row=device.item("GET",ident)
        require(code==200 and row["id"]==ident and type(row["version"]) is int and row["version"]>0, "source-changed")
        encrypted=base64.b64decode(row["ciphertext"],validate=True)
        require(digest(encrypted)==row["ciphertextSha256"], "source-record-integrity")
        value=open_record(device,ident,row["version"],encrypted)
        heads.append([ident,row["version"],row["ciphertextSha256"]])
        if value["state"]=="active":
            records.append(dict(id=ident,version=row["version"],**value))
    return records,heads


def attachment(device, record, private):
    ident, version=record["id"],record["version"]
    path=f"/files/{ident}/{version}"
    code, info=device.request("GET",path,headers=headers(device,"GET",path))
    require(code==200 and (info["item"],info["version"])==(ident,version), "missing-file-version")
    ref=info["ref"]
    require(ref["kind"]=="attachment" and ref["revision"]==version and ref["name"]==private["slot"] and
            ref["size"]==private["length"]+28 and 0<=private["length"]<=MAX_OBJECT_BYTES and
            re.fullmatch("[a-f0-9]{64}",ref["sha256"]), "source-file-binding")
    address=path+"/"+ref["sha256"]
    conn=http.client.HTTPSConnection("127.0.0.1",device.config["port"],context=device.tls,timeout=90)
    try:
        conn.request("GET",address,headers=headers(device,"GET",address))
        response=conn.getresponse()
        require(response.status==200 and int(response.getheader("Content-Length"))==ref["size"],"source-file-length")
        blob=response.read(ref["size"]+1)
    finally:
        conn.close()
    require(len(blob)==ref["size"] and digest(blob)==ref["sha256"], "source-file-integrity")
    aad=attachment_aad(device.config["identity"]["source"],device.config["vault"],ident,version,ref["name"])
    plain=AESGCM(attachment_key(device.raw)).decrypt(blob[:12],blob[12:],aad)
    require(digest(plain)==private["sha256"] and len(plain)==private["length"], "source-file-content")
    return plain


def local_target(target):
    # Resolve the directory before confirmation; display and use that exact absolute location.
    target=Path(target)
    require(target.name not in {"", ".", ".."}, "invalid-output-name")
    require(not (target.name.casefold().startswith(".kg-export-") and target.name.casefold().endswith(".partial")),
            "reserved-output-name")
    target=target.parent.resolve(strict=True)/target.name
    if os.name=="nt":
        import ctypes
        require(ctypes.windll.kernel32.GetDriveTypeW(str(target.anchor)) in {2,3,6}, "local-volume-required")
    require(target.parent.is_dir() and not target.is_symlink(), "invalid-local-output")
    return target


@contextmanager
def publish_slot(target):
    """Serialize writers; a terminated process loses its OS lock but only leaves ciphertext."""
    name=digest(os.fsencode(os.path.normcase(str(target))))
    partial=target.parent/(".kg-export-"+name+".partial")
    if os.name=="nt":
        import ctypes
        from ctypes import wintypes
        lib=ctypes.WinDLL("kernel32",use_last_error=True)
        lib.CreateMutexW.argtypes=[ctypes.c_void_p,wintypes.BOOL,wintypes.LPCWSTR]
        lib.CreateMutexW.restype=wintypes.HANDLE
        lib.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD]
        lib.WaitForSingleObject.restype=wintypes.DWORD
        lib.CloseHandle.argtypes=[wintypes.HANDLE]
        lib.ReleaseMutex.argtypes=[wintypes.HANDLE]
        lock=lib.CreateMutexW(None,False,"Local\\KagishiroExport-"+name)
        if not lock:
            raise ctypes.WinError(ctypes.get_last_error())
        if lib.WaitForSingleObject(lock,0) not in (0,128):
            lib.CloseHandle(lock)
            raise ValueError("export-in-progress")
    else:
        import fcntl
        lock=os.open(target.parent,os.O_RDONLY)
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:
            os.close(lock)
            raise ValueError("export-in-progress") from None
    try:
        if partial.exists() or partial.is_symlink():
            require(partial.is_file() and not partial.is_symlink(), "unrecognized-partial-path")
            with partial.open("rb") as old:
                require(old.read(len(PREFIX)) in (b"",PREFIX),"unrecognized-partial-file")
            partial.unlink()
        if target.exists() or target.is_symlink():
            raise FileExistsError("choose a new output file")
        try:
            flags=os.O_CREAT|os.O_EXCL|os.O_RDWR|getattr(os,"O_BINARY",0)
            fd=os.open(partial,flags,0o600)
        except FileExistsError:
            raise ValueError("export-in-progress") from None
        try:
            with os.fdopen(fd,"w+b") as output:
                output.write(PREFIX)
                yield partial,output
        finally:
            partial.unlink(missing_ok=True)
    finally:
        if os.name=="nt":
            lib.ReleaseMutex(lock)
            lib.CloseHandle(lock)
        else:
            os.close(lock)


class Export:
    def __init__(self,device,output,*,ttl=180):
        self.device=device
        self.output=local_target(output)
        self.records,self.heads=inventory(device)
        self.scope=dict(selection=SCOPE, deployment=device.config["identity"]["deployment"],vault=device.config["vault"],
                        headsSha256=digest(wire(self.heads)),active=len(self.records), deleted=len(self.heads)-len(self.records),
                        types=dict(Counter(r["type"] for r in self.records)),
                        files=sum(len(r.get("attachments",[])) for r in self.records))
        self.spki=device.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        self.preview=dict(format=FORMAT, output=str(self.output), fields="all standard and custom fields",
                          scope=self.scope, signerSha256=digest(self.spki))
        self.intent=["kg-sensitive-intent-v1",device.config["identity"]["source"],device.config["vault"],device.device,
                     "vault-export",digest(wire(self.preview)),self.scope["headsSha256"],secrets.token_hex(16)]
        self.challenge=["kg-sensitive-confirm-v1",self.intent,int(time.time())+ttl,secrets.token_hex(32)]
        self.deadline=time.monotonic()+ttl
        self.used=False

    def current(self):
        require(time.monotonic()<self.deadline and time.time()<self.challenge[2],"expired-confirmation")
        require(str(self.output)==self.preview["output"] and digest(wire(self.preview))==self.intent[5],
                "preview-scope-changed")
        records,heads=inventory(self.device)
        require(heads==self.heads and records==self.records, "vault-changed-preview-again")
        require(time.monotonic()<self.deadline and time.time()<self.challenge[2],"expired-confirmation")

    def confirm(self,password,policy_path,approved):
        require(not self.used,"consumed-confirmation")
        self.used=True
        require(approved,"cancelled")
        self.current()
        # Reopen the original enrollment's Vault key. A substituted local policy-key file cannot change the password.
        from cryptography.exceptions import InvalidTag
        profile=self.device.profile
        head=profile["header"]
        try:
            opened_key=packet(head,"daily-vault-key","owner",1,decode(profile["material"]),
                              password_key(password,decode(head[-1])),existing=profile["envelope"]["daily"]["owner"])
        except InvalidTag:
            raise ValueError("original-master-password-required") from None
        require(hmac.compare_digest(opened_key,self.device.raw),"original-vault-key-mismatch")
        proof=decode(sign(self.challenge,self.intent,password,self.device.profile,policy_path,True))
        key=json.loads(policy_path.read_bytes())["publicKey"]
        public=ec.EllipticCurvePublicNumbers(int.from_bytes(decode(key["x"]),"big"),int.from_bytes(decode(key["y"]),"big"),
                                              ec.SECP256R1()).public_key()
        signature=encode_dss_signature(int.from_bytes(proof[:32],"big"),int.from_bytes(proof[32:],"big"))
        public.verify(signature,wire(self.challenge),ec.ECDSA(hashes.SHA256()))

    def save(self,password,policy_path,approved):
        self.confirm(password,policy_path,approved)
        salt=secrets.token_bytes(32)
        raw=wire(dict(format=FORMAT,scope=SCOPE,kdf="scrypt-32768-8-1",cipher="AES-256-GCM",
                      deviceSpki=base64.b64encode(self.spki).decode(),salt=salt.hex()))
        aes=AESGCM(derive(password,salt))
        manifest=wire(dict(scope=SCOPE,source=self.device.config["identity"]["source"],vault=self.device.config["vault"],
                           headsSha256=self.scope["headsSha256"],records=self.records))
        require(len(manifest)<=MAX_RECORDS_BYTES,"metadata-too-large")
        metadata=aes.encrypt(nonce(0),manifest,context(raw,0))
        # No plaintext is passed to a filesystem handle. The signed record catalog binds every file to its item/version.
        with publish_slot(self.output) as (temp,stream):
            with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_STORED,allowZip64=True) as target:
                target.writestr("header",raw)
                target.writestr("records",metadata)
                index=0
                for record in self.records:
                    for ref in record.get("attachments",[]):
                        index+=1
                        plain=attachment(self.device,record,ref)
                        target.writestr(f"objects/{index}",aes.encrypt(nonce(index),plain,context(raw,index)))
                        del plain
            self.current()
            length=stream.tell()
            signature=self.device.key.sign(signed_digest(stream,length),ec.ECDSA(Prehashed(hashes.SHA256())))
            r,s=decode_dss_signature(signature)
            stream.write(TRAILER+r.to_bytes(32,"big")+s.to_bytes(32,"big"))
            stream.flush()
            os.fsync(stream.fileno())
            require(_read(temp,password,digest(self.spki))["records"]==self.records,"readback-mismatch")
            self.current()
            os.link(temp,self.output)
        return dict(output=str(self.output),scope=self.scope,format=FORMAT,signerSha256=digest(self.spki))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("deployment",type=Path,help="SP06 installation deployment.json")
    p.add_argument("profile",type=Path)
    p.add_argument("policy_key",type=Path,help="Owner-local SP06-07 policy-key.wrapped.json")
    p.add_argument("output",type=Path)
    a=p.parse_args()
    cfg=json.loads(a.deployment.read_bytes())
    device=Client(cfg,*profile_file(a.profile,getpass.getpass("Unlock Owner profile: "),cfg,False),cfg["caPem"])
    device.login({"ownerCode":getpass.getpass("Local Owner code: "),"mfaCode":getpass.getpass("Local MFA code: ")})
    task=Export(device,a.output)
    print(json.dumps(task.preview,ensure_ascii=False,indent=2))
    approved=input("Export this scope to this location? [yes/no] ")=="yes"
    print(json.dumps(task.save(getpass.getpass("Re-enter original Master Password: ") if approved else "",a.policy_key,approved)))


if __name__=="__main__":
    main()
