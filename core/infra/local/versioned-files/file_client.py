"""Trusted local client for encrypted document or identity attachment versions."""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from uuid import uuid4

HERE = Path(__file__).resolve().parent
LOCAL = HERE.parent
for path in (LOCAL/"persistent-stack", LOCAL/"backup-attachments", LOCAL/"backup-destination", LOCAL.parents[2]/"clients/shared/typed-items"):
    sys.path.insert(0, str(path))
from attachment_format import attachment_aad, derive, encrypt_file
from client import decode, encode, make_proof, packet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from file_limits import MAX_PLAINTEXT_BYTES, MAX_OBJECT_BYTES, ENVELOPE_OVERHEAD_BYTES


def sha(value):
    return hashlib.sha256(value).hexdigest()


def plan(device, item, previous, typed, selected, staged_path):
    """Return the encrypted record and its exact ciphertext/object binding before upload."""
    if (typed.get("state") != "active" or typed.get("schema") != "kagishiro-item-v1"
            or typed.get("type") not in {"document","identity"} or not isinstance(typed.get("fields"),dict)
            or not isinstance(typed["fields"].get("title"),str) or not isinstance(typed.get("custom"),dict)
            or not isinstance(typed.get("attachments",[]),list) or len(typed.get("attachments",[]))>1):
        raise ValueError("expected an active document or identity with at most one attachment")
    version = (previous or 0) + 1
    slot = secrets.token_hex(16)
    scope = (device.config["identity"]["source"], device.config["vault"], item, version)
    with selected.open("rb") as plain:
        if os.fstat(plain.fileno()).st_size > MAX_PLAINTEXT_BYTES:
            raise ValueError("single file exceeds 100 MiB")
        # Record precisely the bytes fed into the cipher even if a local input changes mid-read.
        plain_hash = hashlib.sha256()
        class SelectedBytes:
            length = 0

            def read(self, count):
                data = plain.read(count)
                self.length += len(data)
                if self.length > MAX_PLAINTEXT_BYTES:
                    raise ValueError("single file exceeds 100 MiB")
                plain_hash.update(data)
                return data
        encrypted = staged_path.open("xb")
        try:
            with encrypted:
                size, digest = encrypt_file(SelectedBytes(), encrypted, derive(device.raw), attachment_aad(*scope, slot))
        except Exception:
            staged_path.unlink(missing_ok=True)
            raise
    private = dict(slot=slot, name=selected.name, length=size-ENVELOPE_OVERHEAD_BYTES, sha256=plain_hash.hexdigest())
    typed = {**typed, "attachments":[private]}
    head = device.profile["header"]
    sealed = encode(packet(head, "record", item, version, device.raw, decode(head[-1]), encode(typed)))
    mutation = dict(operationId=str(uuid4()), expectedVersion=previous, ciphertext=base64.b64encode(sealed).decode())
    ref = dict(kind="attachment", name=slot, revision=version, size=size, sha256=digest)
    return {"mutation":mutation, "attachment":ref}, typed


def headers(device, method, path):
    return {"Authorization":"DPoP "+device.token, "Origin":device.origin,
            "DPoP":make_proof(device.key, method, device.origin+path, device.token)}


def upload(device, item, version, ref, encrypted):
    if not ENVELOPE_OVERHEAD_BYTES <= ref["size"] <= MAX_OBJECT_BYTES:
        raise ValueError("prepared attachment outside the local file size limit")
    path = f"/files/{item}/{version}/{ref['sha256']}"
    con = http.client.HTTPSConnection("127.0.0.1", device.config["port"], context=device.tls, timeout=30)
    try:
        auth = headers(device, "PUT", path)
        with encrypted.open("rb") as content:
            if os.fstat(content.fileno()).st_size != ref["size"]:
                raise ValueError("prepared attachment size mismatch")
            con.request("PUT", path, body=content, headers={**auth, "Content-Length":str(ref["size"]),
                                                          "Content-Type":"application/octet-stream"})
            response = con.getresponse()
            result = json.loads(response.read())
            if response.status != 200 or result != {"size":ref["size"], "sha256":ref["sha256"]}:
                raise ValueError("upload refused")
    finally:
        con.close()


def commit(device, item, version, body):
    path = f"/files/{item}/{version}"
    return device.request("POST", path, body, headers(device, "POST", path))


def publish(path, data):
    # No partial or overwritten output. The caller selects the destination explicitly.
    with tempfile.TemporaryDirectory(dir=path.parent) as folder:
        staged = Path(folder)/"verified"
        with staged.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(staged, path)


def open_version(device, item, version, output):
    path = f"/files/{item}/{version}"
    code, info = device.request("GET", path, headers=headers(device, "GET", path))
    if code != 200 or (info["item"],info["version"]) != (item,version):
        raise ValueError("missing requested version")
    head = device.profile["header"]
    raw = base64.b64decode(info["packet"],validate=True)
    data = json.loads(packet(head,"record",item,version,device.raw,decode(head[-1]),existing=json.loads(raw)))
    ref = info["ref"]
    descriptor, = data["attachments"]
    if (data["schema"]!="kagishiro-item-v1" or data["state"]!="active" or ref["kind"]!="attachment" or
            descriptor["slot"] != ref["name"] or ref["revision"]!=version or descriptor["length"]+28!=ref["size"]):
        raise ValueError("file binding")
    blob_path = path+"/"+ref["sha256"]
    con = http.client.HTTPSConnection("127.0.0.1",device.config["port"],context=device.tls,timeout=30)
    try:
        con.request("GET",blob_path,headers=headers(device,"GET",blob_path))
        response = con.getresponse()
        if response.status != 200:
            raise ValueError("file not available")
        encrypted = response.read()
    finally:
        con.close()
    if len(encrypted)!=ref["size"] or sha(encrypted)!=ref["sha256"]:
        raise ValueError("file object integrity")
    aad=attachment_aad(device.config["identity"]["source"],device.config["vault"],item,version,ref["name"])
    plain = AESGCM(derive(device.raw)).decrypt(encrypted[:12],encrypted[12:],aad)
    if len(plain)!=descriptor["length"] or sha(plain)!=descriptor["sha256"]:
        raise ValueError("file content integrity")
    status, confirmed = device.request("GET",path,headers=headers(device,"GET",path))
    if status!=200 or confirmed!=info:
        raise ValueError("file authorization not confirmed")
    publish(output,plain)
    return data


def recover_version(device, password, archive, pins, item, version, sequence, output=None):
    scope={"source":device.config["identity"]["source"],"vault":device.config["vault"]}
    if any(pins.get(k)!=v for k,v in scope.items()):
        raise ValueError("backup-scope")
    target={**scope,"item":item,"version":version,"seq":sequence}
    body=dict(pins=pins,target=target,archive=str(archive),profile=device.profile,password=password,
              output=str(output) if output is not None else None,recordOnly=output is None)
    proc=subprocess.run(["node","--no-warnings","--experimental-default-type=module",str(HERE/"restore-file.mjs")],
                        input=json.dumps(body),capture_output=True,encoding="utf8",timeout=120)
    if proc.returncode:
        raise ValueError(proc.stderr.strip() or "file-verification-failed")
    result = json.loads(proc.stdout)
    if output is None:
        from items import validate
        validate(result["record"])
    return result
