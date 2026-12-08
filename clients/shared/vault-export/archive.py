"""Offline reader for the version 1 portable encrypted active-Vault export."""
import argparse
import base64
from contextlib import contextmanager
import getpass
import hashlib
import json
import re
import struct
import zipfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FORMAT = "kagishiro-encrypted-export-v1"
SCOPE = "all-active-current-versions"
MAX_RECORDS_BYTES = 256 * 1024**2
MAX_OBJECT_BYTES = 192 * 1024**2  # Includes previously admitted local files; limits untrusted input allocation.
PREFIX = b"KG-ENCRYPTED-EXPORT-1\n"
TRAILER = b"KG-SIGN-1\n"
TYPES = {"login", "password", "identity", "contact", "address", "payment-card", "secure-note", "document"}


def wire(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf8")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def signed_digest(stream, length):
    stream.seek(0)
    value = hashlib.sha256()
    while length:
        part = stream.read(min(length, 1024**2))
        require(part, "truncated-export")
        value.update(part)
        length -= len(part)
    return value.digest()

def derive(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=32768, r=8, p=1, maxmem=67108864, dklen=32)


def context(header, index):
    return wire([FORMAT, digest(header), index])


def nonce(index):
    return index.to_bytes(12, "big")


def field_digests(records):
    """Safe receiver-side comparison, emitted only after authentication of the whole file."""
    return [dict(id=r["id"], version=r["version"], type=r["type"], fields={k:digest(v.encode()) for k,v in r["fields"].items()},
                 custom=[dict(key=digest(k.encode()), value=digest(v.encode())) for k,v in sorted(r["custom"].items())],
                 files=[dict(slot=f["slot"], name=digest(f["name"].encode()), bytes=f["length"],
                             sha256=f["sha256"]) for f in r.get("attachments", [])]) for r in records]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


class SignedRegion:
    """Expose only the signed ZIP region, excluding its detached signature trailer."""
    def __init__(self, stream, end):
        self.stream, self.end = stream, end

    def read(self, count=-1):
        remaining = max(0, self.end-self.tell())
        return self.stream.read(remaining if count<0 else min(remaining,count))

    def tell(self):
        return self.stream.tell()

    def seekable(self):
        return True

    def seek(self, offset, whence=0):
        if whence==2:
            return self.stream.seek(self.end+offset)
        return self.stream.seek(offset,whence)


@contextmanager
def container(path):
    with path.open("rb") as stream:
        length=stream.seek(0,2)-len(TRAILER)-64
        require(length>len(PREFIX),"truncated-export")
        stream.seek(length)
        require(stream.read(len(TRAILER))==TRAILER,"missing-final-signature")
        signature=stream.read(64)
        stream.seek(0)
        require(stream.read(len(PREFIX))==PREFIX,"invalid-format-prefix")
        with zipfile.ZipFile(SignedRegion(stream,length)) as archive:
            yield stream,archive,length,signature


def inspect(path, password, trusted_signer, *, select_file=None):
    """Return verified records, or one (item ID, slot)'s bytes, only after checking the complete export."""
    path=Path(path)
    require(not (path.name.casefold().startswith(".kg-export-") and path.name.casefold().endswith(".partial")),
            "unpublished-export")
    return _read(path,password,trusted_signer,select_file)


def _read(path, password, trusted_signer, select_file=None):
    require(bool(re.fullmatch("[0-9a-f]{64}", trusted_signer)), "invalid-trusted-fingerprint")
    try:
        with container(path) as (stream,archive,length,sig):
            names = archive.namelist()
            require(len(names) == len(set(names)), "duplicate-members")
            def read(name, limit):
                info = archive.getinfo(name)
                require(info.compress_type == zipfile.ZIP_STORED and info.file_size <= limit and
                        info.file_size == info.compress_size, "unexpected-member-size-or-compression")
                return archive.read(info)
            raw = read("header", 4096)
            head = json.loads(raw)
            require(head["format"] == FORMAT and head["kdf"] == "scrypt-32768-8-1" and
                    head["cipher"] == "AES-256-GCM" and head["scope"] == SCOPE, "unsupported-format")
            spki = base64.b64decode(head["deviceSpki"], validate=True)
            salt = bytes.fromhex(head["salt"])
            require(len(salt)==32 and digest(spki)==trusted_signer, "untrusted-export-device")
            public = serialization.load_der_public_key(spki)
            require(isinstance(public,ec.EllipticCurvePublicKey) and isinstance(public.curve,ec.SECP256R1), "wrong-signer-type")
            public.verify(encode_dss_signature(int.from_bytes(sig[:32],"big"),int.from_bytes(sig[32:],"big")),
                          signed_digest(stream,length),ec.ECDSA(Prehashed(hashes.SHA256())))
            metadata = read("records", MAX_RECORDS_BYTES + 16)
            aes = AESGCM(derive(password,salt))
            try:
                manifest = json.loads(aes.decrypt(nonce(0), metadata, context(raw,0)))
            except InvalidTag:
                raise ValueError("wrong-password-or-record-authentication") from None
            records = manifest["records"]
            require(manifest["scope"] == SCOPE and isinstance(records,list), "invalid-records")
            ids, files = set(), []
            selected = None
            for r in records:
                require(isinstance(r["id"],str) and r["id"] and r["id"] not in ids and type(r["version"]) is int
                        and r["version"]>0 and r["state"]=="active" and r["schema"]=="kagishiro-item-v1" and
                        r["type"] in TYPES and isinstance(r["fields"],dict) and isinstance(r["custom"],dict), "invalid-record")
                require(all(isinstance(v,str) for v in [*r["fields"].values(),*r["custom"].values()]), "invalid-fields")
                ids.add(r["id"])
                slots = set()
                for ref in r.get("attachments",[]):
                    require(re.fullmatch("[a-f0-9]{32}",ref["slot"]) and ref["slot"] not in slots and
                            isinstance(ref["name"],str) and type(ref["length"]) is int and 0<=ref["length"]<=MAX_OBJECT_BYTES
                            and re.fullmatch("[a-f0-9]{64}",ref["sha256"]), "invalid-attachment")
                    slots.add(ref["slot"])
                    files.append((r["id"],ref))
            require(set(names)=={"header","records",*(f"objects/{i}" for i in range(1,len(files)+1))}, "incomplete-or-extra-members")
            for i, (ident,ref) in enumerate(files,1):
                encrypted = read(f"objects/{i}",ref["length"]+16)
                try:
                    plain = aes.decrypt(nonce(i), encrypted, context(raw,i))
                except InvalidTag:
                    raise ValueError("attachment-authentication") from None
                require(len(plain)==ref["length"] and digest(plain)==ref["sha256"], "attachment-content-mismatch")
                if select_file==(ident,ref["slot"]):
                    selected=plain
            if select_file is not None:
                require(selected is not None,"attachment-not-found")
                return selected
            return manifest
    except InvalidSignature:
        raise ValueError("invalid-device-signature") from None
    except (KeyError, TypeError, zipfile.BadZipFile, EOFError, struct.error):
        raise ValueError("incomplete-or-invalid-export") from None


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("file",type=Path)
    p.add_argument("--signer",required=True,help="Device SPKI SHA-256 from the trusted Owner device")
    a=p.parse_args()
    manifest=inspect(a.file,getpass.getpass("Export Master Password: "),a.signer)
    print(json.dumps({"verified":True,"records":field_digests(manifest["records"]),"scope":manifest["scope"]},ensure_ascii=False))


if __name__=="__main__":
    main()
