"""Ephemeral synthetic ciphertext client for the existing web Vault/item transaction."""
import base64
import importlib.util
import json
import os
import secrets
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from store import Mutation

dbfile = Path(os.environ["SOURCE_DB"])
vault_id = os.environ["VAULT_ID"]
client_key = Path("/private/test.key")
spec = importlib.util.spec_from_file_location("web_service","/repo/core/infra/local/web-demo/server.py")
web = importlib.util.module_from_spec(spec)
spec.loader.exec_module(web)


def b64(data):
    return base64.b64encode(data).decode()


def prepare():
    vault = web.Vault(dbfile)
    key = AESGCM.generate_key(256)
    with client_key.open("xb") as out:
        out.write(key)
    signer = ec.generate_private_key(ec.SECP256R1())
    private = signer.private_bytes(Encoding.DER,PrivateFormat.PKCS8,NoEncryption())
    salt,iv = os.urandom(16),os.urandom(12)
    kek = Scrypt(salt=salt,length=32,n=32768,r=8,p=1).derive(os.urandom(32))
    wrapped = AESGCM(kek).encrypt(iv,key+private,("kagishiro-local-web-v1/"+vault_id).encode())
    vault.create({"vault":vault_id,"salt":b64(salt),"iv":b64(iv),"wrapped":b64(wrapped),
                  "publicKey":b64(signer.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))})
    with closing(vault.connect()) as db:
        return {"sourceID":db.execute("SELECT source_id FROM item_backup_cut").fetchone()[0]}


def append(item, version):
    vault = web.Vault(dbfile)
    nonce = os.urandom(12)
    ciphertext = nonce+AESGCM(client_key.read_bytes()).encrypt(nonce,os.urandom(65536),item.encode())
    op = secrets.token_hex(12)
    mutation = Mutation.parse({"operationId":op,"expectedVersion":version-1 or None,"ciphertext":b64(ciphertext)})
    start = time.monotonic_ns()
    result = vault.items(vault_id,item,mutation)
    end = time.monotonic_ns()
    assert result["version"]==version
    return {**result,"commitLoMonoNs":start,"commitHiMonoNs":end,
            "bootID":Path("/proc/sys/kernel/random/boot_id").read_text().strip()}


def ledger():
    with closing(sqlite3.connect(dbfile.as_uri()+"?mode=ro",uri=True)) as db:
        db.row_factory=sqlite3.Row
        return [dict(r) for r in db.execute("SELECT * FROM item_backup_feed ORDER BY seq")]


if __name__=="__main__":
    if sys.argv[1]=="prepare":
        value=prepare()
    elif sys.argv[1]=="append":
        value=append(sys.argv[2],int(sys.argv[3]))
    elif sys.argv[1]=="ledger":
        value=ledger()
    else:
        raise SystemExit("unrecognized fixture action")
    print(json.dumps(value))
