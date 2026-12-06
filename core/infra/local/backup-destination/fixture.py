"""Synthetic encrypted source/catalog adapter and acceptance probes. No enrollment or restore worker."""
import base64
import json
import os
import signal
import sqlite3
import sys
from contextlib import closing

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from api import VERSION, checked, request, scope, sha, wire
from reader import inventory
from snapshot import DB


def generate():
    # This isolated client creates real ciphertext. No key or plaintext leaves this process.
    wrapping=AESGCM.generate_key(bit_length=256)
    rows=[]
    prev=None
    for n in range(1,5):
        key=AESGCM.generate_key(bit_length=256)
        refs,objects=[],{}
        for kind,name,body,k in (("item","login",os.urandom(160),key),
                                 ("attachment","fixture-bin",os.urandom(960+n),key),
                                 ("keywrap","owner-slot",key,wrapping)):
            revision=n
            nonce=os.urandom(12)
            ciphertext=nonce+AESGCM(k).encrypt(nonce,body,wire([scope(),kind,name,revision]))
            digest=sha(ciphertext)
            refs.append({"kind":kind,"name":name,"revision":revision,"size":len(ciphertext),"sha256":digest})
            objects[digest]=base64.b64encode(ciphertext).decode()
        m={"schema":VERSION,**scope(),"seq":n,"item":"login","version":n,
           "operation":os.urandom(16).hex(),"previous":prev,"objects":refs}
        prev=sha(wire(m))
        rows.append({"manifest":m,"blobs":objects})
    return rows


def source():
    with closing(sqlite3.connect(DB)) as db:
        db.executescript("""PRAGMA journal_mode=WAL;
                            CREATE TABLE IF NOT EXISTS entries(seq INTEGER PRIMARY KEY,manifest BLOB NOT NULL);
                            CREATE TABLE IF NOT EXISTS blobs(digest TEXT PRIMARY KEY,body BLOB NOT NULL);""")
        signal.pause()


def append(row):
    manifest=row["manifest"]
    with closing(sqlite3.connect(DB)) as db, db:
        db.execute("INSERT INTO entries VALUES (?,?)",(manifest["seq"],wire(manifest)))
        for name,encoded in row["blobs"].items():
            body=base64.b64decode(encoded)
            if name != sha(body):
                raise ValueError("wrong source object")
            db.execute("INSERT OR IGNORE INTO blobs VALUES (?,?)",(name,body))
    return {"sourceCommitted":manifest["seq"]}


def probe(p):
    if p["action"]=="append":
        return append(p["row"])
    if p["action"]=="read":
        return inventory()
    if p["action"]=="catalog":
        return json.loads(checked("GET","/catalog"))
    status,body=request(p["method"],p["path"],base64.b64decode(p.get("body","")))
    return {"status":status, "response":json.loads(body)}


if __name__ == "__main__":
    mode=sys.argv[1]
    if mode=="source":
        source()
    elif mode=="generate":
        print(json.dumps(generate()))
    elif mode=="probe":
        print(json.dumps(probe(json.load(sys.stdin))))
    else:
        raise ValueError("unrecognized fixture mode")
