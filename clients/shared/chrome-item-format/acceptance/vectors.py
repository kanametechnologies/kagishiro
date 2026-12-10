"""Public synthetic SP07-03 inputs, with the existing SP06 reader as the independent oracle."""
import base64
import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid4

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT/"clients/shared/typed-items"))
from items import Items, active, open_record
from client import Client, SUITE, b64, encode, packet
from cryptography.exceptions import InvalidTag

VERSION = "sp07-03-format-v1"
hash_bytes = lambda b: hashlib.sha256(b).hexdigest()
KEY = hashlib.sha256((VERSION + "/public synthetic fixture key").encode()).digest()
SALT = hashlib.sha256((VERSION + "/public synthetic fixture salt").encode()).digest()[:16]
ENV = dict(format="kagishiro-envelope", version=1, suite=SUITE, candidate="A", snapshot="L",
           deployment="fixture-deployment", owner="fixture-owner", vault="fixture-vault", vaultGeneration=1,
           kdf=dict(name="scrypt", N=32768, r=8, p=1, salt=b64(SALT)))
SCOPE = {k: ENV[k] for k in ("deployment","owner","vault","vaultGeneration")}
HEADER = [ENV["format"],1,SUITE,"A",SCOPE["deployment"],SCOPE["owner"],SCOPE["vault"],"L",1,"scrypt",32768,8,1,b64(SALT)]
PROVIDER = SimpleNamespace(profile={"header": HEADER}, raw=KEY)
FILE = dict(slot="01"*16, name="同名-é.bin", length=2, sha256=hash_bytes(b"ab"))


def item_id(index):
    return str(UUID(int=index+1))


LEGACY = dict(title="同名🔑", username="", password="合成・甲", site="https://fixture.invalid/")
TYPED = active("login", {**LEGACY, "username":"e\u0301", "notes":'空行\n\n末尾'},
               {"來源":"互通測試", "__proto__":"字串", "constructor":""})
NOTE = active("secure-note", {"title":"筆記", "text":"はじめ\r\n第二行\n"}, {"標記":"📝","空白":""})
# Large, valid item exercises normal structured payloads near the existing 256 KiB ciphertext bound.
LONG = active("secure-note", {"title":"長筆記", "text":"a"*128000}, {"說明":"長度"})
FIXTURES = [
    ("legacy", active("login",LEGACY), {"username":"更新的帳號"}),
    ("login", TYPED, {"password":""}),
    ("note", NOTE, {"text":"乙\n末行"}),
    ("long-note", LONG, {"title":"新標題"}),
    ("document", {"schema":"kagishiro-item-v1","state":"active","type":"document",
                  "fields":{"title":"文件"},"custom":{},"attachments":[FILE]}, None),
    ("identity-file", {**active("identity", {"title":"證件"}), "attachments":[FILE]}, None),
    ("empty-slots", {**TYPED, "attachments":[]}, None),
    ("deleted", {"schema":"kagishiro-item-v1","state":"deleted"}, None),
    ("future-type", {"schema":"kagishiro-item-v1","state":"active","type":"future-v2",
                     "fields":{"title":"未來格式"},"custom":{}}, None),
    ("address", active("address", {"title":"地址", "street":"街\n樓"}), None),
]
ROUTES = {name: ("edit" if change else
                 "attachment" if name in ("document","identity-file","empty-slots") else
                 "hidden" if name=="deleted" else "unsupported")
          for name, _, change in FIXTURES}


def fields_summary(record):
    return {"type":record["type"], "fields":{k:hash_bytes(v.encode()) for k,v in record["fields"].items()},
            "custom":{k:hash_bytes(v.encode()) for k,v in record["custom"].items()}}


def fixture_revision(index, version):
    _, record, change = FIXTURES[index]
    if version == 1:
        return record
    assert change and version == 2
    return {**record, "fields":{**record["fields"],**change}}


def seed(client):
    for index,(name,record,_) in enumerate(FIXTURES):
        ident=item_id(index)
        if name=="legacy":
            Client.write(client,ident,None,LEGACY)
        elif name=="future-type":
            encrypted=packet(HEADER,"record",ident,1,KEY,SALT,encode(record))
            status,_=client.item("PUT",ident,body=dict(operationId=str(uuid4()),expectedVersion=None,
                                ciphertext=base64.b64encode(encode(encrypted)).decode()))
            assert status==200
        else:
            Items(client)._write(ident,None,record)


def negative_cases(row):
    target={"id":row["id"],"version":row["version"]}
    original=json.loads(base64.b64decode(row["ciphertext"]))
    tag=bytearray(base64.urlsafe_b64decode(original["tag"]+"=="))
    tag[0]^=1
    bad=encode({**original,"tag":b64(tag)})
    return [
        ("other-vault",target,row,"other-fixture-vault"),
        ("wrong-id",{**target,"id":item_id(500)},{**row,"id":item_id(500)},ENV["vault"]),
        ("wrong-version",{**target,"version":2},{**row,"version":2},ENV["vault"]),
        ("tag-changed",target,{**row,"ciphertext":base64.b64encode(bad).decode(),"ciphertextSha256":hash_bytes(bad)},ENV["vault"]),
        ("digest-changed",target,{**row,"ciphertextSha256":"0"*64},ENV["vault"]),
    ]


def reference_read(row,target,vault):
    head=list(HEADER)
    head[6]=vault
    raw=base64.b64decode(row["ciphertext"],validate=True)
    if hash_bytes(raw)!=row["ciphertextSha256"]:
        raise ValueError("ciphertext-digest")
    context=SimpleNamespace(profile={"header":head},raw=KEY)
    return open_record(context,target["id"],target["version"],raw)


def reference_denial(row,target,vault):
    try:
        reference_read(row,target,vault)
    except InvalidTag:
        return "InvalidTag"
    except ValueError as exc:
        return str(exc)
    raise AssertionError("reference accepted invalid record")
