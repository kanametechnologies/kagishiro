"""One-shot acceptance client. Only test jobs mount its private material."""
import base64
import importlib.util
import json
import os
import secrets
import sys
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from api import checked, sha, verify_receipt, wire

PRIVATE = Path("/private/passphrase")
VAULT = os.environ["VAULT_ID"]
ITEM = "sample-record"


def b64(raw):
    return base64.b64encode(raw).decode()


def wrapping_key(header):
    salt = base64.b64decode(header["salt"])
    return Scrypt(salt=salt, length=32, n=32768, r=8, p=1).derive(PRIVATE.read_bytes())


def master_unwrap(header):
    return AESGCM(wrapping_key(header)).decrypt(base64.b64decode(header["iv"]), base64.b64decode(header["wrapped"]),
                                                ("kagishiro-local-web-v1/" + VAULT).encode())[:32]


def vault():
    # Import the accepted SQLite source only in the client that has a source mount.
    sys.path.insert(0, "/repo/core/server/items")
    spec = importlib.util.spec_from_file_location("trial_web", "/repo/core/infra/local/web-demo/server.py")
    web = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(web)
    return web.Vault(Path("/source/web.sqlite"))


def prepare():
    v = vault()
    PRIVATE.write_bytes(secrets.token_urlsafe(32).encode())
    signer = ec.generate_private_key(ec.SECP256R1())
    der = signer.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    header = {"vault": VAULT, "salt": b64(os.urandom(16)), "iv": b64(os.urandom(12)),
              "publicKey": b64(signer.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))}
    header["wrapped"] = b64(AESGCM(wrapping_key(header)).encrypt(base64.b64decode(header["iv"]), os.urandom(32) + der,
                                                                 ("kagishiro-local-web-v1/" + VAULT).encode()))
    v.create(header)
    with closing(v.connect()) as db:
        return {"sourceId": db.execute("SELECT source_id FROM item_backup_cut").fetchone()[0]}


def payload(revision):
    name = "d06-fixture-tombstone" if revision == 2 else "fixture-file"
    file = wire({"item": ITEM, "version": revision, "deleted": True}) if revision == 2 else b"SP06 synthetic binary\x00\xf3"
    return wire({"synthetic": True, "version": revision, "deleted": revision == 2}), name, file


def enclosed(key, data, aad):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, aad)


def append(revision):
    v = vault()
    from store import ItemStore, Mutation
    key = master_unwrap(v.header())
    record, name, attachment = payload(revision)
    binary = enclosed(key, attachment, name.encode())
    obj = Path("/source/objects")
    obj.mkdir(exist_ok=True)
    (obj / sha(binary)).write_bytes(binary)
    encrypted = enclosed(key, record, ITEM.encode())
    op = secrets.token_hex(12)
    mutation = Mutation.parse({"operationId": op, "expectedVersion": revision-1 or None, "ciphertext": b64(encrypted)})
    with closing(v.connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS attachment_version_materials(vault_result TEXT,item_id TEXT,
                   version INTEGER,refs_json BLOB NOT NULL,keywrap BLOB NOT NULL,PRIMARY KEY(vault_result,item_id,version))""")
        receipt = ItemStore.write(db, VAULT, "sample-device", ITEM, mutation)
        ref = {"kind": "attachment", "name": name, "revision": revision, "size": len(binary), "sha256": sha(binary)}
        header = db.execute("SELECT header FROM vaults").fetchone()[0].encode()
        db.execute("INSERT INTO attachment_version_materials VALUES(?,?,?,?,?)", (VAULT, ITEM, revision, wire([ref]), header))
    return {"version": revision, "operation": op, "ciphertextSha256": receipt["ciphertextSha256"],
            "expectedRecordSha256": sha(record), "expectedAttachmentSha256": sha(attachment), "deleted": revision == 2}


def audit():
    cut = 2
    baseline = verify_receipt(checked("GET", "/baselines/2"))["manifest"]
    assert baseline["cut"] == cut
    values = []
    for seq, digest in enumerate(baseline["versions"], 1):
        receipt = verify_receipt(checked("GET", "/versions/" + str(seq)))
        assert receipt["sha256"] == digest
        m = receipt["manifest"]
        bodies = {}
        for ref in m["objects"]:
            data = checked("GET", f"/versions/{seq}/objects/" + ref["sha256"])
            assert (len(data), sha(data)) == (ref["size"], ref["sha256"])
            bodies[ref["kind"]] = data
        key = master_unwrap(json.loads(bodies["keywrap"]))
        record, name, attachment = payload(seq)
        actual = {}
        for kind, aad, expected in (("item", ITEM, record), ("attachment", name, attachment)):
            data = bodies[kind]
            decrypted = AESGCM(key).decrypt(data[:12], data[12:], aad.encode())
            assert decrypted == expected
            actual[kind + "Sha256"] = sha(decrypted)
        values.append({**actual, "seq": seq, "deleted": json.loads(record)["deleted"], "operation": m["operation"]})
    return values


if __name__ == "__main__":
    cmd = sys.argv[1]
    result = prepare() if cmd == "prepare" else audit() if cmd == "audit" else append(int(sys.argv[2]))
    print(json.dumps(result))
