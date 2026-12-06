"""Local append-only ciphertext destination. Only published receipts are visible to readers."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import socketserver
import tempfile
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from api import BASELINE, VERSION, scope, sha, wire

ROOT = Path("/archive")
DIGEST = re.compile("[0-9a-f]{64}")
IDENT = re.compile("[A-Za-z0-9_-]{1,128}")
NUMBER = r"([1-9][0-9]{0,17})"
LOCK = threading.RLock()


class Refused(Exception):
    def __init__(self, status, reason):
        self.status, self.reason = status, reason


def require(condition, status, reason):
    if not condition:
        raise Refused(status, reason)


def sync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def immutable(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        try:
            os.link(tmp.name, path)
        except FileExistsError:
            require(path.read_bytes() == data, 409, "immutable-conflict")
        sync_dir(path.parent)


def integer(value):
    return type(value) is int and 0 < value < 10**18


def identifier(value):
    return isinstance(value,str) and IDENT.fullmatch(value)


def is_digest(value):
    return isinstance(value,str) and DIGEST.fullmatch(value)


def record(kind, seq):
    return ROOT / kind / (str(seq) + ".json")


def sequence_ids(kind):
    return sorted(int(p.stem) for p in (ROOT/kind).glob("[0-9]*.json"))


def receipt(kind, seq):
    p = record(kind, seq)
    require(p.is_file(), 404, "not-published")
    return json.loads(p.read_bytes())


def put_object(body, length, digest):
    path = ROOT / "objects" / digest
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        h = hashlib.sha256()
        while length:
            block = body.read(min(length, 256*1024))
            require(block, 400, "incomplete-object")
            h.update(block)
            tmp.write(block)
            length -= len(block)
        require(h.hexdigest() == digest, 422, "object-digest")
        tmp.flush()
        os.fsync(tmp.fileno())
        try:
            os.link(tmp.name, path)
        except FileExistsError:
            with path.open("rb") as existing:
                require(hash_stream(existing) == digest, 409, "damaged-object")
        sync_dir(path.parent)


def hash_stream(stream):
    h = hashlib.sha256()
    for part in iter(lambda: stream.read(256*1024), b""):
        h.update(part)
    return h.hexdigest()


def validate_version(m):
    require(set(m) == {"schema","source","vault","seq","item","version","operation","previous","objects"}
            and m["schema"] == VERSION and integer(m["version"]) and identifier(m["item"])
            and identifier(m["operation"]), 422, "version-schema")
    refs = m["objects"]
    require(isinstance(refs,list) and 2 <= len(refs) <= 1024, 422, "object-set")
    names = set()
    kinds = []
    for ref in refs:
        require(isinstance(ref,dict) and set(ref) == {"kind","name","revision","size","sha256"}
                and ref["kind"] in ("item","keywrap","attachment") and identifier(ref["name"])
                and integer(ref["revision"]) and type(ref["size"]) is int and ref["size"] >= 0
                and is_digest(ref["sha256"]), 422, "object-reference")
        key = (ref["kind"], ref["name"])
        require(key not in names, 422, "duplicate-reference")
        names.add(key)
        kinds.append(ref["kind"])
        if ref["kind"] == "item":
            require(ref["name"] == m["item"] and ref["revision"] == m["version"], 422, "item-reference")
    require(kinds.count("item") == 1 and kinds.count("keywrap") >= 1, 422, "missing-required-role")
    previous = None
    for seq in sequence_ids("versions"):
        old = receipt("versions",seq)
        entry = old["manifest"]
        if entry["item"] == m["item"]:
            require(entry["version"] != m["version"], 409, "immutable-item-version")
            if entry["version"] == m["version"] - 1:
                require(seq < m["seq"], 409, "source-order")
                previous = old["sha256"]
    require((m["version"] == 1 or previous) and m["previous"] == previous, 409, "predecessor-mismatch")
    for ref in refs:
        path = ROOT / "objects" / ref["sha256"]
        require(path.is_file() and path.stat().st_size == ref["size"], 409, "materials-incomplete")
        with path.open("rb") as stored:
            require(hash_stream(stored) == ref["sha256"], 409, "damaged-object")


def validate_baseline(m):
    require(set(m) == {"schema","source","vault","cut","versions"} and m["schema"] == BASELINE
            and isinstance(m["versions"],list) and len(m["versions"]) == m["cut"], 422, "baseline-schema")
    for seq, fingerprint in enumerate(m["versions"],1):
        require(is_digest(fingerprint) and record("versions",seq).is_file()
                and receipt("versions",seq)["sha256"] == fingerprint, 409, "baseline-cut-incomplete")


def publish(kind, seq, manifest, signing_key):
    field = "seq" if kind == "versions" else "cut"
    require(isinstance(manifest,dict) and type(manifest.get(field)) is int and manifest[field] == seq
            and all(manifest.get(k) == v for k,v in scope().items()), 422, "identity")
    path = record(kind,seq)
    with LOCK:
        if path.exists():
            existing = receipt(kind,seq)
            require(wire(existing["manifest"]) == wire(manifest), 409, "immutable-conflict")
            sync_dir(path.parent)
            return 200, existing
        (validate_version if kind == "versions" else validate_baseline)(manifest)
        data = wire(manifest)
        envelope = {"sha256":sha(data), "signature":base64.b64encode(signing_key.sign(data)).decode(),
                    "manifest":manifest}
        immutable(path, wire(envelope))
        return 201, envelope


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def respond(self, status, data, mime="application/json"):
        self.send_response(status)
        self.send_header("Content-Type",mime)
        self.send_header("Content-Length",str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def dispatch(self):
        self.connection.settimeout(30)
        try:
            require(hmac.compare_digest(self.headers.get("Authorization",""),
                                        "Bearer "+self.server.token), 403, "role-required")
            match = re.fullmatch(r"/(versions|baselines)/(0|[1-9][0-9]{0,17})",self.path)
            if match and match[1]=="versions" and match[2]=="0":
                match=None
            if self.server.role == "writer":
                require(self.command == "PUT",403,"writer-append-only")
                raw = self.headers.get("Content-Length","")
                require(raw.isdecimal() and len(raw) <= 10 and not self.headers.get("Transfer-Encoding"),400,"length")
                size = int(raw)
                obj = re.fullmatch(r"/objects/([a-f0-9]{64})",self.path)
                if obj:
                    require(size <= 192*1024*1024,413,"object-too-large")
                    put_object(self.rfile,size,obj[1])
                    return self.respond(200,wire({"sha256":obj[1],"size":size}))
                require(match,404,"unknown-path")
                require(0 < size <= 4*1024*1024,413,"manifest-size")
                status, value = publish(match[1],int(match[2]),json.loads(self.rfile.read(size)),self.server.key)
                return self.respond(status, wire(value))
            require(self.command == "GET",403,"reader-read-only")
            with LOCK:
                if self.path == "/catalog":
                    return self.respond(200,wire({k:sequence_ids(k) for k in ("versions","baselines")}))
                if match:
                    return self.respond(200,wire(receipt(match[1],int(match[2]))))
                obj = re.fullmatch(r"/versions/"+NUMBER+r"/objects/([a-f0-9]{64})",self.path)
                require(obj,404,"unknown-path")
                refs = receipt("versions",int(obj[1]))["manifest"]["objects"]
                require(any(ref["sha256"] == obj[2] for ref in refs),404,"not-referenced")
            with (ROOT/"objects"/obj[2]).open("rb") as f:
                self.send_response(200)
                self.send_header("Content-Type","application/octet-stream")
                self.send_header("Content-Length",str(os.fstat(f.fileno()).st_size))
                self.end_headers()
                for block in iter(lambda:f.read(256*1024), b""):
                    self.wfile.write(block)
        except Refused as err:
            self.respond(err.status,wire({"error":err.reason}))
        except (ValueError,TypeError,KeyError):
            self.respond(422,wire({"error":"invalid-input"}))
        except OSError:
            self.respond(503,wire({"error":"storage-or-transport"}))

    do_PUT = do_GET = do_DELETE = dispatch


def serve():
    os.umask(0o077)
    authority=Path("/authority")
    keyfile=authority/"signing.key"
    if not keyfile.exists():
        if (ROOT/"scope.json").exists():
            raise RuntimeError("retained archive missing signing identity")
        fresh=Ed25519PrivateKey.generate()
        immutable(keyfile,fresh.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
    key=Ed25519PrivateKey.from_private_bytes(keyfile.read_bytes())
    public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    immutable(ROOT/"scope.json",wire({**scope(),"signer":sha(public)}))
    for name in ("objects","versions","baselines"):
        (ROOT/name).mkdir(exist_ok=True)
    sync_dir(ROOT)
    servers=[]
    for role in ("writer","reader"):
        directory=Path("/"+role)
        immutable(directory/"trust.pub",public)
        token=directory/"token"
        if not token.exists():
            immutable(token,secrets.token_hex(32).encode())
        sock=directory/"api.sock"
        sock.unlink(missing_ok=True)
        server=socketserver.UnixStreamServer(str(sock),Handler)
        server.key,server.role,server.token=key,role,token.read_text()
        servers.append(server)
    threading.Thread(target=servers[0].serve_forever,daemon=True).start()
    servers[1].serve_forever()


if __name__ == "__main__":
    serve()
