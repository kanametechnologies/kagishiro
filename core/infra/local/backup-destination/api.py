"""Portable JSON envelope and role-scoped local socket client."""
import base64
import hashlib
import http.client
import json
import os
import socket
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

VERSION = "kagishiro-backup-version-v1"
BASELINE = "kagishiro-backup-baseline-v1"


def wire(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def scope():
    return {"source": os.environ["SOURCE_ID"], "vault": os.environ["VAULT_ID"]}


class Connection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/role/api.sock")


def request(method, path, data=b""):
    conn = Connection("localhost", timeout=30)
    try:
        conn.request(method, path, body=data, headers={"Authorization": "Bearer " + Path("/role/token").read_text()})
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def checked(method, path, data=b""):
    status, result = request(method, path, data)
    if status not in (200, 201):
        raise RuntimeError(f"{method} {path} HTTP {status}: {result[:120]!r}")
    return result


def verify_receipt(blob):
    receipt = json.loads(blob)
    manifest = receipt["manifest"]
    data = wire(manifest)
    if receipt["sha256"] != sha(data) or any(manifest.get(k) != v for k,v in scope().items()):
        raise ValueError("receipt identity or digest mismatch")
    pub = Ed25519PublicKey.from_public_bytes(Path("/role/trust.pub").read_bytes())
    pub.verify(base64.b64decode(receipt["signature"], validate=True), data)
    return receipt
