"""Publish and copy only the approved signed cut to a self-contained ciphertext snapshot."""
import http.client
import json
import os
from pathlib import Path
import socket
import tempfile

from api import checked, sha, verify_receipt, wire
from reader import fetch_object


class Writer(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/writer/api.sock")


def publish(manifest):
    conn = Writer("localhost", timeout=30)
    try:
        conn.request("PUT", "/baselines/" + str(manifest["cut"]), wire(manifest),
                     {"Authorization": "Bearer " + Path("/writer/token").read_text()})
        response = conn.getresponse()
        if response.status not in (200, 201):
            raise RuntimeError("destination-not-ready")
        if verify_receipt(response.read())["manifest"] != manifest:
            raise ValueError("different-baseline")
    finally:
        conn.close()


def sync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def file_digest(path):
    import hashlib
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(262144), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_copy(directory, manifest):
    if (directory / "signer.pub").read_bytes() != Path("/role/trust.pub").read_bytes():
        raise ValueError("wrong-archive-identity")
    cut = manifest["cut"]
    for index in (0, cut):
        received = verify_receipt((directory / "baselines" / f"{index}.json").read_bytes())["manifest"]
        expected = manifest if index == cut else {**manifest, "cut": 0, "versions": []}
        if received != expected:
            raise ValueError("wrong-snapshot-cut")
    objects = set()
    for seq, expected in enumerate(manifest["versions"], 1):
        receipt = verify_receipt((directory / "versions" / f"{seq}.json").read_bytes())
        if receipt["sha256"] != expected or receipt["manifest"]["seq"] != seq:
            raise ValueError("wrong-snapshot-version")
        for ref in receipt["manifest"]["objects"]:
            path = directory / "objects" / ref["sha256"]
            if path.stat().st_size != ref["size"] or file_digest(path) != ref["sha256"]:
                raise ValueError("wrong-snapshot-object")
            objects.add(ref["sha256"])
    return {"cut": cut, "baselineSha256": sha(wire(manifest)), "versions": cut, "objects": len(objects)}


def capture(manifest, target):
    # If the process died after atomic publication, recover the original result by checking its bytes.
    if target.exists():
        return verify_copy(target, manifest)
    publish(manifest)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        staged = Path(tmp) / "verified"
        for name in ("objects", "versions", "baselines"):
            (staged / name).mkdir(parents=True)
        (staged / "signer.pub").write_bytes(Path("/role/trust.pub").read_bytes())
        for index in (0, manifest["cut"]):
            output = checked("GET", "/baselines/" + str(index))
            (staged / "baselines" / f"{index}.json").write_bytes(output)
        for seq in range(1, manifest["cut"] + 1):
            output = checked("GET", "/versions/" + str(seq))
            (staged / "versions" / f"{seq}.json").write_bytes(output)
            for ref in verify_receipt(output)["manifest"]["objects"]:
                fetch_object(seq, ref, staged)
        result = verify_copy(staged, manifest)
        for directory, _, files in os.walk(staged, topdown=False):
            for name in files:
                sync(Path(directory) / name)
            sync(directory)
        staged.rename(target)
        sync(target.parent)
        return result
