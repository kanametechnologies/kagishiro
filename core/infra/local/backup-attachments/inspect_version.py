"""Destination-only test reader. Only publish a result after the full protected set verifies."""
import base64
import json
import os
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from api import Connection, request, scope, sha, verify_receipt, wire
from attachment_format import attachment_aad, derive, digest_decrypted
from local_rpc import Rejected, serve


@contextmanager
def object_stream(seq, ref):
    connection = Connection("localhost", timeout=120)
    try:
        connection.request("GET", f"/versions/{seq}/objects/{ref['sha256']}", headers={
            "Authorization": "Bearer " + Path("/role/token").read_text()})
        reply = connection.getresponse()
        if reply.status != 200 or reply.getheader("Content-Length") != str(ref["size"]):
            raise ValueError("destination-object-unavailable")
        yield reply
    finally:
        connection.close()


def small(seq, ref):
    with object_stream(seq, ref) as stream:
        if ref["size"] > 256 * 1024:
            raise ValueError("oversized-metadata")
        data = stream.read()
    if len(data) != ref["size"] or sha(data) != ref["sha256"]:
        raise ValueError("metadata-digest")
    return data


def decrypt(data, key, aad):
    return AESGCM(key).decrypt(data[:12], data[12:], aad)


def inspect(payload):
    seq, item, version = payload["seq"], payload["item"], payload["version"]
    status, raw = request("GET", "/versions/" + str(seq))
    if status == 404:
        raise ValueError("unpublished-version")
    receipt = verify_receipt(raw)
    manifest = receipt["manifest"]
    if (manifest["seq"], manifest["item"], manifest["version"]) != (seq, item, version):
        raise ValueError("version-locator")
    refs = manifest["objects"]
    item_ref, = [r for r in refs if r["kind"] == "item"]
    wrapper, = [r for r in refs if r["kind"] == "keywrap"]
    wrapped = small(seq, wrapper)
    vault_key = decrypt(wrapped, base64.b64decode(payload["testUnlock"], validate=True), wire(scope()))
    identity = {**scope(), "item": item, "version": version}
    doc = json.loads(decrypt(small(seq, item_ref), derive(vault_key, b"kagishiro-test-item-v1"), wire(identity)))
    attachments = [r for r in refs if r["kind"] == "attachment"]
    if [entry["ref"] for entry in doc["attachments"]] != attachments:
        raise ValueError("item-attachment-binding")
    files = []
    read_bytes = len(raw) + wrapper["size"] + item_ref["size"]
    for descriptor in doc["attachments"]:
        ref = descriptor["ref"]
        if ref["revision"] != version:
            raise ValueError("attachment-revision")
        aad = attachment_aad(manifest["source"], manifest["vault"], item, version, ref["name"])
        with object_stream(seq, ref) as stream:
            length, digest = digest_decrypted(stream, ref, derive(vault_key), aad)
        if (length, digest) != (descriptor["bytes"], descriptor["sha256"]):
            raise ValueError("plaintext-length-or-digest")
        files.append(dict(filename=descriptor["filename"], bytes=length, sha256=digest, ref=ref))
        read_bytes += ref["size"]
    return dict(complete=True, manifestSha256=receipt["sha256"], files=files, responseBodyBytes=read_bytes)


def handle(req):
    if req.command != "POST" or req.path != "/inspect":
        raise Rejected(404, "unknown-path")
    try:
        return 200, inspect(req.payload())
    except (ValueError, InvalidTag) as exc:
        return 409, dict(complete=False, error=str(exc) or "aead-authentication", files=[])


if __name__ == "__main__":
    os.umask(0o077)
    serve("/inspection/api.sock", handle)
