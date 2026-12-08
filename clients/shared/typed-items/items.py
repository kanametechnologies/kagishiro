"""Versioned private item payloads for an unlocked, authorized local Vault client."""
import base64
import hashlib
import json
from pathlib import Path
import re
import sys
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "core/infra/local/persistent-stack"))
from client import FIELDS, decode, encode, make_proof, packet

SCHEMA = "kagishiro-item-v1"
# A title is required. Template fields are optional; custom fields use a separate namespace.
TEMPLATES = {
    "login": {"username", "password", "site", "notes"},
    "password": {"password", "site", "notes"},
    "identity": {"subtype", "holder", "number", "issuer", "issued", "expires", "notes"},
    "contact": {"name", "email", "phone", "organization", "notes"},
    "address": {"recipient", "street", "locality", "region", "postalCode", "country", "notes"},
    "payment-card": {"holder", "number", "expiry", "securityCode", "issuer", "notes"},
    "secure-note": {"text"},
}


class RemovedItem(LookupError):
    """A valid latest version explicitly removed this item from normal selection."""


class ItemConflict(Exception):
    """Another device has already advanced this ID beyond the expected version."""


class AttachmentClientRequired(ValueError):
    """The file client owns edits to documents and records with attachment references."""


def validate(value):
    if not isinstance(value, dict) or value.get("schema") != SCHEMA:
        raise ValueError("unsupported item schema")
    if value.get("state") == "deleted" and set(value) == {"schema", "state"}:
        return value
    keys = {"schema", "state", "type", "fields", "custom"}
    if set(value) not in (keys, keys | {"attachments"}) or value["state"] != "active":
        raise ValueError("invalid item shape")
    kind = value["type"]
    fields, custom = value["fields"], value["custom"]
    if not isinstance(kind, str) or (kind not in TEMPLATES and kind != "document") or not isinstance(fields, dict) or not isinstance(custom, dict):
        raise ValueError("invalid type or fields")
    if "title" not in fields or (kind != "document" and fields.keys() - (TEMPLATES[kind] | {"title"})):
        raise ValueError("unexpected template fields")
    if any(not isinstance(v, str) for v in fields.values()):
        raise ValueError("template fields must be text")
    if any(not isinstance(k, str) or not k or not isinstance(v, str) for k, v in custom.items()):
        raise ValueError("invalid custom fields")
    if "attachments" in value:
        refs = value["attachments"]
        if not isinstance(refs, list):
            raise ValueError("invalid attachments list")
        seen = set()
        for ref in refs:
            if not isinstance(ref, dict) or set(ref) != {"slot","name","length","sha256"}:
                raise ValueError("invalid private file reference")
            if (not isinstance(ref["slot"],str) or not re.fullmatch("[0-9a-f]{32}",ref["slot"]) or ref["slot"] in seen or
                not isinstance(ref["name"],str) or not ref["name"] or type(ref["length"]) is not int or ref["length"] < 0 or
                not isinstance(ref["sha256"],str) or not re.fullmatch("[0-9a-f]{64}",ref["sha256"])):
                raise ValueError("invalid private file fields")
            seen.add(ref["slot"])
    if kind == "document" and not value.get("attachments"):
        raise ValueError("document requires a file reference")
    return value


def active(kind, fields, custom=None):
    return validate(dict(schema=SCHEMA, state="active", type=kind, fields=dict(fields),
                         custom={} if custom is None else dict(custom)))


def open_record(client, ident, version, ciphertext):
    head = client.profile["header"]
    payload = json.loads(packet(head, "record", ident, version, client.raw, decode(head[-1]),
                                existing=json.loads(ciphertext)))
    if isinstance(payload, list) and len(payload) == 5 and payload[0] == "login":
        return active("login", dict(zip(FIELDS, payload[1:], strict=True)))
    return validate(payload)


class Items:
    """Backend holds only opaque IDs, CAS versions and authenticated ciphertext."""

    def __init__(self, client):
        self.client = client

    def _write(self, ident, previous, value):
        revision = (previous or 0) + 1
        head = self.client.profile["header"]
        encrypted = encode(packet(head, "record", ident, revision, self.client.raw, decode(head[-1]), encode(validate(value))))
        operation = str(uuid4())
        body = {"operationId": operation, "expectedVersion": previous, "ciphertext": base64.b64encode(encrypted).decode()}
        status, receipt = self.client.item("PUT", ident, body=body)
        if status == 409 and receipt.get("error") == "version-conflict":
            raise ItemConflict(ident)
        if status != 200:
            raise ValueError(f"item write refused ({status})")
        expected = dict(id=ident, version=revision, operationId=operation, ciphertextSha256=hashlib.sha256(encrypted).hexdigest())
        if receipt != expected:
            raise ValueError("invalid write receipt")
        return receipt

    def create(self, kind, fields, custom=None):
        return self._write(str(uuid4()), None, active(kind, fields, custom))

    def _current(self, ident):
        status, row = self.client.item("GET", ident)
        if status != 200 or row.get("id") != ident or type(row.get("version")) is not int or row["version"] < 1:
            raise ValueError(f"invalid item read ({status})")
        raw = base64.b64decode(row["ciphertext"], validate=True)
        if hashlib.sha256(raw).hexdigest() != row["ciphertextSha256"]:
            raise ValueError("ciphertext digest mismatch")
        return {"id": ident, "version": row["version"], **open_record(self.client, ident, row["version"], raw)}

    def get(self, ident):
        record = self._current(ident)
        if record["state"] == "deleted":
            raise RemovedItem(ident)
        if record["type"] == "document" or "attachments" in record:
            record["readOnly"] = True
        return record

    def modify(self, ident, previous, fields, custom=None):
        row = self.get(ident)
        if row.get("readOnly"):
            raise AttachmentClientRequired(ident)
        if row["version"] != previous:
            raise ItemConflict(ident)
        return self._write(ident, previous, active(row["type"], fields, row["custom"] if custom is None else custom))

    def remove(self, ident, previous):
        row = self.get(ident)
        if row.get("readOnly"):
            raise AttachmentClientRequired(ident)
        if row["version"] != previous:
            raise ItemConflict(ident)
        return self._write(ident, previous, {"schema": SCHEMA, "state": "deleted"})

    def list(self):
        client = self.client
        path = "/items"
        proof = make_proof(client.key, "GET", client.origin + path, client.token)
        status, response = client.request("GET", path, headers={"Authorization": "DPoP " + client.token, "DPoP": proof})
        if status != 200:
            raise ValueError(f"item list refused ({status})")
        result = []
        for ident in response["items"]:
            try:
                result.append(self.get(ident))
            except RemovedItem:
                continue
        return result
