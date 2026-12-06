"""Compare a verified portable snapshot with an independently held history reference."""
import base64
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from api import BASELINE, VERSION, sha, wire
from store import immutable

TOMBSTONE = "d06-fixture-tombstone"
UNKNOWN = "無法確認最新"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read_signed(raw, public):
    receipt = json.loads(raw)
    payload = wire(receipt["manifest"])
    public.verify(base64.b64decode(receipt["signature"], validate=True), payload)
    require(sha(payload) == receipt["sha256"], "digest")
    return receipt["manifest"], receipt["sha256"]


def inspect_cut(folder, cut, scope, signer):
    """Authenticate all records, objects and membership at the selected signed full-vault cut."""
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer))
    baseline, root = read_signed((folder / "baselines" / f"{cut}.json").read_bytes(), public)
    require(baseline["schema"] == BASELINE and baseline["cut"] == cut and
            len(baseline["versions"]) == cut and all(baseline[k] == v for k,v in scope.items()), "baseline-scope")
    entries, previous = [], {}
    for seq, expected in enumerate(baseline["versions"], 1):
        manifest, digest = read_signed((folder / "versions" / f"{seq}.json").read_bytes(), public)
        item, version = manifest["item"], manifest["version"]
        require(digest == expected and manifest["seq"] == seq and manifest["schema"] == VERSION and
                all(manifest[k] == v for k,v in scope.items()), "baseline-membership")
        parent_version, parent_digest = previous.get(item, (0,None))
        require(manifest["previous"] == parent_digest and version == parent_version+1, "item-history")
        previous[item] = version, digest
        refs = manifest["objects"]
        items = [r for r in refs if r["kind"] == "item"]
        require(len(items) == 1 and (items[0]["name"],items[0]["revision"]) == (item,version), "item-context")
        require(any(r["kind"] == "keywrap" and r["name"] == "owner-slot" for r in refs), "owner-slot")
        for ref in refs:
            fingerprint = ref["sha256"]
            require(isinstance(fingerprint,str) and len(fingerprint) == 64 and
                    all(c in "0123456789abcdef" for c in fingerprint), "object-reference")
            content = (folder / "objects" / fingerprint).read_bytes()
            require(len(content) == ref["size"] and sha(content) == fingerprint, "object-integrity")
            require(ref["kind"] != "attachment" or ref["revision"] == version, "attachment-context")
        entries.append({"seq":seq,"item":item,"version":version,"receipt":digest,
                        "deleted":any(r["kind"] == "attachment" and r["name"] == TOMBSTONE for r in refs)})
    return {**scope, "archiveSigner":sha(bytes.fromhex(signer)), "cut":cut, "baseline":root,"entries":entries}


def make_publisher(private_dir):
    key = Ed25519PrivateKey.generate()
    immutable(private_dir / "signer", key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
    return key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()


def publish(public_dir, private_dir, label, state):
    signer = Ed25519PrivateKey.from_private_bytes((private_dir / "signer").read_bytes())
    body = {"schema":"kagishiro-history-checkpoint-lab/1", "state":state}
    signature = base64.b64encode(signer.sign(wire(body))).decode()
    immutable(public_dir / label, wire({"body":body,"signature":signature}))


def trusted_checkpoint(path, pinned, selected):
    if not path.is_file():
        return None, "missing"
    try:
        doc = json.loads(path.read_bytes())
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned))
        key.verify(base64.b64decode(doc["signature"], validate=True),wire(doc["body"]))
        require(doc["body"]["schema"] == "kagishiro-history-checkpoint-lab/1", "format")
        state = doc["body"]["state"]
        if any(state[k] != selected[k] for k in ("source","vault","archiveSigner")):
            return None, "wrong-scope"
        require(state["cut"] == len(state["entries"]) and all(r["seq"] == i for i,r in
                enumerate(state["entries"],1)), "checkpoint-inventory")
        return state, "verified"
    except (InvalidSignature, ValueError, TypeError, KeyError):
        return None, "invalid-checkpoint"


def compare(selected, reference, *, explicit_history, authorized, checkpoint_required=False):
    """A matched prefix only proves what this observer saw. Never infer an unwitnessed tip."""
    bound = None
    relation = "no-reference"
    missed = []
    if reference:
        require(all(reference[k] == selected[k] for k in ("source","vault","archiveSigner")), "reference-scope")
        common = min(reference["cut"],selected["cut"])
        if reference["entries"][:common] != selected["entries"][:common] or (
                reference["cut"] == selected["cut"] and reference["baseline"] != selected["baseline"]):
            relation = "conflicting-history"
        else:
            bound = reference["cut"]
            if bound > selected["cut"]:
                relation = "selected-precedes-reference"
                missed = reference["entries"][common:]
            elif bound < selected["cut"]:
                relation = "selected-extends-reference"
            else:
                relation = "matches-reference"
    heads = {}
    for entry in (reference or {}).get("entries", []) if relation != "conflicting-history" else ():
        heads[entry["item"]] = entry
    message = {"selected-precedes-reference":"拒絕將已知舊版當作目前版本",
               "conflicting-history":"歷史矛盾，停止採用"}.get(relation, UNKNOWN)
    checkpoint_covers = bound is not None and bound >= selected["cut"]
    materials_ready = not checkpoint_required or checkpoint_covers
    return {"selectedCut":selected["cut"],"selectedBaseline":selected["baseline"],"contentIntegrity":"complete",
            "referenceCut":bound,"selectedCoveredThrough":min(bound,selected["cut"]) if bound is not None else None,
            "relation":relation,"currentClaim":False,"message":message,
            "authorization":authorized,"explicitHistoricalChoice":explicit_history,
            "checkpointRequired":checkpoint_required,"formatMaterialsComplete":materials_ready,
            "readOnlyDelivery":authorized and explicit_history and materials_ready and relation != "conflicting-history",
            "knownOmittedChanges":[{"item":r["item"],"version":r["version"],"deleted":r["deleted"]} for r in missed],
            "knownTombstones":sorted(k for k,r in heads.items() if r["deleted"])}
