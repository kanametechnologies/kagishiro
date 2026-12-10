"""Independently check the signed DR read approvals and completion receipts from a saved run."""
import argparse
import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature


def wire(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def check(ok, error):
    if not ok:
        raise ValueError(error)


def verify(run):
    case = run["AC03"]
    signed = case["signedReceipts"]
    public = base64.b64decode(signed["verifierPublic"], validate=True)
    check(hashlib.sha256(public).hexdigest() == case["pins"]["verifierSha256"], "verifier pin")
    verifier = ed25519.Ed25519PublicKey.from_public_bytes(public)
    device = serialization.load_der_public_key(base64.b64decode(signed["deviceSpki"], validate=True))
    check(isinstance(device, ec.EllipticCurvePublicKey) and isinstance(device.curve, ec.SECP256R1), "device key")
    point = device.public_numbers()
    jwk = {"crv": "P-256", "kty": "EC", "x": b64url(point.x.to_bytes(32, "big")),
           "y": b64url(point.y.to_bytes(32, "big"))}
    fingerprint = b64url(hashlib.sha256(wire(jwk)).digest())
    check(fingerprint == run["device"]["signing"] == case["pins"]["device"], "device fingerprint")
    check(len(signed["completed"]) == len(case["reads"]) == 2, "expected both completed versions")
    challenge_ids = set()
    for version, (proof, read) in enumerate(zip(signed["completed"], case["reads"]), 1):
        result = read["result"]
        for stage in ("challenge", "grant", "finish"):
            packet = proof[stage]
            verifier.verify(base64.b64decode(packet["signature"], validate=True), wire(packet["message"]))
            check(packet["message"] == result[stage], "Chrome and verifier receipt differ")
        challenge, grant, finish = (proof[k]["message"] for k in ("challenge", "grant", "finish"))
        device_proof = proof["deviceProof"]
        raw = base64.b64decode(device_proof["signature"], validate=True)
        check(len(raw) == 64, "device signature size")
        signature = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        device.verify(signature, wire(device_proof["message"]), ec.ECDSA(hashes.SHA256()))
        target = {k: result[k] for k in ("item", "version", "seq", "source", "vault")}
        expected = {"action": "read-fixed-version", "challenge": challenge["id"], "nonce": challenge["nonce"],
                    "target": target, "manifest": result["manifest"]}
        check(device_proof["message"] == expected, "device approval scope")
        check(target["version"] == version and target["item"] == run["AC01"]["writes"][0]["id"]
              and target["source"] == case["pins"]["source"] and target["vault"] == case["pins"]["vault"],
              "version or Vault mismatch")
        check(challenge["action"] == "restore-challenge" and grant["action"] == "allowed"
              and finish["action"] == "read-complete" and challenge["target"] == target, "read sequence")
        for key in ("challenge", "nonce", "target", "manifest"):
            check(grant[key] == finish[key] == expected[key], "read binding")
        challenge_ids.add(challenge["id"])
    check(len(challenge_ids) == 2, "separate authorizations required")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("run", type=Path)
    args = cli.parse_args()
    verify(json.loads(args.run.read_bytes()))
    print("2 device signatures and 6 verifier signatures verified for versions 1 and 2")
