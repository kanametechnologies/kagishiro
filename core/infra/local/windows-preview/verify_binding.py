"""Verify public enrollment material inside the pinned Rancher backend image."""
import base64
import json
import sys

sys.path.insert(0, "/app/core/auth/device-proof-lab")
from protocol import proof_public, thumbprint
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature


def verify(expected, data):
    binding = data["binding"]
    if (set(data) != {"binding", "deviceSignature"} or set(binding) != set(expected) | {"deviceKey", "policyKey"}
            or any(binding[k] != v for k, v in expected.items())
            or any(set(binding[k]) != {"kty", "crv", "x", "y"} for k in ("deviceKey", "policyKey"))):
        raise ValueError()
    device = proof_public(binding["deviceKey"])
    proof_public(binding["policyKey"])
    if thumbprint(device) != expected["device"]:
        raise ValueError()
    sig = base64.b64decode(data["deviceSignature"] + "==", altchars=b"-_", validate=True)
    if len(sig) != 64:
        raise ValueError()
    message = json.dumps(binding, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    device.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
                  message, ec.ECDSA(hashes.SHA256()))


if __name__ == "__main__":
    try:
        verify(**json.load(sys.stdin))
    except Exception:
        sys.exit("management binding refused")
    print("verified")
