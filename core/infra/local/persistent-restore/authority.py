"""SP04 verifier using the separate SP05 directory, with public-only audit receipts."""
import base64
import hashlib
import json
import sys

from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, "/base")
from verifier import Authority, Handler, HTTPServer, Refused, wire


def encoded(number):
    return base64.urlsafe_b64encode(number.to_bytes(32, "big")).decode().rstrip("=")


class DeviceAuthority(Authority):
    def __init__(self):
        super().__init__()
        if not isinstance(self.owner, ec.EllipticCurvePublicKey) or not isinstance(self.owner.curve, ec.SECP256R1):
            raise ValueError("expected a pinned P-256 public key")
        public = self.owner.public_numbers()
        jwk = dict(crv="P-256", kty="EC", x=encoded(public.x), y=encoded(public.y))
        expected = base64.urlsafe_b64encode(hashlib.sha256(wire(jwk)).digest()).decode().rstrip("=")
        if self.config.get("directoryDevice") != expected:
            raise ValueError("directory identity differs from enrolled public key")

    def dispatch(self, path, body):
        try:
            result = super().dispatch(path, body)
        except Refused as error:
            print(json.dumps({"decision": "denied", "reason": str(error)}), flush=True)
            raise
        message = result["message"]
        print(json.dumps({"decision": message["action"], "target": message["target"],
                          "manifest": message.get("manifest"), "device": self.config["directoryDevice"]}), flush=True)
        return result


if __name__ == "__main__":
    with HTTPServer(("0.0.0.0", 8046), Handler) as server:
        server.authority = DeviceAuthority()
        server.serve_forever()
