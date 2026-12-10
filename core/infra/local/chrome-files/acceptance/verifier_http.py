"""Acceptance container entry point; preserve the DR authority, request rules and signed receipts."""
import base64
import json
import os
from pathlib import Path
import sys
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, "/runtime")
from authority import DeviceAuthority, Handler, HTTPServer
from wire_probe import observed_handler


class WitnessedAuthority(DeviceAuthority):
    """Keep public signatures for completed test reads, after the base verifier accepts."""
    def __init__(self):
        super().__init__()
        self.in_progress = {}
        verifier_public = self.signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.receipts = {"deviceSpki": self.config["ownerSpki"],
                         "verifierPublic": base64.b64encode(verifier_public).decode(), "completed": []}

    def dispatch(self, path, body):
        envelope = super().dispatch(path, body)
        message = envelope["message"]
        if path == "/challenge":
            self.in_progress[message["id"]] = {"challenge": envelope}
        elif path == "/approve":
            device_proof = {"message": body["request"], "signature": body["signature"]}
            self.in_progress[message["challenge"]].update(deviceProof=device_proof, grant=envelope)
        elif path == "/finish":
            proof = self.in_progress.pop(message["challenge"])
            self.receipts["completed"].append({**proof, "finish": envelope})
            # The handles in this file have already been consumed. The mount is temporary.
            dest = Path("/tmp/reader-completed.json")
            tmp = dest.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.receipts), encoding="utf8")
            os.replace(tmp, dest)
        return envelope


if __name__ == "__main__":
    handler = observed_handler(Handler, json.loads(os.environ["KG_FILE_MARKERS"]), "/tmp/reader-wire.json")
    with HTTPServer(("0.0.0.0", 8046), handler) as server:
        server.authority = WitnessedAuthority()
        server.serve_forever()
