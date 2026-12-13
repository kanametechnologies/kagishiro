"""Short-lived loopback reader. Only the independent device directory is mounted."""
import base64
import json
import os
from pathlib import Path
import sqlite3
import sys
import time

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

sys.path.insert(0, "/runtime")
from authority import DeviceAuthority, Handler, HTTPServer


def serve():
    config = json.loads(os.environ["KG_READER_SCOPE"])
    with sqlite3.connect("file:/freshness/devices.sqlite?mode=ro", uri=True) as db:
        revision, = db.execute("SELECT coalesce(max(seq),0) FROM events").fetchone()
    key = ed25519.Ed25519PrivateKey.generate()
    # Both directories are private tmpfs mounts. A new reader requires a new online pin.
    Path("/identity/signer").write_bytes(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
    Path("/identity/scope.json").write_text(json.dumps(config))
    deadline = int(time.time()) + 1800
    policy = dict(source=config["source"], vault=config["vault"], key=config["ownerSpki"],
                  revision=revision, status="active", validUntil=deadline * 1000)
    Path("/authorization/current.json").write_text(json.dumps(policy))
    with HTTPServer(("0.0.0.0", 8046), Handler) as server:
        server.authority = DeviceAuthority()
        server.authority.current()
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        Path("/identity/public.json").write_text(json.dumps({
            "verifierPublic": base64.b64encode(public).decode(), "expires": deadline}))
        server.timeout = 2
        while time.time() < deadline:
            server.handle_request()


if __name__ == "__main__":
    serve()
