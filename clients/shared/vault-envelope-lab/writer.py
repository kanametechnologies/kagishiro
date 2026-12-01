"""Build the ten deterministic SP02-01 vectors from published test inputs."""

import argparse
import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


ROOT = Path(__file__).resolve().parents[3]
SNAPSHOTS = ROOT / "test-fixtures/vault-history/snapshots"
SUITE = "scrypt-hkdf-sha256-aes256gcm-v1"
VAULT_DIGEST = {
    "S1": "29f2fca0a58b2282db6db949de8d466d774b50f603ebc373eb2c62104885c8d4",
    "L": "43135835e7346bbce185f2097d6459e720b46d398b3fee314107b1ab614e4cbb",
}
ATTACHMENT_DIGEST = "997e1c3bb93a897334b882b4883a65c4a95cfd2b9666a08d35cb70615d6aaaea"


def sample(label):
    return hashlib.sha256(("kagishiro/sp02-01/public-fixture/" + label).encode("utf-8")).digest()


def b64(value):
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def hkdf(secret, salt, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(secret)


def seal(header, purpose, identity, revision, secret, salt, plaintext):
    context = [*header, purpose, identity, revision]
    key = hkdf(secret, salt, encode(["key", *context]))
    # Deterministic nonce only for the pinned synthetic inputs (see build).
    nonce = hashlib.sha256(encode(["fixture-nonce", *context])).digest()[:12]
    sealed = AESGCM(key).encrypt(nonce, plaintext, encode(["aad", *context]))
    return dict(purpose=purpose, id=identity, revision=revision, nonce=b64(nonce),
                ciphertext=b64(sealed[:-16]), tag=b64(sealed[-16:]))


def build(candidate, stage, rotate=False):
    raw_state = (SNAPSHOTS / stage / "vault.json").read_bytes()
    attachment = (SNAPSHOTS / stage / "attachment.bin").read_bytes()
    if (hashlib.sha256(raw_state).hexdigest() != VAULT_DIGEST[stage]
            or hashlib.sha256(attachment).hexdigest() != ATTACHMENT_DIGEST):
        raise ValueError("The fixed SP01-02 fixture bytes changed")
    state = json.loads(raw_state)
    salt = sample(candidate + "/salt")[:16]
    password = sample("correct-input").hex().encode("ascii")
    password_key = hashlib.scrypt(password, salt=salt, n=32768, r=8, p=1, dklen=32, maxmem=67108864)
    vault_key = sample(candidate + "/vault-key")
    header = ["kagishiro-envelope", 1, SUITE, candidate, "deploy-fixture", state["ownerId"],
              state["vaultId"], stage, 1, "scrypt", 32768, 8, 1, b64(salt)]
    daily = {}
    slots = ["owner"] if candidate == "A" else ["device-a", "device-b"]
    for slot in slots:
        revision = 2 if rotate and slot in ("owner", "device-a") else 1
        local_material = sample(f"{candidate}/{slot}/{revision}")
        daily[slot] = seal(header, "daily-vault-key", slot, revision, local_material, password_key, vault_key)
    item = state["items"]["P3"]
    # The subset of fields and their serialization are pinned in FORMAT.md.
    plaintext = encode([item["type"], item["title"], item["fields"]["username"],
                        item["fields"]["password"], item["fields"]["url"]])
    return {
        "format": header[0], "version": header[1], "suite": SUITE, "candidate": candidate,
        "deployment": header[4], "owner": header[5], "vault": header[6], "snapshot": stage,
        "vaultGeneration": 1, "kdf": {"name": "scrypt", "N": 32768, "r": 8, "p": 1, "salt": b64(salt)},
        "daily": daily,
        "recovery": seal(header, "recovery-vault-key", "owner", 1, password_key, salt, vault_key),
        "objects": {
            "record": seal(header, "record", "P3", item["version"], vault_key, salt, plaintext),
            "attachment": seal(header, "attachment", "att-01", 1, vault_key, salt, attachment),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory")
    directory = parser.parse_args().output
    directory.mkdir(parents=True, exist_ok=False)
    for candidate in ("A", "B"):
        for stage in ("S1", "L"):
            vector = build(candidate, stage)
            for subset in ("complete", "daily"):
                package = dict(vector)
                if subset == "daily":
                    del package["recovery"]
                data = (json.dumps(package, indent=2) + "\n").encode("utf-8")
                (directory / f"{candidate}-{stage}-{subset}.json").write_bytes(data)
        rotated = build(candidate, "L", rotate=True)
        (directory / f"{candidate}-L-rotated.json").write_bytes((json.dumps(rotated, indent=2) + "\n").encode())


if __name__ == "__main__":
    main()
