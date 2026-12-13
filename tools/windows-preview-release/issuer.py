"""Local engineering issuer. Never ships its Windows-user-protected disposable key."""
import argparse
import datetime as dt
import hashlib
import json
import subprocess
from pathlib import Path

import win32crypt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID


ROOT = Path(__file__).resolve().parents[2]
VERSION = "0.1.0-preview.3"
PROTOCOL = "kagishiro-persistent-v1"
EXE = f"Kagishiro-{VERSION}-windows-x64-setup.exe"
ZIP = f"Kagishiro-{VERSION}-chrome-offline.zip"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def encoded(obj):
    return (json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()


def enroll(owner):
    keyfile = owner / "issuer.dpapi"
    owner.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Kagishiro WREL-03 local test issuer")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=30)).sign(key, hashes.SHA256()))
    der = cert.public_bytes(serialization.Encoding.DER)
    secret = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                               serialization.NoEncryption())
    # CurrentUser DPAPI, UI forbidden. Refuse to replace an enrolled identity.
    protected = win32crypt.CryptProtectData(secret, "Kagishiro local test issuer", None, None, None, 1)
    with keyfile.open("xb") as out:
        out.write(protected)
    (owner / "publisher.cer").write_bytes(der)
    (owner / "trusted-pin.txt").write_text(hashlib.sha256(der).hexdigest() + "\n", encoding="ascii")


def source_lock(output):
    # Capture the working bytes of the repository inputs, including uncommitted source.
    # Never inventory Owner state, local fixtures, ignored build products or private keys.
    paths = subprocess.check_output(["git", "-C", str(ROOT), "ls-files", "--cached", "--others",
                                     "--exclude-standard", "-z", "--", "core", "clients", "packages",
                                     "tools", "docs/third-party", "LICENSE"]).decode().split("\0")
    files = {s: sha(ROOT / s) for s in sorted(set(paths)) if s and (ROOT / s).is_file()
             and "__pycache__" not in s.split("/") and not s.endswith(".pyc")}
    commit = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
    output.write_bytes(encoded({"baseCommit": commit, "workingFiles": files}))


def sign(owner, bundle, lock):
    def artifact(name):
        path = bundle / name
        return {"name": name, "bytes": path.stat().st_size, "sha256": sha(path)}
    cert_bytes = (owner / "publisher.cer").read_bytes()
    key = serialization.load_der_private_key(
        win32crypt.CryptUnprotectData((owner / "issuer.dpapi").read_bytes(), None, None, None, 1)[1], None)
    if key.public_key().public_numbers() != x509.load_der_x509_certificate(cert_bytes).public_key().public_numbers():
        raise ValueError("Issuer certificate does not match the enrolled key")
    for name in ("release-manifest.json", "release-manifest.sig", "publisher.cer"):
        if (bundle / name).exists():
            raise FileExistsError(f"Use a new candidate directory; {name} already exists.")
    manifest = encoded({"format": "kagishiro.windows-local-preview.v1", "project": "kagishiro",
                        "platform": "windows-x64", "version": VERSION, "protocol": PROTOCOL,
                        "commit": json.loads(lock.read_bytes())["baseCommit"], "sourceTree": sha(lock),
                        "setup": artifact(EXE), "plugin": artifact(ZIP)})
    signature = key.sign(manifest, padding.PKCS1v15(), hashes.SHA256())
    (bundle / "publisher.cer").write_bytes(cert_bytes)
    (bundle / "release-manifest.sig").write_bytes(signature)
    (bundle / "release-manifest.json").write_bytes(manifest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("enroll").add_argument("owner", type=Path)
    commands.add_parser("lock").add_argument("output", type=Path)
    signer = commands.add_parser("sign")
    for arg in ("owner", "bundle", "lock"):
        signer.add_argument(arg, type=Path)
    args = parser.parse_args()
    if args.command == "enroll":
        enroll(args.owner)
    elif args.command == "lock":
        source_lock(args.output)
    else:
        sign(args.owner, args.bundle, args.lock)
