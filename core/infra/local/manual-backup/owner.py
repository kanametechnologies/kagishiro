"""Owner CLI and trusted-client operations for a local manual snapshot."""
import argparse
import base64
from getpass import getpass
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

HERE = Path(__file__).resolve().parent
LOCAL = HERE.parent
ROOT = LOCAL.parents[2]
sys.path.insert(0, str(LOCAL / "persistent-stack"))
from client import Client, make_proof, profile_file


def wire(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def policy(op, password, profile, challenge=None):
    module = importlib.util.spec_from_file_location("restore_package", ROOT / "clients/disaster-restore/package.py")
    package = importlib.util.module_from_spec(module)
    module.loader.exec_module(package)
    with tempfile.TemporaryDirectory() as directory:
        target = Path(directory)
        package.install(target, {"format":"native", "authority":"http://127.0.0.1:1"})
        (target / "package.json").write_text('{"type":"module"}', encoding="utf8")
        shutil.copyfile(HERE / "policy.mjs", target / "policy.mjs")
        result = subprocess.run(["node", "--no-warnings", str(target / "policy.mjs")], encoding="utf8",
                                input=wire(dict(op=op, password=password, profile=profile, challenge=challenge)).decode(),
                                capture_output=True, timeout=20)
    if result.returncode:
        raise ValueError("local-password-confirmation")
    return json.loads(result.stdout)


def material(profile):
    head = profile["header"]
    return dict(deployment=head[4], owner=head[5], vault=head[6], salt=head[-1], ownerMaterial=profile["material"])


def provision(keys_path, profile, device, password):
    entry = policy("setup", password, material(profile))
    with keys_path.open("x", encoding="utf8") as out:
        json.dump(entry, out)
    spki = device.key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"device": device.device, "deviceSpki": base64.b64encode(spki).decode(), "confirmationKey": entry["publicKey"]}


def sign(challenge, intent, password, profile, keys_path, approved):
    if not approved:
        raise ValueError("local-cancel")
    if len(challenge) != 4 or challenge[:2] != ["kg-sensitive-confirm-v1", intent]:
        raise ValueError("unexpected-confirmation-scope")
    return policy("sign", password, {**material(profile), "policyKey":json.loads(keys_path.read_bytes())}, challenge)


def message(device, verb, intent, challenge=None, confirmation=""):
    session = {}
    if device.token:
        session = {"token":device.token, "proof":make_proof(device.key, "GET", device.origin + "/items", device.token)}
    signed = ["kg-sensitive-device-v1", verb, intent, digest(wire(challenge)), digest(confirmation.encode()), digest(wire(session))]
    proof = device.key.sign(wire(signed), ec.ECDSA(hashes.SHA256()))
    return dict(verb=verb, intent=intent, challenge=challenge, confirmation=confirmation, session=session,
                deviceProof=base64.urlsafe_b64encode(proof).decode().rstrip("="))


def send(project, payload):
    p = subprocess.run(["docker", "--context", "default", "ps", "-q", "--filter",
                        "label=com.docker.compose.project=" + project, "--filter",
                        "label=com.docker.compose.service=owner-channel"], capture_output=True, check=True, text=True)
    (cid,) = p.stdout.split()
    p = subprocess.run(["docker", "--context", "default", "exec", "-i", cid, "/usr/bin/python3",
                        "-B", "/manual/transport.py"], capture_output=True, check=True, input=wire(payload))
    return json.loads(p.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("backup", "status"))
    parser.add_argument("deployment", type=Path)
    parser.add_argument("profile", type=Path)
    parser.add_argument("policy_key", type=Path)
    parser.add_argument("backup_config", type=Path)
    parser.add_argument("--cut", required=True, type=int)
    parser.add_argument("--operation", help="Required for status after a lost response")
    args = parser.parse_args()
    if args.action == "status" and not args.operation:
        parser.error("status requires the original --operation")
    cfg = json.loads(args.deployment.read_bytes())
    backup = json.loads(args.backup_config.read_bytes())
    profile, raw = profile_file(args.profile, getpass("Unlock local Owner profile: "), cfg, False)
    device = Client(cfg, profile, raw, cfg["caPem"])
    device.login({"ownerCode":getpass("Local Owner login code: "), "mfaCode":getpass("Local MFA code: ")})
    operation = args.operation or str(uuid4())
    intent = ["kg-sensitive-intent-v1", cfg["identity"]["source"], cfg["vault"], device.device,
              "manual-backup", cfg["vault"], args.cut, operation]
    print(f"Manual backup | Vault {cfg['vault']} | cut {args.cut} | operation {operation}", flush=True)
    def rpc(verb, challenge=None, proof=""):
        reply = send(backup["project"], message(device, verb, intent, challenge, proof))
        if not reply["ok"]:
            raise ValueError(reply["reason"])
        return reply["result"]
    if args.action == "status":
        print(json.dumps(rpc("status")))
        return
    challenge = rpc("begin")["challenge"]
    if input("Confirm this scope? [yes/no] ").strip() != "yes":
        rpc("cancel")
        return
    proof = sign(challenge, intent, getpass("Re-enter the Master Password for this operation: "),
                 profile, args.policy_key, True)
    print(json.dumps(rpc("submit", challenge, proof)))


if __name__ == "__main__":
    main()
