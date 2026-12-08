"""Bind the confirmed Owner's local policy key to an already installed SP06 backup."""
import argparse
from getpass import getpass
import json
from pathlib import Path
import sys

from owner import Client, HERE, LOCAL, material, policy, profile_file, provision

sys.path.insert(0, str(LOCAL / "backup-deadline"))
from ops import Backup
from stack import Stack


def public_config(source, vault, signer, client, policy_info):
    return dict(source=source, vault=vault, archiveSha256=signer, gatewayCa=client.config["caPem"], gatewayOrigin=client.origin,
                device=client.device, deviceSpki=policy_info["deviceSpki"], confirmationKey=policy_info["confirmationKey"])


def start(backup, deploy, pins, directory):
    registry = next(s["mounts"]["/registry"] for s in Stack(deploy).status()["topology"] if s["role"] == "backend")
    backup.env.update(MANUAL_TRUST_FILE=str(pins.resolve()), REGISTRY_VOLUME=registry, SOURCE_PROJECT=deploy["project"])
    backup.compose.extend(["-f", str(HERE / "compose.yaml")])
    backup.run("up", "-d", "--wait", "manual", "owner-channel", "snapshot")
    return dict(project=backup.c["project"], currentCut=json.loads(backup.run(
        "exec", "-T", "snapshot", "/usr/bin/python3", "-B", "/app/checkpoint.py", "expected"))["cut"],
                trust=str(pins), policyFile=str(directory / "policy-key.wrapped.json"))


def main():
    import base64
    from cryptography.hazmat.primitives import serialization
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deployment", type=Path)
    parser.add_argument("owner_profile", type=Path)
    parser.add_argument("backup", type=Path)
    parser.add_argument("local_policy_directory", type=Path)
    parser.add_argument("--password-stdin", action="store_true", help="read the setup password from a private local pipe")
    args = parser.parse_args()
    deploy = json.loads(args.deployment.read_bytes())
    backup = Backup(args.backup)
    backup.verify_binding()
    if (backup.c["sourceId"], backup.c["vaultId"], backup.c["sourceVolume"]) != (
            deploy["identity"]["source"], deploy["vault"], deploy["volume"]):
        raise ValueError("local deployment differs from installed backup")
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass("Confirm original Master Password to unlock the Owner profile: ")
    profile, raw = profile_file(args.owner_profile, password, deploy, False)
    client = Client(deploy, profile, raw, deploy["caPem"])
    folder = args.local_policy_directory.resolve()
    folder.mkdir(parents=True, exist_ok=True)
    key, pins = folder / "policy-key.wrapped.json", folder / "public-trust.json"
    if pins.exists() and not key.exists():
        raise ValueError("registered local policy key missing")
    if not key.exists():
        # Refuse to silently re-register over an existing installation using another local folder.
        existing = backup.run("ps", "-aq", "snapshot")
        if existing:
            from install import DOCKER, require_result, command
            labels = f"label=com.docker.compose.project={backup.c['project']}"
            active = require_result(command(DOCKER + ["ps", "-aq", "--filter", labels, "--filter",
                                                      "label=com.docker.compose.service=manual"]), "existing-manual")
            if active:
                raise ValueError("manual installation exists; use its original local policy directory")
        provision(key, profile, client, password)
    saved = json.loads(key.read_bytes())
    # Re-installation uses the same password-protected policy key, checked locally before applying.
    policy("sign", password, {**material(profile), "policyKey":saved}, ["kg-sensitive-local-install-check", client.device])
    spki = client.key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    config = public_config(backup.c["sourceId"], backup.c["vaultId"], backup.binding()["signerSha256"],
                           client, dict(deviceSpki=base64.b64encode(spki).decode(), confirmationKey=saved["publicKey"]))
    if pins.exists():
        if json.loads(pins.read_bytes()) != config:
            raise ValueError("different pinned configuration")
    else:
        with pins.open("x", encoding="utf8") as out:
            json.dump(config, out)
    print(json.dumps(start(backup, deploy, pins, folder), indent=2))


if __name__ == "__main__":
    main()
