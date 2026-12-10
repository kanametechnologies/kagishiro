"""Install an explicitly Owner-authorized local management binding, or re-enable the same one."""
import argparse
import base64
import json
from getpass import getpass
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LOCAL = HERE.parent
sys.path[:0] = [str(LOCAL/"persistent-stack"), str(LOCAL/"manual-backup")]
from stack import FILES, Stack, call
from owner import material, policy, provision, wire
from client import Client, jwk, profile_file
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature


def bind(device, password, wrapped, path):
    if not wrapped.is_file():
        raise ValueError("select an existing wrapped policy key or explicitly request creation")
    config = device.config
    policy_key = json.loads(wrapped.read_bytes())
    manifest = dict(schema="kg-management-install-v1", deployment=config["identity"]["deployment"],
                    source=config["identity"]["source"], vault=config["vault"], owner=device.profile["header"][5],
                    device=device.device, deviceKey=jwk(device.key.public_key()), policyKey=policy_key["publicKey"])
    policy("sign", password, {**material(device.profile), "policyKey": policy_key},
           ["kg-management-local-binding-check", manifest])
    r, s = decode_dss_signature(device.key.sign(wire(manifest), ec.ECDSA(hashes.SHA256())))
    signature = base64.urlsafe_b64encode(r.to_bytes(32, "big")+s.to_bytes(32, "big")).decode().rstrip("=")
    if path.exists():
        if json.loads(path.read_bytes())["binding"] != manifest:
            raise ValueError("installed management binding differs")
    else:
        with path.open("x", encoding="utf8") as out:
            json.dump(dict(binding=manifest,deviceSignature=signature),out)


def overlay(stack, binding, extra=()):
    cmd = stack.docker + ["compose", "-p", stack.c["project"]]
    for item in (*FILES, HERE/"compose.yaml", *extra):
        cmd.extend(["-f", str(item)])
    env = {**stack.env, "KG_MANAGEMENT_BINDING": str(binding.resolve())}
    def compose(*args):
        return call(cmd + list(args), env=env)
    return compose


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("installation", type=Path)
    cli.add_argument("profile", type=Path, help="the enrolled Owner's encrypted device profile")
    cli.add_argument("wrapped_policy", type=Path, help="existing SP06-07 wrapped policy key or a new private output")
    cli.add_argument("--create-policy", action="store_true", help="explicit initial Owner binding for an installation without one")
    args = cli.parse_args()
    config = json.loads((args.installation/"deployment.json").read_bytes())
    stack = Stack(config)
    current = stack.status()
    if current["source"] != config["identity"]["source"]:
        raise ValueError("wrong active source")
    cid = stack.compose("ps","-q","backend")
    entry = json.loads(call(stack.docker+["inspect",cid,"--format","{{json .Config.Cmd}}"]))
    if entry[-2:] != ["/persistent/server.py", "serve"] and entry[-1:] != ["/mgmt/service.py"]:
        raise ValueError("existing backend overlay: compose the management mixins with that handler and retain its mounts")
    password = getpass("Re-enter original Owner Master Password: ")
    profile, clear = profile_file(args.profile, password, config, False)
    device = Client(config, profile, clear, config["caPem"])
    linked = stack.admin("state")["linked"]
    if len(linked) != 1 or linked[0]["publicKeyJkt"] != device.device:
        raise ValueError("original enrolled Owner key required")
    pin = args.installation/"management-public.json"
    if args.create_policy:
        if pin.exists() or args.wrapped_policy.exists():
            raise ValueError("preserve existing Owner binding")
        provision(args.wrapped_policy, profile, device, password)
    bind(device, password, args.wrapped_policy, pin)
    overlay(stack,pin)("up","-d","--wait","--no-deps","backend")
    print("Management API enabled for",current["deployment"],current["vault"])


if __name__ == "__main__":
    main()
