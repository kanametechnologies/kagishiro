"""Trusted local management client. Confirm only a named login on the selected deployment."""
import argparse
from getpass import getpass
import json
from pathlib import Path
import re
import secrets
import time

import jwt
from enable import Client, material, policy, profile_file
from client import make_proof
from hashlib import sha256

BASE = "/management/"


def rpc(client, action, body=None, *, authorized=False):
    method = "GET" if action == "devices" else "POST"
    path = BASE + action
    headers = {}
    if authorized:
        headers = {"Authorization": "DPoP " + client.token,
                   "DPoP": make_proof(client.key, method, client.origin + path, client.token)}
    elif action in ("start","claim","devices","logout"):
        if action == "start":
            client.management_page = secrets.token_urlsafe(32)
        headers["X-Kagishiro-Page"] = getattr(client, "management_page", "")
    return client.request(method, path, body, headers)


def confirm(challenge, client, request, password, wrapped, *, now=None):
    config = client.config
    sid = jwt.decode(client.token, options={"verify_signature": False})["sid"]
    expected = ["kg-management-login-v1", config["identity"]["deployment"], config["identity"]["source"],
                config["vault"], client.profile["header"][5], client.device, "management-login", request]
    now = time.time() if now is None else now
    if (not isinstance(challenge, list) or len(challenge) != 12 or challenge[:8] != expected
            or not re.fullmatch("[0-9a-f]{64}",challenge[8])
            or challenge[9] != sha256(sid.encode()).hexdigest()
            or type(challenge[10]) is not int or not now < challenge[10] <= int(now)+60
            or not re.fullmatch("[A-Za-z0-9_-]{43}", challenge[11])):
        raise ValueError("wrong-management-confirmation")
    return policy("sign", password, {**material(client.profile), "policyKey": json.loads(wrapped.read_bytes())}, challenge)


def checked(response):
    status, data = response
    if status != 200:
        raise ValueError(f"management request refused ({status})")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path)
    parser.add_argument("profile", type=Path)
    parser.add_argument("wrapped_policy", type=Path)
    args = parser.parse_args()
    config = json.loads((args.installation/"deployment.json").read_bytes())
    pro, clear = profile_file(args.profile,getpass("Unlock the Owner device: "),config,False)
    page, device = (Client(config, pro, clear, config["caPem"]) for _ in range(2))
    device.login(dict(ownerCode=getpass("Local Owner code: "),mfaCode=getpass("Local MFA code: ")))
    request = checked(rpc(page,"start",{}))["request"]
    challenge = checked(rpc(device,"challenge",{"request":request},authorized=True))["challenge"]
    print("Management login",config["identity"]["deployment"],config["vault"],device.device)
    proof = confirm(challenge,device,request,getpass("Re-enter Master Password for management login: "),args.wrapped_policy)
    checked(rpc(device,"confirm",dict(request=request,proof=proof),authorized=True))
    checked(rpc(page,"claim",{"request":request}))
    print(json.dumps(checked(rpc(page,"devices")),ensure_ascii=False,indent=2))
    checked(rpc(page,"logout",{}))


if __name__=="__main__":
    main()
