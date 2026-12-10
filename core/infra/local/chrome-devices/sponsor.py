"""Enable or approve pairing with the actual existing, encrypted SP06 Owner profile."""
import argparse
import base64
from getpass import getpass
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import time

import jwt
from control import HERE, binding, control
from client import Client, profile_file, password_key, decode, packet, encode, b64, hkdf
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from protocol import hash64, jwk, proof_public, thumbprint


def post(client, op, body):
    path = "/pair/"+op
    claims = dict(htm="POST", htu=client.origin+path, jti=secrets.token_urlsafe(20),
                  iat=int(time.time()), ath=hash64(client.token.encode()), payload=hash64(encode(body)))
    proof = jwt.encode(claims, client.key, algorithm="ES256",
                       headers={"typ":"dpop+jwt", "jwk":jwk(client.key.public_key())})
    return client.post(path, body, {"Authorization":"DPoP "+client.token,"DPoP":proof})


def setup(client, password, trust, binaries):
    scope = trust["scope"]
    if (scope["owner"],scope["deployment"],scope["vault"]) != tuple(client.profile["header"][i] for i in (5,4,6)):
        raise ValueError("unexpected pairing authority")
    with subprocess.Popen(["node",str(HERE/"pake.cjs"),str(binaries)],stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE,text=True,encoding="utf8") as proc:
        def pake(**data):
            proc.stdin.write(json.dumps(data)+"\n")
            proc.stdin.flush()
            return json.loads(proc.stdout.readline())["value"]
        try:
            one = pake(op="register-start", password=base64.b64encode(password.encode()).decode())
            two = post(client,"register",{"registration":one})
            record = pake(op="register-finish",scope=scope,public=trust["public"],registration=two["value"])
            return post(client,"install",{"registration":record})["value"]
        finally:
            proc.stdin.close()


def approve(client, password, request, signing, recipient):
    record = post(client,"review",{"request":request})
    expected = dict(owner=client.profile["header"][5], deployment=client.config["identity"]["deployment"],
                    vault=client.config["vault"], purpose="add-device", request=request, signing=signing, recipient=recipient)
    if record["binding"] != expected or record["state"] not in ("pending","approved"):
        raise ValueError("observed request or fingerprint differs")
    decision = post(client,"decide",dict(request=request,binding=expected,decision="approve"))
    if decision["state"] != "approved" or decision["binding"] != expected:
        raise ValueError("changed decision")
    detail = post(client,"delivery-details",{"request":request})
    ctx, peer = detail["context"], proof_public(detail["recipient"])
    expected_ctx = ["kagishiro-device-delivery",1,expected["owner"],expected["deployment"],expected["vault"],
                    "add-device",request,decision["approval"],signing,recipient,client.device]
    if ctx[:-1] != expected_ctx or ctx[-1] <= time.time() or thumbprint(peer) != recipient:
        raise ValueError("wrong delivery target")
    salt = client.profile["header"][-1]
    derived = password_key(password,decode(salt))
    # Re-open the original Owner wrapper for this specific handoff.
    raw = packet(client.profile["header"],"daily-vault-key","owner",1,decode(client.profile["material"]),derived,
                 existing=client.profile["envelope"]["daily"]["owner"])
    ephemeral = ec.generate_private_key(ec.SECP256R1())
    shared = ephemeral.exchange(ec.ECDH(),peer)
    def seal(scope, value):
        iv = os.urandom(12)
        aes = AESGCM(hkdf(shared, derived, encode(scope)))
        return {"iv":b64(iv), "sealed":b64(aes.encrypt(iv,value,encode(scope)))}
    receipt = os.urandom(32)
    pub, signer = jwk(ephemeral.public_key()), jwk(client.key.public_key())
    offered = dict(context=ctx,ephemeral=pub,salt=salt,signer=signer,commitment=hashlib.sha256(receipt).hexdigest(),
                   **seal(ctx, raw+receipt+encode([])))
    signed = [ctx,[pub[k] for k in ("kty","crv","x","y")],salt,offered["iv"],offered["sealed"],offered["commitment"]]
    r,s = decode_dss_signature(client.key.sign(encode(signed),ec.ECDSA(hashes.SHA256())))
    offered["signature"] = b64(r.to_bytes(32,"big")+s.to_bytes(32,"big"))
    result = post(client, "delivery-offer", dict(request=request,approval=decision["approval"],signing=signing,
                  recipient=recipient,packet=offered,probe=seal(["kagishiro-receipt-only-v1",*ctx],receipt)))
    if not result["offered"]:
        raise ValueError("offer not acknowledged")
    return decision


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["enable","approve"])
    p.add_argument("installation",type=Path)
    p.add_argument("profile",type=Path)
    p.add_argument("binaries",type=Path)
    args = p.parse_args()
    cfg=json.loads((args.installation/"deployment.json").read_bytes())
    password=getpass("Original Master Password: ")
    profile,raw=profile_file(args.profile,password,cfg,False)
    client=Client(cfg,profile,raw,cfg["caPem"])
    client.login({"ownerCode":getpass("Local Owner code: "),"mfaCode":getpass("Local MFA code: ")})
    if args.action=="enable":
        trust=control(binding.stack.Stack(cfg),"device-pair-trust",{})
        print("Pairing enabled:",setup(client,password,trust,args.binaries))
    else:
        print("Vault",cfg["vault"],"Deployment",cfg["identity"]["deployment"])
        print(json.dumps(approve(client,password,input("New device request: ").strip(),
                                 input("Observed signing fingerprint: ").strip(),
                                 input("Observed recipient fingerprint: ").strip())))
