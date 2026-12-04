"""Single-card acceptance. Does not load either the SP04 item API or the browser stories."""
import argparse
import hashlib
import http.client
import json
import os
import platform
import secrets
import socket
import ssl
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import cryptography
import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path[:0] = [str(ROOT / "core/auth/device-proof-lab"), str(ROOT / "clients/shared/vault-envelope-lab")]
from protocol import b64, issue, jwk, make_proof, new_key, thumbprint
from writer import SUITE, seal
from build_image import GROUPS

def wire(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def utc():
    return datetime.now(timezone.utc).isoformat()


def envelope(deployment):
    salt, key, owner_material, password = (secrets.token_bytes(n) for n in (16, 32, 32, 32))
    password_key = hashlib.scrypt(password, salt=salt, n=32768, r=8, p=1, maxmem=67108864)
    head = ["kagishiro-envelope", 1, SUITE, "A", deployment, "owner-fixture", "vault-fixture",
            "L", 1, "scrypt", 32768, 8, 1, b64(salt)]
    fields = ["login", "合成密碼", "test", secrets.token_hex(10), "https://fixture.invalid/"]
    return dict(format=head[0], version=1, suite=SUITE, candidate="A", deployment=deployment, owner=head[5],
                vault=head[6], snapshot="L", vaultGeneration=1,
                kdf={"name":"scrypt","N":32768,"r":8,"p":1,"salt":b64(salt)},
                daily={"owner":seal(head,"daily-vault-key","owner",1,owner_material,password_key,key)},
                objects={"record":seal(head,"record","P3",2,key,salt,wire(fields)),
                         "attachment":seal(head,"attachment","att-01",1,key,salt,b"local fixture")})


class Compose:
    def __init__(self, image, port):
        self.project = "kgsp04-" + secrets.token_hex(6)
        self.env = {**os.environ, "KAGISHIRO_LOCAL_IMAGE": image, "KAGISHIRO_LOCAL_PORT": str(port)}

    def run(self, *args, body=None):
        result = subprocess.run(args, input=wire(body) if body is not None else b"",
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env)
        if result.returncode:
            # Do not render login credentials or application responses in failures.
            raise RuntimeError("Local command failed: " + " ".join(args[:3]) + " " + result.stderr.decode(errors="replace")[-300:])
        return result.stdout.decode().strip()

    def command(self, *args, body=None):
        return self.run("docker", "compose", "-p", self.project, "-f", str(HERE/"compose.yaml"), *args, body=body)

    def admin(self, op, args=None):
        return json.loads(self.command("exec", "-T", "backend", "/usr/bin/python3", "-B",
                                       "/app/core/infra/local/rancher/runtime.py", op, body=args))

    def topology(self):
        result = {}
        for role in ("gateway", "backend"):
            cid = self.command("ps", "-q", role)
            record, = json.loads(self.run("docker", "inspect", cid))
            result[role] = {"container":cid, "image":record["Image"], "mode":record["HostConfig"]["NetworkMode"],
                            "bindings":record["NetworkSettings"]["Ports"], "health":record["State"]["Health"]["Status"],
                            "mounts":[{"name":m["Name"],"path":m["Destination"],"writable":m["RW"]}
                                      for m in record["Mounts"] if m["Type"]=="volume"]}
        return result


class Owner:
    def __init__(self, trust, port):
        self.url = "https://127.0.0.1:" + str(port)
        assert self.url == trust["url"]
        self.port = port
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.tls.load_verify_locations(cadata=trust["caPem"])
        assert trust["caSha256"] == sha(ssl.PEM_cert_to_DER_cert(trust["caPem"]))
        self.cookie = None
        self.key = new_key()
        self.device = thumbprint(self.key.public_key())

    def fetch(self, method, path, body=None, headers=None, *, want=200, html=False):
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.tls, timeout=6)
        try:
            declared = {"Content-Type":"application/json", **(headers or {})}
            if self.cookie:
                declared["Cookie"] = self.cookie
            conn.request(method, path, wire(body) if body is not None else None, declared)
            response = conn.getresponse()
            data = response.read()
            if response.status != want:
                raise AssertionError(f"{method} {path}: expected {want}, got {response.status}")
            if response.getheader("Set-Cookie"):
                self.cookie = response.getheader("Set-Cookie").split(";", 1)[0]
            return data.decode() if html else json.loads(data)
        finally:
            conn.close()

    def signin(self, project):
        codes = project.admin("codes")
        self.fetch("POST", "/login", {"ownerCode": codes["ownerCode"]}, want=403)
        verified = self.fetch("POST", "/login", project.admin("codes"))
        assert verified == {"owner": "owner-fixture", "mfaVerified": True}
        return {"missingMfa":403, **verified}

    def challenge(self, action, digest=""):
        claim = self.fetch("POST", "/challenge", {"action":action,"digest":digest})
        who = claim["identity"]
        message = ["sp03-device-v1",who["issuer"],who["subject"],who["deployment"],action,claim["request"],
                   claim["challenge"],claim["payloadDigest"]]
        r, s = decode_dss_signature(self.key.sign(wire(message), ec.ECDSA(hashes.SHA256())))
        return claim["challenge"], b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))

    def enroll(self, project, deployment):
        key = jwk(self.key.public_key())
        reserved = project.admin("reserve", {"key": key})
        assert reserved["request"]["deployment"] == deployment and reserved["key"] == self.device
        proof = issue(self.key, "enroll-device+jwt", self.device, reserved["portal"],
                      challenge=reserved["challenge"],context=reserved["request"],display="單卡測試設備")
        rid = reserved["request"]["request"]
        approved = project.admin("approve", {"key":key,"proof":proof,"observedKey":self.device,"observedRequest":rid})
        assert approved["device"] == self.device and approved["request"] == rid
        data = envelope(deployment)
        digest = sha(wire(data))
        nonce, sig = self.challenge("first-device", digest)
        result = self.fetch("POST", "/commit", {"challenge":nonce,"signature":sig,"envelope":data})
        return result["result"], data

    def read_headers(self):
        grant = self.fetch("POST","/grant")
        access = self.fetch("POST","/token",grant,{"DPoP":make_proof(self.key,"POST",self.url+"/token")})["access_token"]
        nonce, sig = self.challenge("vault-read")
        return {"Authorization":"DPoP "+access,"DPoP":make_proof(self.key,"GET",self.url+"/item",access),
                "X-Vault-Nonce":nonce,"X-Vault-Proof":sig}


def listeners(project, port):
    # Confirm the real Windows host forward, including IPv6 and wildcard listeners.
    if os.name != "nt":
        raise RuntimeError("This acceptance profile requires Windows Rancher Desktop")
    command = f"@(Get-NetTCPConnection -State Listen -LocalPort {port} -ErrorAction SilentlyContinue | Select-Object -ExpandProperty LocalAddress) -join ','"
    return sorted(project.run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command).split(","))


def main():
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    p = argparse.ArgumentParser()
    p.add_argument("--image", required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    if args.output.exists():
        raise SystemExit("Choose a fresh output")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port = sock.getsockname()[1]
    project = Compose(args.image, port)
    paths = [ROOT / directory / name for directory,names in GROUPS.items() for name in names]
    paths += [HERE / name for name in ("compose.yaml","verify.py","build_image.py")]
    record = {"story":"SP04-01","started":utc(),"project":project.project,"hostPort":port,
              "sourceSha256LF":{p.relative_to(ROOT).as_posix():sha(p.read_bytes().replace(b"\r\n",b"\n")) for p in paths},
              "windows":platform.version(),"hostPython":platform.python_version(),
              "hostCrypto":cryptography.__version__, "hostJwt":jwt.__version__,
              "engine":project.run("docker","version","--format","{{.Server.Version}}"),
              "compose":project.run("docker","compose","version","--short"), "rdctl":project.run("rdctl","version")}
    assert project.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+project.project) == ""
    try:
        project.command("up","-d","--wait","--wait-timeout","45")
        record["initialTopology"] = topology = project.topology()
        assert all(r["health"]=="healthy" for r in topology.values())
        assert topology["gateway"]["bindings"]=={"8443/tcp":[{"HostIp":"127.0.0.1","HostPort":str(port)}]}
        assert not topology["backend"]["bindings"] and topology["backend"]["mode"]=="none"
        addresses = listeners(project, port)
        assert addresses == ["127.0.0.1"], addresses
        record["windowsListeners"] = addresses
        trust = project.admin("trust")
        record["trust"] = {k:v for k,v in trust.items() if k!="caPem"}
        owner = Owner(trust, port)
        assert trust["deployment"] in owner.fetch("GET","/",html=True) and owner.fetch("GET","/health")=={"ready":True}
        logs = project.command("logs", "--no-log-prefix", "--no-color", "backend").splitlines()
        public_logs = [json.loads(line) for line in logs if line.strip()]
        assert len(public_logs)==1 and public_logs[0]=={"ready": True,**record["trust"]}
        record["startup"] = public_logs[0]
        record["initialState"] = project.admin("state")
        assert record["initialState"]=={"counts":[0]*4,"linked":[]}
        record["login"] = owner.signin(project)
        receipt, original = owner.enroll(project, trust["deployment"])
        record["before"] = project.admin("state")
        row, = record["before"]["linked"]
        digest = sha(wire(original))
        assert record["before"]["counts"]==[1]*4
        assert (row["result"],row["envelopeSha256"],row["publicKeyJkt"])==(receipt,digest,owner.device)
        assert owner.fetch("GET","/item",headers=owner.read_headers())==original
        record["positiveRead"] = {"http":200,"bytes":len(wire(original)),"sha256":digest}
        headers = owner.read_headers()
        project.command("stop","gateway")
        failure = None
        try:
            owner.fetch("GET","/item",headers=headers)
        except (OSError, http.client.HTTPException) as err:
            failure = type(err).__name__
        assert failure is not None
        record["gatewayStopped"] = {"error":failure,"ciphertextReceived":0,
            "gateway":project.command("ps","--status","running","-q","gateway"),"backend":project.command("ps","-q","backend")}
        assert not record["gatewayStopped"]["gateway"] and record["gatewayStopped"]["backend"]==topology["backend"]["container"]
        project.command("down")
        project.command("up","-d","--wait","--wait-timeout","45")
        again = project.topology()
        assert all(again[k]["container"] != topology[k]["container"] and again[k]["health"]=="healthy" for k in again)
        assert again["backend"]["mounts"]==topology["backend"]["mounts"] and project.admin("trust")==trust
        record["recreatedTopology"] = again
        owner.cookie = None
        record["freshLogin"] = owner.signin(project)
        fetched = owner.fetch("GET","/item",headers=owner.read_headers())
        assert fetched == original
        record["after"] = project.admin("state")
        assert record["after"] == record["before"]
        record["afterRead"] = {"http":200,"bytes":len(wire(fetched)),"sha256":sha(wire(fetched))}
        record["verdict"] = {k:"pass" for k in ("AC01","AC02","AC03")}
    finally:
        # The project was generated by this invocation and had no existing volumes.
        project.command("down","--volumes")
    record["cleaned"] = not project.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+project.project)
    assert record["cleaned"]
    record["finished"] = utc()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(record,out,ensure_ascii=False,indent=2)
        out.write("\n")
    print(record["verdict"])


if __name__=="__main__":
    main()
