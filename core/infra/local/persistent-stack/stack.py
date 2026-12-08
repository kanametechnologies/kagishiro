"""Owner's versioned entry point for a retained, loopback-only Rancher stack."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
RANCH = HERE.parent / "rancher"
IMAGE = "kagishiro-sp04-local:ef40a320eef61e95"
DIGEST = "sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b"
FILES = [RANCH / "compose.yaml", RANCH / "trial.yaml", HERE / "compose.yaml"]
FORMAT = "kagishiro-persistent-v1"


def digest(path):
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def check_package():
    for line in (HERE / "SHA256SUMS").read_text().splitlines():
        expected, name = line.split("  ", 1)
        if digest(ROOT / name) != expected:
            raise ValueError(f"package digest mismatch: {name}")


def call(args, *, env=None, body=None):
    proc = subprocess.run(args, input=body, capture_output=True, env=env, encoding="utf8")
    if proc.returncode:
        raise RuntimeError(f"{args[0]} failed: {proc.stderr.strip()[-750:]}")
    return proc.stdout.strip()


@contextmanager
def locked(folder):
    with (folder / "lifecycle.lock").open("a+b") as f:
        if os.name == "nt":
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def save(folder, config):
    temp = folder / "deployment.tmp"
    temp.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    temp.replace(folder / "deployment.json")


class Stack:
    def __init__(self, conf):
        self.c = conf
        self.docker = ["docker", "--context", conf["context"]]
        endpoint, = json.loads(call(self.docker + ["context", "inspect", conf["context"]]))
        if not endpoint["Endpoints"]["docker"]["Host"].startswith(("npipe://", "unix://")):
            raise ValueError("local Docker socket required")
        engine = call(self.docker + ["info", "--format", "{{.OperatingSystem}}"])
        if "Rancher Desktop" not in engine:
            raise ValueError("local Rancher Desktop engine required")
        if call(self.docker+["image","inspect",IMAGE,"--format","{{.Id}}"]) != DIGEST:
            raise ValueError("image digest mismatch")
        self.env = {**os.environ, "KAGISHIRO_LOCAL_IMAGE": DIGEST, "KAGISHIRO_LOCAL_PORT": str(conf["port"]),
                    "KG_VAULT": conf["vault"], "KG_DATA_VOLUME": conf["volume"], "KG_INSTALL": conf["installation"]}

    def compose(self, *args):
        cmd = self.docker + ["compose", "-p", self.c["project"]]
        for f in FILES:
            cmd.extend(["-f",str(f)])
        return call(cmd + list(args), env=self.env)

    def admin(self, op):
        return json.loads(self.compose("exec", "-T", "backend", "/usr/bin/python3", "-B",
                                       "/app/core/infra/local/rancher/runtime.py", op))

    def status(self):
        binding = self.admin("binding")
        if (binding["format"], binding["installation"], binding["vault"]) != (FORMAT, self.c["installation"], self.c["vault"]):
            raise ValueError("deployment binding mismatch")
        rows = []
        for role in ("backend","gateway","receiver"):
            cid = self.compose("ps","-q",role)
            if not cid:
                raise ValueError("service unavailable: "+role)
            d, = json.loads(call(self.docker + ["inspect",cid]))
            ports = d["NetworkSettings"]["Ports"] or {}
            expected = {"8443/tcp": [{"HostIp":"127.0.0.1","HostPort":str(self.c["port"])}]} if role=="gateway" else {}
            if ports != expected or d["Image"] != DIGEST:
                raise ValueError("unexpected service binding or image: "+role)
            rows.append({"role":role, "container":cid, "health":d["State"]["Health"]["Status"],
                         "started":d["State"]["StartedAt"], "restart":d["HostConfig"]["RestartPolicy"]["Name"],
                         "ports":ports, "mounts":{m["Destination"]:m["Name"] for m in d["Mounts"] if m["Type"]=="volume"}})
        if rows[0]["mounts"].get("/data") != self.c["volume"]:
            raise ValueError("wrong source volume")
        return {**binding,"project":self.c["project"],"volume":self.c["volume"],"database":"enrollment.sqlite",
                "image":DIGEST,"packageSha256":digest(HERE/"SHA256SUMS"),"topology":rows}

    def preflight(self):
        # A stopped stack retains its source. Never let Compose silently replace a lost volume.
        volumes = call(self.docker+["volume","ls","-q"]).splitlines()
        if self.c["volume"] not in volumes and "identity" in self.c:
            raise ValueError("registered source volume missing")
        if self.c["volume"] in volumes:
            v, = json.loads(call(self.docker+["volume","inspect",self.c["volume"]]))
            labels = v.get("Labels") or {}
            if labels.get("com.docker.compose.project") != self.c["project"]:
                raise ValueError("source volume belongs to another project")
            if labels.get("com.docker.compose.volume") != "vault":
                raise ValueError("source volume role mismatch")
        operation = "check" if "identity" in self.c else "prepare"
        self.compose("run","--rm","--no-deps","-T","backend","/usr/bin/python3","-B","/persistent/server.py",operation)

    def up(self, recreate=False):
        self.preflight()
        flags = ["--force-recreate"] if recreate else []
        self.compose("up", "-d", "--wait", "--wait-timeout", "75", *flags, "backend","receiver")
        b = self.admin("binding")
        identity = {k:b[k] for k in ("installation","deployment","caSha256","vault","source")}
        if "identity" in self.c and self.c["identity"] != identity:
            self.compose("stop","gateway","backend")
            raise ValueError("pinned deployment, CA, source or vault changed")
        self.c["identity"] = identity
        trust = self.admin("trust")
        self.c["caPem"] = trust["caPem"]
        self.compose("up","-d","--no-deps","--wait","--wait-timeout","75",*flags,"gateway")
        return self.status()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["install","up","status","stop","recreate","codes"])
    parser.add_argument("folder", type=Path)
    parser.add_argument("--project")
    parser.add_argument("--port",type=int,default=18443)
    parser.add_argument("--context",default="default")
    parser.add_argument("--expect-volume")
    parser.add_argument("--expect-vault")
    args = parser.parse_args()
    check_package()
    dest = args.folder.resolve()
    if args.operation=="install":
        dest.mkdir(parents=True,exist_ok=True)
    with locked(dest):
        cfg_file = dest/"deployment.json"
        if args.operation=="install" and not cfg_file.exists():
            project = args.project or "kg-persistent-"+secrets.token_hex(6)
            if not re.fullmatch(r"[a-z][a-z0-9-]{2,48}",project) or not 1<=args.port<=65535:
                raise ValueError("invalid project or port")
            c = {"format":FORMAT,"installation":secrets.token_hex(16),"vault":"vault-"+secrets.token_hex(12),
                 "project":project,"port":args.port,"context":args.context,"volume":project+"_vault"}
            stack = Stack(c)
            for kind,opts in (("volume",["ls","-q"]),("ps",["-aq"]),("network",["ls","-q"])):
                if call(stack.docker+[kind,*opts,"--filter","label=com.docker.compose.project="+project]):
                    raise ValueError("choose a fresh project")
            save(dest,c)
        c = json.loads(cfg_file.read_text(encoding="utf8"))
        if c["format"]!=FORMAT or (args.project and args.project!=c["project"]):
            raise ValueError("wrong deployment configuration")
        if args.expect_volume and args.expect_volume!=c["volume"]:
            raise ValueError("requested source volume mismatch")
        if args.expect_vault and args.expect_vault!=c["vault"]:
            raise ValueError("requested vault mismatch")
        stack = Stack(c)
        if args.operation in ("install","up","recreate"):
            result = stack.up(args.operation=="recreate")
            save(dest,c)
        elif args.operation=="stop":
            stack.compose("stop")
            result = {"project":c["project"],"stopped":True,"volume":c["volume"]}
        elif args.operation=="codes":
            result = stack.admin("codes")
        else:
            result = stack.status()
        print(json.dumps(result,ensure_ascii=False,indent=2))


if __name__=="__main__":
    main()
