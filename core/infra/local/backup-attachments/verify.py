"""Exercise the six sizes twice per run, then remove the source and read all versions again."""
import argparse
import hashlib
import json
import os
import secrets
import subprocess
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEST = HERE.parent / "backup-destination"
ROOT = HERE.parents[3]
IMAGE = "kagishiro-sp04-local:ef40a320eef61e95"
IMAGE_ID = "sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b"


def utc():
    return datetime.now(timezone.utc).isoformat()


class Project:
    def __init__(self):
        self.name = "kgsp0408-" + secrets.token_hex(6)
        self.env = {**os.environ, "KAGISHIRO_LOCAL_IMAGE": IMAGE, "SOURCE_ID": "bootstrap",
                    "VAULT_ID": "vault-" + secrets.token_hex(8)}
        self.config = ["docker", "compose", "-p", self.name, "-f", str(DEST / "compose.yaml"),
                       "-f", str(HERE / "compose.yaml")]

    def run(self, *args):
        p = subprocess.run(args, capture_output=True, env=self.env, timeout=600)
        if p.returncode:
            raise RuntimeError(p.stderr.decode(errors="replace")[-2800:])
        return p.stdout.decode("utf-8").strip()

    def compose(self, *args):
        return self.run(*self.config, *args)

    def python(self, service, *args):
        return self.compose("exec", "-T", service, "/usr/bin/python3", "-B", *args)

    def topology(self, service):
        cid = self.compose("ps", "-q", service)
        obj = json.loads(self.run("docker", "inspect", cid))[0]
        assert obj["HostConfig"]["NetworkMode"] == "none" and not obj["HostConfig"]["PortBindings"]
        assert obj["Image"] == IMAGE_ID
        return dict(container=cid, network="none", publishedPorts=[], image=obj["Image"],
                    mounts=[dict(path=m["Destination"], readOnly=not m["RW"], volume=m.get("Name"))
                            for m in obj["Mounts"]])

    def volumes(self):
        return self.run("docker", "volume", "ls", "-q", "--filter", "label=com.docker.compose.project="+self.name).splitlines()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    if not __debug__ or args.evidence.exists():
        parser.error("enable assertions and choose a fresh output file")
    p = Project()
    assert p.run("docker", "image", "inspect", IMAGE, "--format", "{{.Id}}") == IMAGE_ID
    assert json.loads(p.run("rdctl", "list-settings"))["containerEngine"]["name"] == "moby"
    assert not p.volumes()
    paths = [*sorted(HERE.glob("*.py")), HERE / "compose.yaml", DEST / "compose.yaml", DEST / "api.py",
             DEST / "store.py", ROOT / "core/server/items/store.py"]
    fingerprints = {path.relative_to(ROOT).as_posix():hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
                    for path in paths}
    evidence = dict(story="SP04-08", project=p.name, startedUtc=utc(), image=IMAGE_ID, rancherEngine="moby",
                    docker=p.run("docker", "version", "--format", "{{.Server.Version}}"),
                    compose=p.run("docker", "compose", "version", "--short"), sourceSha256LF=fingerprints)
    try:
        p.compose("up", "--wait", "-d", "attachment-source")
        p.env["SOURCE_ID"] = p.python("attachment-source", "-c",
            "import sqlite3;print(sqlite3.connect('/primary/primary.sqlite').execute('select source_id from item_backup_cut').fetchone()[0])")
        services = ["destination", "attachment-reader", "attachment-acceptance", "attachment-verifier"]
        p.compose("up", "--wait", "-d", *services)
        top = {s:p.topology(s) for s in ["attachment-source", *services]}
        evidence["topology"] = top
        for service in ("attachment-reader", "attachment-verifier"):
            assert not any(m["path"] in {"/primary", "/archive", "/ingest"}
                           for m in top[service]["mounts"])
        assert any(m["path"]=="/role" and m["volume"]==p.name+"_reader" and m["readOnly"]
                   for m in top["attachment-reader"]["mounts"])
        evidence.update(json.loads(p.python("attachment-acceptance", "measure.py")))
        evidence["rancherVmBootId"] = p.run("rdctl", "shell", "cat", "/proc/sys/kernel/random/boot_id")
        assert evidence["bootId"] == evidence["rancherVmBootId"]
        p.compose("rm", "--stop", "--force", "attachment-source", "attachment-acceptance")
        evidence["removedBeforeReread"] = ["attachment-source", "attachment-acceptance"]
        evidence["runningAtReread"] = p.compose("ps", "--services", "--status", "running").splitlines()
        assert set(evidence["runningAtReread"]) == {"destination", "attachment-reader", "attachment-verifier"}
        evidence["isolatedRereads"] = json.loads(p.python("attachment-verifier", "measure.py", "isolated"))
        assert len(evidence["isolatedRereads"]) == 13
    finally:
        p.compose("down", "--volumes")
    evidence["projectVolumesAfterCleanup"] = p.volumes()
    assert not evidence["projectVolumesAfterCleanup"]
    evidence.update(finishedUtc=utc(), verdict={"AC01":"pass", "AC02":"pass", "AC03":"pass"})
    args.evidence.parent.mkdir(exist_ok=True, parents=True)
    with args.evidence.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(evidence, out, indent=2)
        out.write("\n")
    print(p.name, "13 fixed versions and 4 incomplete samples checked", args.evidence)


if __name__ == "__main__":
    main()
