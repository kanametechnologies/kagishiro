"""Run the SP04-10 synthetic oracle inside a new offline Rancher container and save its evidence."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import subprocess


HERE = Path(__file__).resolve().parent
IMAGE = "sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b"


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, encoding="utf-8").strip()


def local_endpoint(address):
    return address.startswith(("npipe:////./pipe/", "unix:///"))


def verify_in_container(seed):
    endpoint = os.environ.get("DOCKER_HOST") or docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    if not local_endpoint(endpoint):
        raise RuntimeError("Expected a local Rancher Docker socket")
    engine = docker("info", "--format", "{{.OperatingSystem}}")
    if "rancher desktop" not in engine.lower():
        raise RuntimeError("Expected the Rancher Desktop engine")
    tag = "kg-sp04-10-" + secrets.token_hex(8)
    started = datetime.now(timezone.utc).isoformat()
    mount = f"type=bind,source={HERE},target=/work,readonly"
    cid = docker("create", "--pull=never", "--name", tag, "--network", "none", "--read-only",
                 "--cap-drop=ALL", "--security-opt=no-new-privileges:true", "--user", "65532:65532",
                 "--mount", mount, IMAGE, "/usr/bin/python3", "-B", "/work/verify.py", str(seed))
    try:
        result = json.loads(docker("start", "-a", cid))
        container = json.loads(docker("inspect", cid))[0]
        if (container["State"]["ExitCode"] != 0 or container["Image"] != IMAGE
                or container["HostConfig"]["NetworkMode"] != "none"
                or not container["HostConfig"]["ReadonlyRootfs"] or len(container["Mounts"]) != 1
                or container["Mounts"][0]["RW"] or container["Mounts"][0]["Destination"] != "/work"):
            raise RuntimeError("Unexpected container execution state")
        environment = {"engine": engine, "dockerVersion": docker("version", "--format", "{{.Server.Version}}"),
                       "containerId": cid, "containerName": tag, "imageId": container["Image"],
                       "network": "none", "readOnlyRoot": True, "onlyMount": "/work:ro", "exitCode": 0}
    finally:
        docker("rm", "--force", cid)
    result.update(environment=environment, startedUTC=started, finishedUTC=datetime.now(timezone.utc).isoformat())
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new JSON evidence file")
    parser.add_argument("--seed", type=int, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("choose a new evidence filename")
    result = verify_in_container(args.seed)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(result, out, ensure_ascii=False, indent=2)
        out.write("\n")
    print(f"{len(result['caseComparisons'])} known answers matched. {args.output}")
