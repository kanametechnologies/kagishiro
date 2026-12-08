"""Install or check an SP06 local backup against the Owner's existing SQLite volume."""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
DOCKER = ["docker", "--context", "default"]
IMAGE = "kagishiro-sp04-local:ef40a320eef61e95"
IMAGE_ID = "sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b"
PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]{0,48}")
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
CONFIG_FIELDS = {"project", "sourceVolume", "archiveVolume", "database", "sourceId", "vaultId",
                 "baselineSeconds", "retentionSeconds"}


class CheckFailed(Exception):
    def __init__(self, check, reason):
        super().__init__(reason)
        self.check = check


def command(args, env=None, body=None):
    return subprocess.run(args, env=env, input=body or "", text=True, encoding="utf-8",
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def require_result(result, check):
    if result.returncode:
        lines = (result.stderr or result.stdout).strip().splitlines()
        raise CheckFailed(check, lines[-1][:240] if lines else "command failed")
    return result.stdout.strip()


def settings(path):
    config = json.loads(path.read_text(encoding="utf-8-sig"))
    if set(config) != CONFIG_FIELDS or not PROJECT.fullmatch(config["project"]):
        raise CheckFailed("configuration", "invalid configuration fields or project")
    if not all(IDENT.fullmatch(config[k]) for k in ["sourceVolume", "archiveVolume", "sourceId", "vaultId"]):
        raise CheckFailed("configuration", "invalid volume or scope name")
    if config["database"] not in ("web.sqlite", "enrollment.sqlite"):
        raise CheckFailed("configuration", "unsupported source database")
    for field in ("baselineSeconds", "retentionSeconds"):
        if type(config[field]) is not int or not 1 <= config[field] <= 2**31-1:
            raise CheckFailed("configuration", "invalid " + field)
    reserved = {config["project"] + "_" + name for name in ("authority", "writer", "reader", "progress", "retention")}
    volumes = {config["sourceVolume"], config["archiveVolume"]}
    if len(volumes) != 2 or volumes & reserved:
        raise CheckFailed("volume-isolation", "source, archive and role volumes must be different")
    return config


def run_install(config_path, wait, action):
    config = settings(config_path)
    env = {**os.environ, "KAGISHIRO_LOCAL_IMAGE": IMAGE, "SOURCE_VOLUME": config["sourceVolume"],
           "ARCHIVE_VOLUME": config["archiveVolume"], "SOURCE_DB_FILE": config["database"],
           "SOURCE_ID": config["sourceId"], "VAULT_ID": config["vaultId"],
           "BASELINE_SECONDS": str(config["baselineSeconds"]), "RETENTION_SECONDS": str(config["retentionSeconds"])}
    project = config["project"]
    cmd = DOCKER + ["compose", "-p", project, "-f", str(HERE / "compose.yaml")]
    engine = require_result(command(DOCKER + ["info", "--format", "{{.OperatingSystem}}"]), "engine")
    image = require_result(command(DOCKER + ["image", "inspect", IMAGE, "--format", "{{.Id}}"]), "image")
    if "Rancher Desktop" not in engine or image != IMAGE_ID:
        raise CheckFailed("runtime", "expected local Rancher Desktop and the accepted image digest")
    require_result(command(DOCKER + ["volume", "inspect", config["sourceVolume"]]), "source-volume")
    prefix = {k: config[k] for k in ("project", "sourceVolume", "archiveVolume", "database", "sourceId", "vaultId")}
    pin_path = config_path.with_name(config_path.name + ".binding.json")
    pinned = json.loads(pin_path.read_text(encoding="utf-8")) if pin_path.exists() else None
    if pinned is not None and pinned["binding"] != prefix:
        raise CheckFailed("pinned-binding", "deployment, source or archive differs from the original binding")
    existing_names = set(require_result(command(DOCKER + ["volume", "ls", "--format", "{{.Name}}"]), "volumes").splitlines())
    archive = config["archiveVolume"]
    if archive in existing_names:
        labels = json.loads(require_result(command(DOCKER + ["volume", "inspect", archive]), "archive-volume"))[0]["Labels"] or {}
        if labels.get("com.docker.compose.project") != project or labels.get("com.docker.compose.volume") != "archive":
            raise CheckFailed("archive-volume", "archive volume belongs to another deployment")
    elif pinned:
        raise CheckFailed("archive-volume", "retained archive is missing")
    if action == "install":
        # Check source binding before starting long-lived workers.
        preflight = cmd + ["run", "--rm", "--no-deps", "-T", "snapshot", "/usr/bin/python3", "-B", "/app/checkpoint.py", "expected"]
        require_result(command(preflight, env), "source-binding")
        require_result(command(cmd + ["up", "-d", "--wait", "--wait-timeout", "50"], env), "services")

    def check(service, operation, body=None):
        return command(cmd + ["exec", "-T", service, "/usr/bin/python3", "-B", "/app/checkpoint.py", operation], env, body)

    expected = json.loads(require_result(check("snapshot", "expected"), "source-binding"))
    if expected["cut"] == 0:
        raise CheckFailed("first-version", "await first committed synthetic version")
    # Fix the cut once: live writes must not move the installation goalpost.
    deadline = time.monotonic() + wait
    while action == "install":
        result = check("snapshot", "initial", json.dumps(expected))
        if result.returncode == 0:
            break
        detail = result.stderr.strip()
        if "baseline-cut-incomplete" not in detail or time.monotonic() >= deadline:
            require_result(result, "write-baseline")
        time.sleep(0.25)
    result = json.loads(require_result(check("reader", "verify", json.dumps(expected)), "independent-readback"))
    binding = {"binding": prefix, "signerSha256": result["signerSha256"]}
    if pinned is None and action == "check":
        raise CheckFailed("pinned-binding", "first install must establish the Owner binding")
    if pinned is None:
        with tempfile.NamedTemporaryFile("w", dir=pin_path.parent, delete=False, encoding="utf-8") as out:
            json.dump(binding, out, indent=2)
            out.flush()
            os.fsync(out.fileno())
        try:
            try:
                os.link(out.name, pin_path)
            except FileExistsError:
                pass
        finally:
            Path(out.name).unlink()
        pinned = json.loads(pin_path.read_text(encoding="utf-8"))
    if pinned != binding:
        raise CheckFailed("signer-binding", "independent readback disagrees with trusted destination")
    return {"ready": True, **prefix, **result, "baselineSeconds": config["baselineSeconds"],
            "retentionSeconds": config["retentionSeconds"], "imageId": image}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=["install", "check"])
    p.add_argument("configuration", type=Path)
    p.add_argument("--wait", type=int, default=45, help="maximum seconds to wait for first version delivery")
    a = p.parse_args()
    try:
        print(json.dumps(run_install(a.configuration, max(0, a.wait), a.action)))
    except (CheckFailed, OSError, ValueError, TypeError, KeyError) as err:
        print(json.dumps({"ready": False, "check": getattr(err, "check", "configuration"), "reason": str(err)[:240]}))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
