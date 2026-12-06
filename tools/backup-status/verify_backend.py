"""Exercise the authenticated HTTP status routes against an actual Rancher backup worker."""
import argparse
import hashlib
import importlib.util
import json
import shutil
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LOCAL = ROOT / "core/infra/local"
event_script = ROOT / "tools/backup-events/verify.py"
spec = importlib.util.spec_from_file_location("accepted_event_tests", event_script)
events = importlib.util.module_from_spec(spec)
spec.loader.exec_module(events)


def read_status(owner, token, item, *, wrong_device=False):
    project = owner.p
    path = "/items/" + item + "/backup"
    if project.role == "extension":
        key = events.new_key() if wrong_device else owner.key
        headers = {"DPoP": events.make_proof(key, "GET", project.origin + path, token),
                   "Authorization": "DPoP " + token, "X-Lab-Run": uuid4().hex}
    else:
        path = "/api" + path
        headers = {"Authorization": "Bearer " + token}
    return project.http("GET", path, headers=headers)


def until_status(owner, token, item, version, restored):
    expected = {"id": item, "sourceVersion": version, "recoverableVersion": restored, "observed": True}
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        code, result = read_status(owner, token, item)
        if code == 200 and result == expected:
            return result
        time.sleep(0.2)
    raise AssertionError(("status did not converge", result))


def exercise(role, work):
    project = events.Project(work, role, ROOT, events.random_port())
    backup_name = "kg09-read-" + uuid4().hex[:12]
    ui = LOCAL / ("rancher" if role == "extension" else "web-demo")
    shutil.copyfile(ui / "backup-status.yaml", project.overlay)
    progress = backup_name + "-progress"
    project.env["KAGISHIRO_PROGRESS_VOLUME"] = progress
    override = work / (backup_name + ".json")
    override.write_text(json.dumps({"volumes": {"progress": {"external": True, "name": progress}}}), encoding="utf-8")
    args = ["docker", "compose", "-p", backup_name, "-f", str(LOCAL/"backup-destination/compose.yaml"),
            "-f", str(LOCAL/"backup-worker/compose.yaml"), "-f", str(override)]
    item = "trial-" + uuid4().hex
    observations = {}
    with ExitStack() as cleanup:
        assert not project.run("docker", "volume", "ls", "-q", "--filter", "name=" + progress)
        project.run("docker", "volume", "create", progress)
        cleanup.callback(project.run, "docker", "volume", "rm", progress)
        cleanup.callback(project.command, "down", "--volumes")
        project.start()
        owner = events.ApiOwner(project)
        token = owner.login()
        public_vault = project.sql("SELECT vault FROM vaults")[0][0] if role == "extension" else owner.vault
        source_id = project.sql("SELECT source_id FROM item_backup_cut")[0][0]
        project.env.update(SOURCE_ID=source_id, VAULT_ID=public_vault, SOURCE_VOLUME=project.project+"_vault",
                           SOURCE_DB_FILE=Path(project.db).name)
        cleanup.callback(project.run, *args, "down", "--volumes")
        path = ("/items/" if role == "extension" else "/api/items/") + item + "/backup"
        observations["noSession"] = project.http("GET", path, headers={"X-Lab-Run": uuid4().hex})[0]
        assert observations["noSession"] == (403 if role == "extension" else 401)
        if role == "extension":
            observations["wrongDeviceProof"] = read_status(owner, token, item, wrong_device=True)[0]
            assert observations["wrongDeviceProof"] == 403
        observations["uncommittedItem"] = read_status(owner, token, item)[0]
        assert observations["uncommittedItem"] == 404
        body, _ = owner.write_body(item, None)
        status, first = owner.call(token, item, "PUT", body)
        assert status == 200
        status, observations["beforeWorker"] = read_status(owner, token, item)
        assert status == 200 and observations["beforeWorker"] == {
            "id": item, "sourceVersion": 1, "recoverableVersion": None, "observed": False}
        project.run(*args, "up", "-d", "--wait", "destination", "reader", "worker")
        observations["firstVerified"] = until_status(owner, token, item, 1, 1)
        project.run(*args, "stop", "worker")
        body, _ = owner.write_body(item, 1)
        status, second = owner.call(token, item, "PUT", body)
        assert status == 200
        observations["pending"] = until_status(owner, token, item, 2, 1)
        project.run(*args, "start", "worker")
        observations["caughtUp"] = until_status(owner, token, item, 2, 2)
        reader = json.loads(project.run(*args, "exec", "-T", "reader", events.PYTHON, "-B", "reader.py"))
        operations = [reader["versions"][str(s)]["operation"] for s in (1, 2)]
        assert operations == [first["operationId"], second["operationId"]]
        observations["versionManifests"] = {k: v["sha256"] for k, v in reader["versions"].items()}
        observations["operations"] = operations
        observations["invalidLedgerCopies"] = json.loads(project.run(
            "docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--tmpfs", "/tmp",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "-v", progress + ":/backup-progress:ro", "-v", project.project + "_vault:/data:ro",
            "-v", str(ROOT/"core/server/items") + ":/app/core/server/items:ro",
            "-v", str(HERE) + ":/checks:ro", events.IMAGE_ID, events.PYTHON, "-B",
            "/checks/projection_cases.py", project.db, public_vault, item))
        mounts = json.loads(project.run("docker", "inspect", "--format", "{{json .Mounts}}", project.cid))
        mount = next(m for m in mounts if m["Destination"] == "/backup-progress")
        assert not mount["RW"] and mount["Name"] == progress
    assert not project.run("docker", "volume", "ls", "-q", "--filter", "name=" + backup_name)
    return dict(sourceProject=project.project, destinationProject=backup_name, progressMountReadOnly=True,
                source=source_id, vault=public_vault, observations=observations)


def fingerprints():
    inputs = [Path(__file__), HERE/"projection_cases.py", ROOT/"core/server/items/store.py",
              ROOT/"core/server/items/entrypoint.py", LOCAL/"web-demo/server.py", LOCAL/"rancher/trial.py",
              LOCAL/"web-demo/backup-status.yaml", LOCAL/"rancher/backup-status.yaml", LOCAL/"backup-worker/worker.py"]
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(
        p.read_bytes().replace(b"\r\n", b"\n")).hexdigest() for p in inputs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    output = parser.parse_args().output
    if output.exists() or not __debug__:
        raise SystemExit("Use a new evidence file and enable assertions")
    engine = subprocess.check_output(["docker", "info", "--format", "{{.OperatingSystem}} {{.ServerVersion}}"],
                                     text=True).strip()
    assert "rancher" in engine.lower()
    inputs = fingerprints()
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        record = {"startedUtc": events.utc(), "engine": engine, "image": events.IMAGE_ID, "scenarios": {}}
        for role in ("web", "extension"):
            record["scenarios"][role] = exercise(role, work)
            print(role, "verified", flush=True)
    assert inputs == fingerprints(), "one of the measured source files changed during the run"
    record["sourceSha256LF"] = inputs
    record["finishedUtc"] = events.utc()
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8") as stream:
        json.dump(record, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
