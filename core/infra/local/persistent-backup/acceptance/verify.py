"""Run SP06-02 on a unique local Rancher project and retain redacted evidence."""
import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
APP = HERE.parent
ROOT = APP.parents[3]
sys.path.insert(0, str(APP))
from install import DOCKER, IMAGE, IMAGE_ID

PYTHON = "/usr/bin/python3"


def utc():
    return datetime.now(timezone.utc).isoformat()


def run(args, *, env=None):
    result = subprocess.run(args, env=env, capture_output=True, text=True, encoding="utf-8", timeout=110)
    if result.returncode:
        raise RuntimeError(str(args[:4]) + " " + result.stderr.strip()[-650:])
    return result.stdout.strip()


def main(out):
    if out.exists():
        raise ValueError("use a new evidence path")
    project = "kg-sp0602-" + secrets.token_hex(6)
    vol = project + "-source"
    private = project + "-private"
    archive = project + "-archive"
    config = {"project": project, "sourceVolume": vol, "archiveVolume": archive, "sourceId": "pending",
              "vaultId": "vault-" + secrets.token_hex(5), "database": "web.sqlite", "baselineSeconds": 2,
              "retentionSeconds": 18}
    report = {"beginUTC": utc(), "project": project, "ac01": {}, "ac02": {}, "ac03": {}}
    compose = DOCKER + ["compose", "-p", project, "-f", str(APP / "compose.yaml")]
    env = {**os.environ, "KAGISHIRO_LOCAL_IMAGE": IMAGE, "SOURCE_VOLUME": vol, "ARCHIVE_VOLUME": archive,
           "SOURCE_DB_FILE": "web.sqlite", "SOURCE_ID": "pending", "VAULT_ID": config["vaultId"],
           "BASELINE_SECONDS": "2", "RETENTION_SECONDS": "18"}

    def cc(*args):
        return run(compose + list(args), env=env)

    def py(service, code):
        return cc("exec", "-T", service, PYTHON, "-Bc", code)

    def fixture(action, *args):
        argv = DOCKER + ["run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt",
                         "no-new-privileges:true", "-e", "VAULT_ID=" + config["vaultId"], "-e", "SOURCE_ID=" + config["sourceId"],
                         "-e", "PYTHONPATH=/destination", "-v", str(HERE) + ":/fixture:ro",
                         "-v", str(APP.parent / "backup-destination") + ":/destination:ro"]
        if action == "audit":
            argv += ["-v", project + "_reader:/role:ro", "-v", private + ":/private:ro"]
        else:
            argv += ["-v", str(ROOT / "core/server/items") + ":/repo/core/server/items:ro",
                     "-v", str(APP.parent / "web-demo") + ":/repo/core/infra/local/web-demo:ro",
                     "-v", vol + ":/source", "-v", private + ":/private"]
        return json.loads(run(argv + [IMAGE, PYTHON, "-B", "/fixture/fixture.py", action, *args]))

    report["engine"] = run(DOCKER + ["info", "--format", "{{.OperatingSystem}} {{.ServerVersion}}"])
    assert "Rancher Desktop" in report["engine"]
    assert run(DOCKER + ["image", "inspect", IMAGE, "--format", "{{.Id}}"]) == IMAGE_ID
    report["compose"] = run(DOCKER + ["compose", "version", "--short"])
    report["imageId"] = IMAGE_ID
    names = set(run(DOCKER + ["volume", "ls", "-q"]).splitlines())
    assert all(not name.startswith(project) for name in names)
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Path(tmp) / "config.json"

        def install(*, change=None, error=None):
            path = Path(tmp) / "alternate.json" if change else cfg
            path.write_text(json.dumps({**config, **(change or {})}), encoding="utf-8")
            result = subprocess.run([sys.executable, "-B", str(APP / "install.py"), "install", str(path), "--wait", "25"],
                                    capture_output=True, text=True, timeout=105)
            value = json.loads(result.stdout)
            if error:
                assert result.returncode and value["ready"] is False and value["check"] == error, value
            else:
                assert result.returncode == 0 and value["ready"] is True, value
            return value

        try:
            for name in (vol, private):
                run(DOCKER + ["volume", "create", "--label", "kagishiro.test=" + project, name])
            config.update(fixture("prepare"))
            env["SOURCE_ID"] = config["sourceId"]
            report["configuration"] = config.copy()
            report["ac01"]["sameVolumeRejected"] = install(change={"archiveVolume": vol}, error="volume-isolation")
            report["ac01"]["wrongVaultRejected"] = install(change={"vaultId": "wrong-vault"}, error="source-binding")
            report["ac01"]["servicesWithoutVersion"] = install(error="first-version")
            report["ac01"]["firstSource"] = fixture("append", "1")
            first = install()
            report["ac01"]["independentReadback"] = first
            assert first["cut"] == 1 and first["objectsRead"] == {"item": 1, "keywrap": 1, "attachment": 1}
            cc("stop", "-t", "1", "snapshot")
            report["ac02"]["deleteVersion"] = fixture("append", "2")
            report["ac02"]["clientExitedBeforeSchedulerUTC"] = utc()
            cc("start", "snapshot")
            def policy():
                return json.loads(cc("exec", "-T", "snapshot", PYTHON, "-B", "/app/checkpoint.py", "policy"))
            deadline = time.monotonic() + 30
            while True:
                rows = policy()
                if any(r["cut"] == 2 and r["trigger"] == "scheduled" for r in rows):
                    break
                if time.monotonic() > deadline:
                    raise RuntimeError("scheduler never published the retained cut")
                time.sleep(.5)
            report["ac02"]["policyAfterScheduledCut"] = rows
            assert {1, 2}.issubset({r["cut"] for r in rows}) and rows[-1]["retain_until"] - rows[-1]["completed"] >= config["retentionSeconds"]
            report["ac02"]["readbackWithOfflineSource"] = fixture("audit")
            assert [r["deleted"] for r in report["ac02"]["readbackWithOfflineSource"]] == [False, True]
            report["ac02"]["writerDelete"] = int(py("worker", "from api import request; print(request('DELETE','/versions/1')[0])"))
            report["ac02"]["readerWrite"] = int(py("reader", "from api import request; print(request('PUT','/baselines/2',b'{}')[0])"))
            assert (report["ac02"]["writerDelete"], report["ac02"]["readerWrite"]) == (403, 403)
            catalog_script = "from api import checked;print(checked('GET','/catalog').decode())"
            before_catalog = json.loads(py("reader", catalog_script))
            before = install()
            cid = cc("ps", "-q", "worker")
            info = lambda cid: json.loads(run(DOCKER + ["inspect", cid]))[0]
            worker_before = info(cid)["State"]["StartedAt"]
            cc("restart", "-t", "1", "worker")
            worker_after = info(cid)["State"]["StartedAt"]
            after = install()
            after_catalog = json.loads(py("reader", catalog_script))
            assert before == after and before_catalog == after_catalog and after_catalog["versions"] == [1, 2]
            assert before["signerSha256"] == first["signerSha256"] and worker_before != worker_after
            report["ac03"]["reinstall"] = {"before": before, "after": after, "catalogBefore": before_catalog,
                                           "catalogAfter": after_catalog, "workerStartedAt": [worker_before, worker_after]}
            # These faults modify only disposable files in this project and restore them before the next check.
            py("destination", "from pathlib import Path;p=Path('/writer/token');p.rename('/writer/token.held');p.write_text('test-invalid-role')")
            try:
                report["ac03"]["writeFault"] = install(error="write-baseline")
            finally:
                py("destination", "from pathlib import Path;Path('/writer/token.held').replace('/writer/token')")
            report["ac03"]["writeRecovered"] = install()
            ref = json.loads(py("reader", "from api import checked;print(checked('GET','/versions/1').decode())"))
            keywrap = next(r["sha256"] for r in ref["manifest"]["objects"] if r["kind"] == "keywrap")
            assert len(keywrap) == 64 and all(c in "0123456789abcdef" for c in keywrap)
            path = "/archive/objects/" + keywrap
            py("destination", f"from pathlib import Path;p=Path({path!r});p.rename(p.with_suffix('.held'))")
            try:
                missing = install(error="independent-readback")
                report["ac01"]["signedManifestWithMissingKeywrap"] = missing
                report["ac03"]["readFault"] = missing
            finally:
                py("destination", f"from pathlib import Path;p=Path({path!r});p.with_suffix('.held').rename(p)")
            report["ac03"]["readRecovered"] = install()
            assert report["ac03"]["readRecovered"] == after
            expires = next(r["retain_until"] for r in rows if r["cut"] == 1)
            deadline = time.monotonic() + max(0, expires - time.time()) + 10
            while True:
                retained = policy()
                if [r["cut"] for r in retained] == [2]:
                    break
                if time.monotonic() > deadline:
                    raise RuntimeError("expired scheduled checkpoint did not age out")
                time.sleep(.5)
            report["ac02"]["policyAfterExpiry"] = retained
            report["ac02"]["expiryObservedUTC"] = utc()
            report["ac02"]["immutableCatalogAfterExpiry"] = json.loads(py("reader", catalog_script))
            topology = {}
            for name in ["destination", "worker", "snapshot", "reader"]:
                record = info(cc("ps", "-q", name))
                topology[name] = {"id": record["Id"], "network": record["HostConfig"]["NetworkMode"],
                                  "volumes": {m["Destination"]: {"volume": m["Name"], "writable": m["RW"]}
                                              for m in record["Mounts"] if m["Type"] == "volume"}}
            assert set(topology["reader"]["volumes"]) == {"/role"} and not topology["reader"]["volumes"]["/role"]["writable"]
            assert topology["destination"]["volumes"]["/archive"]["volume"] == archive
            assert topology["worker"]["volumes"]["/source"] == {"volume": vol, "writable": False}
            report["topology"] = topology
            report["passed"] = True
        finally:
            cc("down", "-t", "1", "--volumes", "--remove-orphans")
            for name in (vol, private):
                if name in run(DOCKER + ["volume", "ls", "-q"]).splitlines():
                    label = run(DOCKER + ["volume", "inspect", name, "--format", '{{index .Labels "kagishiro.test"}}'])
                    if label == project:
                        run(DOCKER + ["volume", "rm", name])
            assert not any(name.startswith(project) for name in run(DOCKER + ["volume", "ls", "-q"]).splitlines())
            report["cleaned"] = True
            report["endUTC"] = utc()
            sources = [*APP.glob("*.py"), APP / "compose.yaml", Path(__file__), HERE/"fixture.py",
                       APP.parent/"backup-worker/worker.py", *(APP.parent/"backup-destination"/n for n in ("store.py","reader.py","api.py"))]
            report["sourceSha256"] = {s.relative_to(ROOT).as_posix(): hashlib.sha256(s.read_bytes()).hexdigest() for s in sources}
            out.parent.mkdir(exist_ok=True, parents=True)
            with out.open("x", encoding="utf-8") as stream:
                json.dump(report, stream, indent=2)
                stream.write("\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    main(parser.parse_args().output.resolve())
