"""Exercise the delivered unplugged reader on a fresh local Rancher stack."""
import argparse
import base64
from contextlib import ExitStack, closing
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
import time
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path[:0] = [str(ROOT / "tools/backup-integration"), str(ROOT / "core/enrollment/device-admin")]
import trial as backup
from directory import Directory

dr = backup.dr


def digest(data):
    return hashlib.sha256(data).hexdigest()


def snapshot(directory):
    return {file.relative_to(directory).as_posix(): digest(file.read_bytes())
            for file in sorted(directory.rglob("*")) if file.is_file()}


def intermediate_policy(folder, public, scope, revision, status="active", seconds=600):
    entry = {**scope, "key": public["publicSpki"], "revision": revision, "status": status,
             "validUntil": int((time.time() + seconds) * 1000)}
    tmp = folder / "pending"
    tmp.write_bytes(dr.wire(entry))
    tmp.replace(folder / "current.json")


def topology(ids):
    containers = []
    for cid in ids:
        info, = json.loads(dr.run("docker", "inspect", cid))
        containers.append({"id": cid, "service": info["Config"]["Labels"]["com.docker.compose.service"],
                           "image": info["Image"], "readOnlyRoot": info["HostConfig"]["ReadonlyRootfs"],
                           "ports": info["NetworkSettings"]["Ports"],
                           "mounts": [{"target": m["Destination"], "name": m.get("Name", "bind"),
                                       "write": m["RW"]} for m in info["Mounts"]]})
    return containers


class Site:
    def __init__(self, name, state, registry, pages, page_port, cleanup):
        self.home = state / name
        self.home.mkdir()
        self.profile = self.home / "browser"
        self.profile.mkdir()
        self.identity = self.home / "identity"
        self.identity.mkdir()
        self.policy = self.home / "policy"
        self.policy.mkdir()
        self.project = "kg-sp06-reader-" + secrets.token_hex(6)
        port = backup.ev.random_port()
        self.endpoint = f"http://127.0.0.1:{port}"
        self.origin = f"http://127.0.0.1:{page_port}"
        self.env = {**os.environ, "KAGISHIRO_LOCAL_IMAGE": dr.IMAGE, "RESTORE_AUTH_PORT": str(port),
                    "RESTORE_PAGE_PORT": str(page_port), "RESTORE_REGISTRY_DIR": str(registry),
                    "RESTORE_PUBLIC_PAGES": str(pages), "RESTORE_IDENTITY_DIR": str(self.identity),
                    "RESTORE_POLICY_DIR": str(self.policy)}
        assert not self.compose("ps", "-aq")
        cleanup.callback(self.compose, "down")

    def compose(self, *args):
        return dr.run("docker", "compose", "-p", self.project, "-f", HERE / "compose.yaml", *args, env=self.env)

    def enroll_key(self):
        with backup.Browser(backup.ev.CHROME, self.profile) as browser:
            browser.visit(self.origin + "/prepare-device.html")
            browser.js("document.getElementById('prepare').click(); true")
            text = backup.until(lambda: browser.js("document.getElementById('result').textContent"), "device public data")
            self.public = json.loads(text)
            assert self.public["extractable"] is False
            self.browser_version = browser.version
            return self.public["device"]

    def open(self, folder, target, password, scope, answer=None):
        with backup.Browser(backup.ev.CHROME, self.profile) as browser:
            browser.visit(self.origin + "/restore.html")
            for field in ("source", "vault"):
                value = json.dumps(scope[field])
                assert browser.js(f"document.getElementById('{field}').value={value}") == scope[field]
            result = browser.open_version(folder, target, password, answer)
            urls = browser.js("performance.getEntriesByType('resource').map(e=>new URL(e.name).origin)")
            assert set(urls) <= {self.origin, self.endpoint}
            return result

    def decisions(self):
        logs = self.compose("logs", "--no-color", "--no-log-prefix", "verifier")
        return [json.loads(line) for line in logs.splitlines() if line.startswith('{"decision"')]


def counts(directory):
    with closing(directory.connect()) as db:
        return {table: db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0] for table in ("events", "devices")}


def archive_inventory(t):
    return json.loads(t.compose("exec", "-T", "reader", dr.PY, "-B", "reader.py"))


def key_markers(t):
    """Unwrap the synthetic web key in the local test oracle solely for log checks."""
    h = t.header
    raw = base64.b64decode
    wrap_key = hashlib.scrypt(t.master.encode(), salt=raw(h["salt"]), n=32768, r=8, p=1,
                              maxmem=64 * 1024 * 1024, dklen=32)
    secret = AESGCM(wrap_key).decrypt(raw(h["iv"]), raw(h["wrapped"]),
                                      ("kagishiro-local-web-v1/" + h["vault"]).encode())
    markers = {t.master}
    for part in (wrap_key, secret[:32], secret[32:]):
        markers.update((part.hex(), base64.b64encode(part).decode(),
                        base64.urlsafe_b64encode(part).decode().rstrip("=")))
    for entry in t.expected.values():
        markers.update(entry["fields"].values())
    return markers


def attempt(site, folder, target, t, case, reason=None, answer=None, password=None):
    start = len(site.decisions())
    observed = site.open(folder, target, password or t.master, t.scope, answer)
    change = site.decisions()[start:]
    expected = "拒絕：" + reason if reason else "已唯讀開啟 v" + str(target["version"])
    assert observed["status"] == expected, (case, observed["status"], expected)
    if not reason:
        assert [x["decision"] for x in change] == ["restore-challenge", "allowed", "read-complete"]
        assert all(x["target"] == {**t.scope, **target} for x in change)
        assert change[-1]["manifest"] == change[-2]["manifest"]
    return {"case": case, "candidateManifest": dr.sha(dr.wire(json.loads(
            (folder / "versions" / f"{target['seq']}.json").read_bytes())["manifest"])),
            "authority": change, **observed}


def exercise(work, cleanup, args):
    t = backup.Trial(work, "web", cleanup)
    item = str(uuid4())
    with t.start() as page:
        backup.checked_browser("web", page, t.master, t.p, True)
        t.configure(page)
        t.pin_recovery()
        for version in (1, 2):
            row = t.save(page, item, version, 345 * version, "fixed", add=version == 1)
            t.settle_view(page, row)
    markers = key_markers(t)
    trust_js = (t.static / "restore-trust.js").read_text(encoding="utf-8")
    trust = json.loads(trust_js.removeprefix("export const trust = ").rstrip(";\n"))
    pages = work / "public"
    registry = work / "registry"
    registry.mkdir()
    directory = Directory(str(registry / "devices.sqlite"))
    page_port = backup.ev.random_port()
    a = Site("allowed", work, registry, pages, page_port, cleanup)
    b = Site("revoked", work, registry, pages, page_port, cleanup)
    trust.update(format="web-device", authority=a.endpoint, deviceAuthorities={})
    dr.package.install(pages, trust)
    a.compose("up", "-d", "--wait", "pages")
    active = a.enroll_key()
    second = b.enroll_key()
    directory.seed(active, second, secrets.token_urlsafe(32))
    before = counts(directory)
    bindings = {}
    for site in (a, b):
        bindings[site.public["device"]] = site.endpoint
        shutil.copyfile(t.identity / "signer", site.identity / "signer")
        config = {**t.scope, "ownerSpki": site.public["publicSpki"], "directoryDevice": site.public["device"],
                  "origin": site.origin}
        (site.identity / "scope.json").write_bytes(dr.wire(config))
        intermediate_policy(site.policy, site.public, t.scope, before["events"])
        site.compose("up", "-d", "--wait", "verifier")
    trust.update(deviceAuthorities=bindings)
    dr.package.install(pages, trust)
    # Obtain all source-side logs before these containers become unavailable.
    service_outputs = [t.p.command("logs", "--no-color", "--no-log-prefix"),
                       t.compose("logs", "--no-color", "--no-log-prefix", "worker")]
    source_before = topology([t.p.command("ps", "-q", "web"), t.compose("ps", "-q", "worker")])
    t.compose("rm", "-s", "-f", "worker", "source-clock", "archive-clock")
    t.p.command("down")
    assert not t.p.command("ps", "-a", "-q") and not t.compose("ps", "-q", "worker")
    assert not dr.run("docker", "ps", "-q", "--filter", "volume=" + t.p.project + "_vault")
    original = t.source_hash()
    portable = t.export_parent / "fixed"
    inventory = json.loads(t.compose("exec", "-T", "reader", dr.PY, "-B", "reader.py", "--export", "/exports/fixed"))
    assert inventory["baselines"]["0"]["sha256"] == trust["baseline"]
    assert digest((portable / "signer.pub").read_bytes()) == t.pinned_archive
    targets = {r["version"]: {"item": item, "version": r["version"], "seq": r["version"]} for r in t.ledger}
    answers = {r["version"]: t.expected[r["operation"]] for r in t.ledger}
    fingerprint = snapshot(portable)
    projects = [t.project, t.p.project, a.project, b.project]
    running = []
    for project in projects:
        ids = dr.run("docker", "ps", "-q", "--no-trunc", "--filter", "label=com.docker.compose.project=" + project)
        running.extend(topology(ids.splitlines()))
    assert sorted(c["service"] for c in running) == ["destination", "pages", "reader", "verifier", "verifier"]
    assert not any(m["write"] for c in running if c["service"] in ("pages", "verifier") for m in c["mounts"])
    selected = {"source": t.scope["source"], "vault": t.scope["vault"], "item": item, "version": args.version}
    if args.pick:
        print(json.dumps({"available": {**t.scope, "item": item, "versions": [1, 2]}}, ensure_ascii=False), flush=True)
        user_selection = json.loads(input("Paste a JSON selection (source, vault, item, version):\n"))
        if {k: user_selection[k] for k in ("source", "vault", "item")} != {**t.scope, "item": item} or user_selection["version"] not in (1, 2):
            raise ValueError("selection not in this test deployment")
        selected = user_selection
    positive = [attempt(a, portable, targets[v], t, "restore-v" + str(v), answer=answers[v])
                for v in ((selected["version"],) if args.pick else (1, 2))]
    v = selected["version"]
    previous = attempt(b, portable, targets[v], t, "second-device-before-revocation", answer=answers[v])
    receipt = directory.apply(active, "revoke", second, "", str(uuid4()))
    revision = counts(directory)["events"]
    assert revision > before["events"]
    negative = [attempt(b, portable, targets[v], t, "stale-directory", "stale-authorization")]
    intermediate_policy(b.policy, b.public, t.scope, revision)
    intermediate_policy(a.policy, a.public, t.scope, revision)
    negative.append(attempt(b, portable, targets[v], t, "revoked-device", "device-revoked"))
    negative.append(attempt(a, portable, targets[v], t, "wrong-password", "local-unlock", password=t.master+"-wrong"))
    intermediate_policy(a.policy, a.public, t.scope, revision, seconds=-1)
    negative.append(attempt(a, portable, targets[v], t, "expired", "authorization-unknown"))
    (a.policy / "current.json").unlink()
    negative.append(attempt(a, portable, targets[v], t, "missing-authority", "authorization-unknown"))
    intermediate_policy(a.policy, a.public, t.scope, revision)
    missing = t.export_parent / "missing"
    shutil.copytree(portable, missing)
    ref = next(r for r in inventory["versions"][str(v)]["objects"] if r["kind"] == "attachment")
    (missing / "objects" / ref["sha256"]).unlink()
    negative.append(attempt(a, missing, targets[v], t, "missing-attachment", "missing-attachment"))
    replaced = t.export_parent / "replaced"
    shutil.copytree(portable, replaced)
    shutil.copyfile(replaced / "versions" / f"{3-v}.json", replaced / "versions" / f"{v}.json")
    negative.append(attempt(a, replaced, targets[v], t, "substituted-signed-manifest", "version-chain"))
    assert all(r["fieldsDelivered"] == 0 and r["attachments"] == [] for r in negative)
    final = counts(directory)
    assert final["devices"] == before["devices"] and final["events"] == revision
    assert fingerprint == snapshot(portable) and inventory == archive_inventory(t)
    assert original == t.source_hash()
    service_outputs += [x.compose("logs", "--no-color", "--no-log-prefix") for x in (t, a, b)]
    all_outputs = "\n".join(service_outputs)
    assert all(secret not in all_outputs for secret in markers)
    result = {"story": "SP06-03A", "operator": args.operator, "selected": selected, "image": backup.ev.IMAGE_ID,
              "selectionMode": "operator-input" if args.pick else "fixed-cases", "browser": a.browser_version,
              "extensionsDisabled": True, "projects": projects, "pinsBeforeWrites": t.evidence["pinsBeforeWrites"],
              "trustedScope": t.scope, "activeDevice": active, "secondDevice": second, "revocationReceipt": receipt,
              "sourceAndWorkerBeforeIsolation": source_before, "duringReads": running, "sourceMountsDuringReads": 0,
              "expected": [{"target": targets[r["version"]], "operation": r["operation"], "expected": r["expected"]}
                           for r in t.ledger], "manifests": {k: val["sha256"] for k,val in inventory["versions"].items()},
              "accepted": positive, "secondDeviceBeforeRevocation": previous, "denied": negative,
              "directoryBefore": before, "directoryAfter": final, "backupFilesCompared": len(fingerprint),
              "sourceUnchanged": True, "archiveUnchanged": True, "logScan": {
                  "scannedBytes": len(all_outputs.encode()), "checkedMarkers": len(markers), "matches": 0},
              "authorityCodeSha256": digest((HERE / "authority.py").read_bytes()),
              "finishedUTC": backup.ev.utc()}
    assert all(secret not in json.dumps(result,ensure_ascii=False) for secret in markers)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--operator", required=True)
    parser.add_argument("--version", type=int, choices=[1, 2], default=2)
    parser.add_argument("--pick", action="store_true", help="have the reviewer enter the target tuple on stdin")
    args = parser.parse_args()
    if args.output.exists() or not __debug__:
        raise SystemExit("Use a fresh output filename and keep Python assertions enabled")
    assert "rancher" in dr.run("docker", "info", "--format", "{{.OperatingSystem}}").lower()
    assert dr.run("docker", "image", "inspect", dr.IMAGE, "--format", "{{.Id}}") == backup.ev.IMAGE_ID
    with tempfile.TemporaryDirectory(prefix=".kg-reader-", dir=ROOT) as tmp, ExitStack() as cleanup:
        result = exercise(Path(tmp), cleanup, args)
    for project in result["projects"]:
        assert not dr.run("docker", "ps", "-aq", "--filter", "label=com.docker.compose.project=" + project)
    result["cleaned"] = True
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    print(args.output, flush=True)


if __name__ == "__main__":
    main()
