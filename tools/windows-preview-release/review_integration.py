"""Offline engineering review of WREL-INT receipts and the exact Owner handoff."""
import argparse
import base64
from datetime import datetime
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, padding


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, label):
    if not condition:
        raise ValueError(label)


def check_package(report, pin, package):
    release = report / "release"
    raw = (release / "release-manifest.json").read_bytes()
    cert = (release / "publisher.cer").read_bytes()
    require(digest(cert) == pin, "wrong independent publisher fingerprint")
    key = x509.load_der_x509_certificate(cert).public_key()
    key.verify((release / "release-manifest.sig").read_bytes(), raw, padding.PKCS1v15(), hashes.SHA256())
    manifest = json.loads(raw)
    lock = (release / "source-lock.json").read_bytes()
    require(digest(lock) == manifest["sourceTree"] and json.loads(lock)["baseCommit"] == manifest["commit"],
            "source inputs")
    env = json.loads((report / "evidence/environment.json").read_bytes())
    require(env["descriptor"] == digest(raw) and manifest["version"] == env["version"], "tested manifest")
    offline = json.loads((release / "offline.json").read_bytes())
    require(offline["verifierExit"] == 0 and offline["tokenCapabilities"] == 0 and
            not offline["networkCapabilities"], "offline verifier")
    handoff = json.loads((report / "evidence/handoff.json").read_bytes())
    for role, field in (("setup", "exe"), ("plugin", "plugin")):
        part = manifest[role]
        name = part["name"]
        require(env[field] == part["sha256"] == offline["inputSHA256"][name] ==
                handoff["copied"][name] == handoff["reopened"][name], "release bytes: " + name)
    if package:
        require(digest(package.read_bytes()) == handoff["bundleSha256"], "outer archive")
        with ZipFile(package) as bundle:
            require(sorted(bundle.namelist()) == sorted(handoff["reopened"]), "archive inventory")
            for name, expected in handoff["reopened"].items():
                require(digest(bundle.read(name)) == expected, "archive member: " + name)
            for name in ("release-manifest.sig", "release-manifest.json", "publisher.cer", "source-lock.json"):
                require(bundle.read(name) == (release / name).read_bytes(), "evidence: " + name)
    return manifest["version"]


def check_run(report):
    def load(name):
        return json.loads((report / "evidence" / (name + ".json")).read_bytes())

    installation = load("installation")
    start, device = installation["setup"], load("enrollment")
    require(installation["previousVolumesReused"] == 0 and
            all(not device["blank"][k] for k in ("vaults", "devices", "versions")), "blank deployment")
    active = [[device["device"], "active"]]
    require(device["registered"]["devices"] == active and device["registered"]["vaults"] == [start["vault"]],
            "enrolled identity")
    for name in ("03-management", "04-management-rebuilt"):
        page = load(name)["page"]
        require(page["status"] == "已登入" and len(page["rows"]) == 1 and
                page["rows"][0]["id"] == device["device"] and page["rows"][0]["state"] == "active" and
                all(page["scope"][k] == start[k] for k in ("deployment", "vault")), name)

    oracle, writes, rebuilt = load("oracle"), load("writes"), load("rebuild")
    require(datetime.fromisoformat(oracle["created"]) < datetime.fromisoformat(load("environment")["started"]),
            "answers must precede setup")
    first, last = writes["committed"]
    item = first["id"]
    path = "/items/" + item + "/record"
    require(first["operationId"] != last["operationId"] and first["recordSha256"] != last["recordSha256"]
            and item == last["id"] and writes["closed"] and writes["list"] == [item] and
            path in writes["freshGets"] and writes["reopened"] == last, "fresh item read")
    require(writes["database"]["versions"] == [[item, i, row["operationId"]]
             for i, row in enumerate((first, last), 1)], "database operation ids")
    read = rebuilt["read"]
    require(read["originalPasswordUnlock"] and read["device"] == device["device"] and read["detail"] == last
            and {"method": "GET", "path": path} in read["requests"], "read after rebuild")
    volumes, containers = set(), set()
    require(rebuilt["before"].keys() == rebuilt["after"].keys() == installation["resources"].keys(),
            "project names")
    for project, old in rebuilt["before"].items():
        new = rebuilt["after"][project]
        require(old["volumes"] == new["volumes"] == installation["resources"][project]["volumes"],
                "retained volumes")
        require(old["containers"].keys() == new["containers"].keys() and
                set(old["containers"].values()).isdisjoint(new["containers"].values()), "new containers")
        volumes.update(old["volumes"])
        containers.update(new["containers"].values())
    require(len(containers) == 9 and len(volumes) == 14, "topology")

    isolated, checkpoint, public = load("restore"), load("checkpoint"), load("reader-public")
    require(all(isolated[k] == checkpoint[k] for k in ("pin", "ready", "checkpoint")), "pin changed")
    archive = base64.b64decode(public["archivePublic"], validate=True)
    verifier = base64.b64decode(public["verifierPublic"], validate=True)
    pin, receipt = checkpoint["pin"], checkpoint["checkpoint"]
    require(digest(archive) == pin["signerSha256"] == checkpoint["ready"]["signerSha256"] and
            digest(verifier) == pin["verifierSha256"], "reader identities")
    cut = receipt["manifest"]
    signed = json.dumps(cut, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    ed25519.Ed25519PublicKey.from_public_bytes(archive).verify(
        base64.b64decode(receipt["signature"], validate=True), signed)
    require(digest(signed) == pin["baseline"] == checkpoint["ready"]["baselineSha256"] == receipt["sha256"]
            and cut["vault"] == start["vault"] and cut["source"] == device["blank"]["source"]
            and cut["cut"] == len(cut["versions"]) == len(isolated["versions"]) == 2, "fixed cut")
    require(start["backupVolume"] == isolated["backupMounts"]["destination"]["/archive"]
            and start["backupVolume"] != start["sourceVolume"] == isolated["primaryVolume"]
            and all(start["sourceVolume"] not in mounts.values()
                    for mounts in [isolated["verifierMounts"], *isolated["backupMounts"].values()]), "mounts")
    for sample in [isolated["before"], *(r["isolation"] for r in isolated["versions"]), isolated["after"]]:
        require(sample["runningSource"] == [] and sample["primaryMounts"] == [], "source isolation")
    require(isolated["routes"] == ["/challenge", "/approve", "/finish"] * 2, "reader operations")
    for i, (commit, restored) in enumerate(zip((first, last), isolated["versions"])):
        expected = oracle["versions"][i]
        require(commit["version"] == restored["version"] == i + 1 and
                all(commit[k] == value for k, value in expected.items()) and restored["comparison"] == expected
                and restored["download"]["sha256"] == expected["recordSha256"]
                and restored["manifest"] == cut["versions"][i] and restored["operation"] == commit["operationId"]
                and restored["device"] == device["device"] and restored["privateKeyExtractable"] is False
                and restored["complete"] == "read-complete", "version " + str(i + 1))
    resumed = load("resumed")
    require(resumed["vault"] == start["vault"] and (resumed["source"], resumed["backup"]) == (5, 4)
            and load("stopped")["running"] == {k: [] for k in rebuilt["after"]}, "shutdown")
    return dict(item=item, versions=2, retainedVolumes=len(volumes), newContainers=len(containers),
                signedCheckpoint=receipt["sha256"], isolationSamples=4)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--pin", required=True, type=Path, help="Independent SHA-256 fingerprint file")
    parser.add_argument("--bundle", type=Path, help="Optional outer Owner ZIP for direct byte verification")
    args = parser.parse_args()
    version = check_package(args.report, args.pin.read_text().strip().lower(), args.bundle)
    print(json.dumps(dict(version=version, bundleRead=bool(args.bundle), **check_run(args.report)), indent=2))
