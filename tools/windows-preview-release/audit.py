"""Read the actual managed PE resource, archive members and OCI layers without executing any payload."""
import argparse
import gzip
import hashlib
import io
import json
import re
import struct
import sys
import tarfile
import zipfile
from pathlib import Path

from issuer import EXE, ROOT, ZIP, encoded


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def managed_zip(image):
    u32 = lambda pos: struct.unpack_from("<I", image, pos)[0]
    pe = u32(0x3c)
    if image[pe:pe + 4] != b"PE\0\0":
        raise ValueError("Expected a PE executable")
    count = struct.unpack_from("<H", image, pe + 6)[0]
    optional = pe + 24
    size = struct.unpack_from("<H", image, pe + 20)[0]
    if struct.unpack_from("<H", image, optional)[0] != 0x20b:
        raise ValueError("Expected a 64-bit PE")
    def convert(rva):
        for pos in range(optional + size, optional + size + count * 40, 40):
            start, length, ptr = struct.unpack_from("<III", image, pos + 12)
            if start <= rva < start + length:
                return ptr + rva - start
        raise ValueError("RVA outside PE sections")
    cli = convert(u32(optional + 112 + 14 * 8))
    resource = convert(u32(cli + 24))
    length = u32(resource)
    if length <= 0 or length + 4 > u32(cli + 28):
        raise ValueError("Invalid managed resource length")
    data = image[resource + 4:resource + 4 + length]
    if not data.startswith(b"PK\x03\x04"):
        raise ValueError("Managed resource is not the packaged ZIP")
    return data


# Values are never written to evidence. These rules target serialized material, not code variable names.
PEM = re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\r\n ]+[a-zA-Z0-9+/=\r\n]{48,}")
TOKEN = re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{32,}|AKIA[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]{12,}\."
                   rb"[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{22,})\b")
CODE = re.compile(rb'"(?:otp|smsCode|emailCode|ownerCode)"\s*:\s*"[0-9]{4,10}"', re.I)
VAULT = re.compile(rb'"(?:vault|vaultId)"\s*:\s*"vault-[a-f0-9]{16,}"', re.I)
FORBIDDEN = {"issuer.dpapi", "owner.dpapi", "deployment.json", "vault.sqlite", "private.pem",
             "trusted-pin.txt", "login data", "local state", "cookies", "secrets.json"}


def issues(path, data):
    found = []
    if path.split("/")[-1].lower() in FORBIDDEN: found.append("sensitive-state-filename")
    if PEM.search(data): found.append("serialized-private-key")
    if TOKEN.search(data): found.append("structured-token")
    if CODE.search(data): found.append("issued-verification-code")
    if VAULT.search(data): found.append("concrete-vault-binding")
    if data.startswith(b"SQLite format 3\0"): found.append("database-file")
    needles = [str(ROOT), ROOT.as_posix(), str(Path.home()), Path.home().as_posix(),
               "/mnt/" + ROOT.drive[:1].lower() + ROOT.as_posix()[2:]]
    lower = data.lower()
    for needle in needles:
        for text in (needle, needle.replace("\\", "\\\\")):
            if any(text.lower().encode(e) in lower for e in ("utf-8", "utf-16-le")):
                found.append("absolute-workspace-or-user-path")
                return found
    return found


def audit(folder, out):
    out.mkdir(parents=True, exist_ok=True)
    exe = (folder / EXE).read_bytes()
    resource = managed_zip(exe)
    outer = {EXE: digest(exe), ZIP: digest((folder / ZIP).read_bytes()), "managed-zip": digest(resource)}
    inventories, found, native = {}, [], {}
    def record(group, name, data):
        entries = inventories.setdefault(group, {})
        if name in entries:
            raise ValueError("Duplicate archive member " + name)
        entries[name] = {"bytes": len(data), "sha256": digest(data)}
        for reason in issues(name, data):
            found.append({"group": group, "path": name, "indicator": reason})

    record("outer", EXE, exe)
    with zipfile.ZipFile(io.BytesIO(resource)) as stack, zipfile.ZipFile(folder / ZIP) as plugin:
        for name in plugin.namelist():
            record("plugin", name, plugin.read(name))
        signed_input = json.loads(plugin.read("metadata.json"))["files"]
        assert {n: v["sha256"] for n, v in inventories["plugin"].items() if n != "metadata.json"} == signed_input
        for name in stack.namelist():
            data = stack.read(name)
            record("stack", name, data)
            if name.startswith("runtime/") and name.lower().endswith((".exe", ".dll", ".pyd")):
                local = Path(sys.base_prefix) / name.removeprefix("runtime/")
                native[name] = {"bytesMatchHostRuntime": local.is_file() and digest(local.read_bytes()) == digest(data)}
            if name == "payload/image.tar":
                with tarfile.open(fileobj=io.BytesIO(data)) as image:
                    for member in image.getmembers():
                        if member.isfile():
                            record("oci", member.name, image.extractfile(member).read())
                    index = json.load(image.extractfile("index.json"))
                    platform, = index["manifests"]
                    def content(desc):
                        raw = image.extractfile("blobs/" + desc["digest"].replace(":", "/", 1)).read()
                        assert len(raw) == desc["size"] and digest(raw) == desc["digest"].split(":")[1]
                        return raw
                    desc = json.loads(content(platform))
                    config = json.loads(content(desc["config"]))
                    for layer in desc["layers"]:
                        raw = content(layer)
                        with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
                            for member in tar:
                                if member.isfile():
                                    record("rootfs", member.name, tar.extractfile(member).read())
        lic = json.loads(stack.read("docs/third-party/windows-preview/oci-provenance.json"))
        assert set(lic["files"]) == {n for n in inventories["rootfs"] if not n.startswith("app/")}
        assert lic["noticesSHA256"] == digest(stack.read("docs/third-party/windows-preview/oci-notices.txt"))
        assert plugin.read("THIRD_PARTY_NOTICES.txt") == stack.read("docs/third-party/windows-preview/pairing-notices.txt")
        license_refs = [n for n in stack.namelist() + plugin.namelist() if any(s in n.lower()
                        for s in ("license", "notice", "oci-provenance"))]

    controls = {
        "serialized-private-key": b"-----BEGIN PRIVATE KEY-----\n" + b"A" * 64,
        "structured-token": b"ghp_" + b"a" * 36,
        "issued-verification-code": b'{"smsCode":"123456"}',
        "concrete-vault-binding": b'{"vault":"vault-1234567890abcdef"}',
        "database-file": b"SQLite format 3\0",
        "absolute-workspace-or-user-path": str(ROOT).encode("utf-16-le"),
        "sensitive-state-filename": b"synthetic example"}
    for kind, control in controls.items():
        assert kind in issues("issuer.dpapi" if kind == "sensitive-state-filename" else "control", control), kind
    full = encoded(inventories)
    with (out / "packaged-files.json.gz").open("wb") as dest:
        with gzip.GzipFile(filename="", mode="wb", fileobj=dest, mtime=0) as gz:
            gz.write(full)
    receipt = {"outerDigests": outer, "inventorySHA256": digest(full),
               "layersAndArchives": {g: {"files": len(files), "bytes": sum(v["bytes"] for v in files.values())}
                                     for g, files in inventories.items()}, "hostPE": native,
               "oci": {"manifest": platform["digest"], "os": config["os"], "arch": config["architecture"],
                       "dpkgVersions": {n: v["version"] for n, v in lic["packages"].items()}},
               "includedNotices": license_refs, "positiveControls": list(controls), "indicatorFindings": found}
    (out / "payload-audit.json").write_bytes(encoded(receipt))
    print(json.dumps({g: len(items) for g, items in inventories.items()}), "indicator findings:", len(found))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("candidate", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    audit(a.candidate, a.output)
