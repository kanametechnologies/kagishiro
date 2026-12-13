"""Build the x64 Windows preview from local, pinned runtime inputs."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
LOCAL = HERE.parent
VERSION = "0.1.0-preview.3"
IMAGE_ID = "ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify_image(path):
    with tarfile.open(path) as archive:
        item, = json.load(archive.extractfile("manifest.json"))
        if set(item["RepoTags"]) != {"kagishiro-sp04-local:ef40a320eef61e95"}:
            raise ValueError("unexpected archive image tags")
        ref, = json.load(archive.extractfile("index.json"))["manifests"]
        if ref["digest"] != "sha256:" + IMAGE_ID:
            raise ValueError("unexpected OCI manifest digest")
        def blob(identifier):
            name = identifier["digest"].removeprefix("sha256:")
            data = archive.extractfile("blobs/sha256/" + name).read()
            if sha(data) != name or len(data) != identifier["size"]:
                raise ValueError("invalid OCI blob")
            return data
        manifest = json.loads(blob(ref))
        for identifier in [manifest["config"], *manifest["layers"]]:
            blob(identifier)


def runtime_files():
    base = Path(sys.base_prefix)
    if sys.version_info[:3] != (3, 12, 10):
        raise ValueError("build with tested Windows x64 Python 3.12.10")
    for name in ("python.exe", "python312.dll", "python3.dll", "vcruntime140.dll",
                 "vcruntime140_1.dll", "LICENSE.txt"):
        yield "runtime/" + name, (base / name).read_bytes()
    for file in sorted((base / "DLLs").iterdir()):
        if file.suffix.lower() in (".dll", ".pyd") and not file.stem.startswith(("_test", "_ctypes_test", "_tkinter", "tk86", "tcl86")):
            yield "runtime/DLLs/" + file.name, file.read_bytes()
    excluded = {"test", "tests", "site-packages", "ensurepip", "tkinter", "turtledemo", "idlelib", "__pycache__"}
    for file in sorted((base / "Lib").rglob("*.py")):
        rel = file.relative_to(base / "Lib")
        if not excluded.intersection(rel.parts):
            yield "runtime/Lib/" + rel.as_posix(), file.read_bytes()
    yield "runtime/python312._pth", b".\nLib\nDLLs\n"


def distribution_files(image, binaries):
    yield from runtime_files()
    yield "payload/image.tar", image.read_bytes()
    yield "payload/authority", (binaries / "authority").read_bytes()
    # Ship the integrity inputs of the retained lifecycle and only the runtime
    # modules used by the selected source/backup Compose files.
    checksum = LOCAL / "persistent-stack/SHA256SUMS"
    required = {ROOT / line.split("  ", 1)[1] for line in checksum.read_text().splitlines()}
    required.update((checksum, HERE / "owner.py", HERE / "enrollment.py", HERE / "verify_binding.py",
                     HERE / "maintenance.py", HERE / "recovery.py", HERE / "reader_service.py",
                     ROOT / "LICENSE", ROOT / "clients/chrome-plugin/build.py",
                     ROOT / "clients/chrome-plugin/windows-preview/offline.py",
                     ROOT / "clients/chrome-plugin/windows-preview/guide.html",
                     ROOT / "docs/third-party/windows-preview/pairing-notices.txt",
                     ROOT / "docs/third-party/windows-preview/oci-notices.txt",
                     ROOT / "docs/third-party/windows-preview/oci-provenance.json"))
    for directory, names in {
        "chrome-binding": ("handler.py", "compose.yaml"),
        "chrome-devices": ("control.py", "service.py", "socket_client.py", "compose.yaml"),
        "management-web": ("compose.yaml", "server_ui.py", "web/index.html", "web/page.js", "web/style.css"),
        "management-login": ("compose.yaml", "service.py"),
        "chrome-items": ("compose.yaml", "server.py"),
        "chrome-files": ("compose.yaml", "routes.py"),
        "chrome-stack": ("compose.yaml", "serve.py"),
        "versioned-files": ("file_server.py", "file_limits.py"),
        "persistent-backup": ("install.py", "checkpoint.py", "reader_checkpoint.py", "compose.yaml"),
        "persistent-restore": ("authority.py",),
        "disaster-reader": ("verifier.py",),
        "backup-deadline": ("ops.py", "compose.yaml"),
        "backup-worker": ("worker.py",),
        "backup-destination": ("store.py", "api.py", "reader.py", "snapshot.py"),
    }.items():
        required.update(LOCAL / directory / name for name in names)
    for name in ("pair-request/compose.yaml", "inflight/service.py", "pair-delivery/delivery.py"):
        required.add(ROOT / "core/enrollment" / name)
    for file in sorted(required):
        yield file.relative_to(ROOT).as_posix(), file.read_bytes()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--image", required=True, type=Path)
    p.add_argument("--binaries", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    a = p.parse_args()
    verify_image(a.image)
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    payload = out / "stack.zip"
    inventory = {}
    with zipfile.ZipFile(payload, "w") as z:
        for name, data in distribution_files(a.image, a.binaries):
            zi = zipfile.ZipInfo(name, (2026, 12, 11, 0, 0, 0))
            z.writestr(zi, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
            inventory[name] = sha(data)
    (out / "stack-files.json").write_text(json.dumps(inventory, indent=2), encoding="utf8")
    csc = Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")
    exe = out / f"Kagishiro-{VERSION}-windows-x64-setup.exe"
    args = [str(csc), "/nologo", "/target:winexe", "/platform:x64", "/optimize+", "/codepage:65001",
            "/r:System.Windows.Forms.dll", "/r:System.Drawing.dll", "/r:System.IO.Compression.dll",
            "/r:System.Web.Extensions.dll", "/r:Microsoft.VisualBasic.dll", "/resource:" + str(payload) + ",stack.zip",
            "/out:" + str(exe), str(HERE / "Setup.cs"), str(HERE / "Enrollment.cs"),
            str(HERE / "Maintenance.cs"), str(ROOT / "tools/windows-preview-release/ReleaseGate.cs")]
    subprocess.run(args, check=True)
    print(json.dumps(dict(exe=str(exe), sha256=sha(exe.read_bytes()), payloadFiles=len(inventory), bytes=exe.stat().st_size)))


if __name__ == "__main__":
    main()
