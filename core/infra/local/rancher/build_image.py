"""Import a minimal image from installed Ubuntu Python packages, without a registry or user files."""
import hashlib
import importlib.util
import io
import os
import platform
import re
import subprocess
import sys
import sysconfig
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
GROUPS = {
    "core/infra/local/rancher": ["edge.py", "runtime.py"],
    "core/infra/local/ingress-lab": ["local_ingress.py", "stack.json"],
    "core/auth/device-proof-lab": ["device_stack.py", "protocol.py", "local_tls.py"],
    "core/infra/aws/ingress-lab": ["templates.py", "plan.py", "rates.json", "parameters.json"],
    "core/enrollment/approval-lab": ["approval.py", "exercise.py"],
    "core/enrollment/commit-lab": ["enrollment.py"],
    "core/enrollment/browser-stack-lab": ["stack.py", "enrollment-routes.json"],
}


def pack():
    files = {}
    def include(path, name=None):
        files[(name or path).as_posix().lstrip("/")] = path

    include(Path(sys.executable), Path("/usr/bin/python3"))
    for directory in [Path(sysconfig.get_path("stdlib"))] + [
        Path(importlib.util.find_spec(name).origin).parent for name in ("cryptography", "jwt")]:
        for p in directory.rglob("*"):
            if p.is_file() and p.suffix in (".py", ".so") and not set(p.relative_to(directory).parts).intersection(
                {"test", "tests", "site-packages", "dist-packages", "idlelib", "tkinter", "ensurepip"}):
                include(p)
    include(Path(importlib.util.find_spec("_cffi_backend").origin))
    for p in list(files.values()):
        if p == Path(sys.executable) or p.suffix == ".so":
            linked = subprocess.check_output(["ldd", str(p)], text=True)
            if "not found" in linked:
                raise RuntimeError("missing local shared library for " + str(p))
            for location in re.findall(r"(/[^\s]+)\s+\(0x", linked):
                include(Path(location))
    for directory, names in GROUPS.items():
        for name in names:
            include(ROOT / directory / name, Path("/app") / directory / name)
    manifest = hashlib.sha256()
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as tar:
        for directory, mode in [("tmp", 0o1777), ("edge", 0o755), ("data", 0o700)]:
            entry = tarfile.TarInfo(directory)
            entry.type, entry.mode = tarfile.DIRTYPE, mode
            tar.addfile(entry)
        for name, p in sorted(files.items()):
            content = p.read_bytes()
            if name.startswith("app/"):
                content = content.replace(b"\r\n", b"\n")
            manifest.update((name + " " + hashlib.sha256(content).hexdigest() + "\n").encode())
            entry = tarfile.TarInfo(name)
            entry.mode, entry.size = (0o755 if os.access(p, os.X_OK) or name.startswith("app/") else 0o644), len(content)
            tar.addfile(entry, io.BytesIO(content))
    print("Local runtime and application manifest SHA-256:", manifest.hexdigest(), file=sys.stderr)


def build():
    if os.name == "nt":
        command = ["wsl", "-d", "Ubuntu", "--cd", str(HERE), "--exec", "/usr/bin/python3", "-I", "build_image.py", "--pack"]
    else:
        command = ["/usr/bin/python3", "-I", str(Path(__file__).resolve()), "--pack"]
    with subprocess.Popen(command, stdout=subprocess.PIPE) as source:
        imported = subprocess.run(["docker", "import", "-"], stdin=source.stdout, capture_output=True)
        source.stdout.close()
        if source.wait() or imported.returncode:
            raise SystemExit("Local image import failed. " + imported.stderr.decode(errors="replace"))
    image = imported.stdout.decode().strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise SystemExit("Unexpected local image ID")
    tag = "kagishiro-sp04-local:" + image[7:23]
    subprocess.run(["docker", "image", "tag", image, tag], check=True)
    print(tag)


if __name__ == "__main__":
    if sys.argv[1:] == ["--pack"] and platform.system() == "Linux":
        pack()
    elif not sys.argv[1:]:
        build()
    else:
        raise SystemExit("Use build_image.py without arguments.")
