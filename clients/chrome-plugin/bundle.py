"""Add a story's pages to a verified offline Chrome package and regenerate its inventory."""
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import runpy
from tempfile import TemporaryDirectory
from zipfile import ZipFile


def _member(name):
    path = PurePosixPath(name)
    windows = PureWindowsPath(name)
    if (not name or path.as_posix() != name or path.is_absolute() or windows.drive
            or "\\" in name or ":" in name or any(p in (".", "..") or p.endswith((" ", "."))
            or PureWindowsPath(p).is_reserved() for p in path.parts) or name == "."):
        raise ValueError(f"invalid package member: {name!r}")
    return name


def _verified_files(target):
    folder = target/"chromium"
    ledger_path, archive_path = target/"checksums.json", target/"chromium.zip"
    paths = [folder, ledger_path, archive_path, *folder.rglob("*")]
    if any(p.is_symlink() or (hasattr(p, "is_junction") and p.is_junction()) for p in paths):
        raise ValueError("package contains a link")
    ledger = json.loads(ledger_path.read_bytes())
    files = {_member(p.relative_to(folder).as_posix()): p.read_bytes() for p in paths[3:] if p.is_file()}
    if not files or set(ledger) != set(files) | {"chromium.zip"}:
        raise ValueError("package inventory mismatch")
    if sha256(archive_path.read_bytes()).hexdigest() != ledger["chromium.zip"]:
        raise ValueError("package ZIP digest mismatch")
    with ZipFile(archive_path) as archive:
        if sorted(archive.namelist()) != sorted(files):
            raise ValueError("package ZIP inventory mismatch")
        for name, data in files.items():
            if sha256(data).hexdigest() != ledger[name] or archive.read(name) != data:
                raise ValueError(f"package member mismatch: {name}")
    return files


def extend_package(target, additions, *, manifest=None):
    """Extend the build directory (parent of chromium/) with {relative name: bytes}."""
    target = Path(target).resolve(strict=True)
    lock = target/".extend-package.lock"
    # Fail before reading an inventory being replaced by another builder.
    with lock.open("x"):
        pass
    try:
        files = _verified_files(target)
        for name, data in additions.items():
            if not isinstance(data, bytes) or _member(name) == "chromium.zip":
                raise ValueError(f"invalid package addition: {name}")
            files[name] = data
        if manifest is not None:
            if "manifest.json" in additions:
                raise ValueError("manifest supplied twice")
            files["manifest.json"] = (json.dumps(manifest, sort_keys=True, indent=2)+"\n").encode()
        if len({name.casefold() for name in files}) != len(files):
            raise ValueError("ambiguous package filenames")
        pack = runpy.run_path(str(Path(__file__).resolve().parents[1]/"shared/device-proof/build.py"))["package_zip"]
        zipped = pack(files)
        ledger = {k:sha256(v).hexdigest() for k,v in files.items()}
        ledger["chromium.zip"] = sha256(zipped).hexdigest()
        with TemporaryDirectory(dir=target) as tmp:
            work = Path(tmp)
            for name, data in files.items():
                p = work/"chromium"/name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
            (work/"chromium.zip").write_bytes(zipped)
            (work/"checksums.json").write_text(json.dumps(ledger, sort_keys=True, indent=2)+"\n",
                                               encoding="utf8", newline="\n")
            _verified_files(work)
            old = work/"original"
            old.mkdir()
            moved, published = [], []
            try:
                for name in ("chromium", "chromium.zip", "checksums.json"):
                    (target/name).rename(old/name)
                    moved.append(name)
                    (work/name).rename(target/name)
                    published.append(name)
            except OSError:
                for name in reversed(published):
                    (target/name).rename(work/name)
                for name in reversed(moved):
                    (old/name).rename(target/name)
                raise
        return ledger
    finally:
        lock.unlink()
