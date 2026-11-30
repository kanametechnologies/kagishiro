"""Build or check the four SP01-01A packages using only the Python standard library."""

import argparse
import hashlib
import io
import json
import sys
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parent
TARGETS = ("chrome", "firefox", "edge", "brave")
ASSETS = ("app.js", "device.js", "index.html", "page.css", "receiver.js")


def package_files(target):
    # Canonical UTF-8 / LF keeps Windows checkout settings out of package hashes.
    files = {
        name: (ROOT / "extension" / name).read_text(encoding="utf-8").encode("utf-8")
        for name in ASSETS
    }
    manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    if target == "firefox":
        firefox = ROOT.parents[1] / "firefox-client"
        settings = firefox / "device-proof.gecko.json"
        manifest["browser_specific_settings"] = json.loads(settings.read_text(encoding="utf-8"))
        manifest["background"] = {"scripts": ["device-proof-install.js"]}
        files["device-proof-install.js"] = (firefox / "device-proof-install.js").read_text(
            encoding="utf-8"
        ).encode("utf-8")
    files["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    return files


def package_zip(files):
    stream = io.BytesIO()
    with ZipFile(stream, "w", compression=ZIP_STORED) as archive:
        for name, content in sorted(files.items()):
            entry = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, content)
    return stream.getvalue()


def check_target(output, target, files, zip_bytes):
    folder = output / target
    if {p.name for p in folder.iterdir()} != set(files):
        raise ValueError(f"{target}: unpacked package inventory differs")
    for name, expected in files.items():
        path = folder / name
        if path.is_symlink() or path.read_bytes() != expected:
            raise ValueError(f"{target}: unexpected bytes in {name}")
    if (output / f"{target}.zip").read_bytes() != zip_bytes:
        raise ValueError(f"{target}: ZIP differs from the fixed source")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--check", action="store_true", help="verify an existing build, without writing")
    args = parser.parse_args()
    if not args.check:
        args.output.mkdir(parents=True, exist_ok=False)
    for target in TARGETS:
        files = package_files(target)
        zip_bytes = package_zip(files)
        if not args.check:
            folder = args.output / target
            folder.mkdir()
            for name, data in files.items():
                (folder / name).write_bytes(data)
            (args.output / f"{target}.zip").write_bytes(zip_bytes)
        check_target(args.output, target, files, zip_bytes)
        print(f"{hashlib.sha256(zip_bytes).hexdigest()}  {target}.zip")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
