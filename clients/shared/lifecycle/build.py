"""Derive the 01D experiment from the Owner-reviewed 01A ZIPs (standard library)."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
BASE = HERE.parents[2] / "docs" / "reports" / "sp01-01a" / "packages"
DIGESTS = {
    "chromium": "35aad5afa51f203b9e21c87285c0067dde4ebdfef198af133a81e9da25eb24e5",
    "firefox": "1f9d520ad3320caa537b8e7d69a1f9b8c0ab01c0a1964160d2ca972a68c7a567",
}
module = importlib.util.spec_from_file_location("baseline_builder", HERE.parent / "device-proof" / "build.py")
baseline_builder = importlib.util.module_from_spec(module)
module.loader.exec_module(baseline_builder)


def replace_once(content, old, new):
    if content.count(old) != 1:
        raise ValueError(f"Fixed source differs at {old!r}")
    return content.replace(old, new)


def derive(kind):
    archive = BASE / f"{kind}-0.1.0.zip"
    if hashlib.sha256(archive.read_bytes()).hexdigest() != DIGESTS[kind]:
        raise ValueError(f"01A digest mismatch for {kind}")
    with ZipFile(archive) as source:
        files = {name: source.read(name) for name in source.namelist()}
    manifest = json.loads(files["manifest.json"])
    manifest.update(name="Kagishiro Lifecycle Lab", version="0.1.1", description="SP01-01D synthetic lock experiment")
    manifest["background"] = ({"scripts": ["device-proof-install.js", "gate.js"]} if kind == "firefox"
                              else {"service_worker": "gate.js"})
    if kind == "firefox":
        manifest["browser_specific_settings"]["gecko"]["id"] = "lifecycle-lab@kagishiro.invalid"
    files["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
    controls = (HERE / "controls.html").read_text(encoding="utf8").encode()
    files["index.html"] = replace_once(files["index.html"], b'<section aria-labelledby="delivery-heading">',
                                       controls + b'\n    <section aria-labelledby="delivery-heading">')
    app = replace_once(files["app.js"], b'import { createProof', b'import { observe, permit } from "./controls.js";\nimport { createProof')
    app = replace_once(app, b'"./receiver.js", import.meta.url));', b'"./observed-receiver.js", import.meta.url));\nobserve(receiver);')
    app = replace_once(app, b'deliver.addEventListener("click", () => {', b'deliver.addEventListener("click", async () => {')
    app = replace_once(app, b'  receiver.postMessage({', b'''  const gate = await permit();
  if (!gate.allowed) {
    show(receipt, { denied: true, gate });
    fileInput.disabled = false;
    fieldSelect.disabled = false;
    deliver.disabled = !fixture;
    return;
  }
  receiver.postMessage({''')
    files["app.js"] = app
    for name in ("controls.js", "gate.js", "observed-receiver.js"):
        files[name] = (HERE / name).read_text(encoding="utf8").encode()
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--check", action="store_true", help="compare an existing unpacked build and ZIPs byte for byte")
    args = parser.parse_args()
    if not args.check:
        args.output.mkdir(parents=True, exist_ok=False)
    for kind in DIGESTS:
        files = derive(kind)
        folder = args.output / kind
        zip_bytes = baseline_builder.package_zip(files)
        if not args.check:
            folder.mkdir()
            for name, content in files.items():
                (folder / name).write_bytes(content)
            (args.output / (kind + ".zip")).write_bytes(zip_bytes)
        baseline_builder.check_target(args.output, kind, files, zip_bytes)
        print(kind, hashlib.sha256(zip_bytes).hexdigest())


if __name__ == "__main__":
    main()
