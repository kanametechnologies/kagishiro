"""Build the two local SP02-02 extensions, with no network or package manager."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy


HERE = Path(__file__).resolve().parent
BUILDER = runpy.run_path(str(HERE.parent / "device-proof" / "build.py"))
VENDOR = {
    "scrypt.js": "544292934136527d60acc9e337d8c7b953f412e81314aa551a12d4230afd449d",
    "LICENSE.txt": "77ec43864f44a5705bfc3781c2614a524284c585e60e049e3cdafa420c05aa7d",
}


def content(path):
    return path.read_text(encoding="utf8").encode("utf8")


def build(target, output, local_ingress=False):
    manifest = json.loads(content(HERE.parent / "device-proof" / "manifest.json"))
    manifest.update(name="Kagishiro Envelope Interop Lab", version="0.2.0",
                    description="SP02-02 local synthetic envelope experiment")
    files = {name: content(HERE / name) for name in ("index.html", "envelope.js")}
    if local_ingress:
        manifest["host_permissions"] = ["http://127.0.0.1/*"]
        manifest["content_security_policy"]["extension_pages"] = manifest["content_security_policy"]["extension_pages"].replace(
            "connect-src 'none'", "connect-src http://127.0.0.1:*")
        files["page.js"] = content(HERE.parent / "local-transport" / "page.js")
        files["ingress.js"] = content(HERE / "ingress.js")
        files["index.html"] = files["index.html"].replace(b"</html>", b'<script type="module" src="ingress.js"></script>\n</html>')
    for name, expected in VENDOR.items():
        data = content(HERE / "vendor" / name)
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f"unexpected scrypt-js 3.0.1 file: {name}")
        files[name] = data
    if target == "firefox":
        firefox = HERE.parents[1] / "firefox-client"
        settings = json.loads(content(firefox / "device-proof.gecko.json"))
        settings["gecko"]["id"] = "envelope-interop@kagishiro.invalid"
        manifest["browser_specific_settings"] = settings
        manifest["background"] = {"scripts": ["device-proof-install.js"]}
        files["device-proof-install.js"] = content(firefox / "device-proof-install.js")
    files["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
    directory = output / target
    directory.mkdir()
    for name, data in files.items():
        (directory / name).write_bytes(data)
    archive = BUILDER["package_zip"](files)
    (output / f"{target}.zip").write_bytes(archive)
    BUILDER["check_target"](output, target, files, archive)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--local-ingress", action="store_true")
    args = parser.parse_args()
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    for target in ("chromium", "firefox"):
        build(target, output, local_ingress=args.local_ingress)
