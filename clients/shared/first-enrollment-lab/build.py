"""Build two temporary extensions for the local SP03 first-device exercise."""
import argparse
import hashlib
import json
import runpy
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHARED = HERE.parent
base = runpy.run_path(str(SHARED / "browser-envelope-lab/build.py"))
pack = base["BUILDER"]
read = base["content"]


def build(output, target):
    manifest = json.loads(read(SHARED / "device-proof/manifest.json"))
    manifest.update(name="Kagishiro First Enrollment Lab", version="0.3.0",
                    description="Single Owner local acceptance fixture",
                    host_permissions=["http://127.0.0.1/*"],
                    content_security_policy={"extension_pages":
                        "script-src 'self'; object-src 'none'; connect-src http://127.0.0.1:*"})
    files = {name: read(HERE / name) for name in ("index.html", "client.js", "vault.js")}
    files["page.js"] = read(SHARED / "local-transport/page.js")
    for name, expected in base["VENDOR"].items():
        data = read(SHARED / "browser-envelope-lab/vendor" / name)
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f"unexpected vendor source: {name}")
        files[name] = data
    if target == "firefox":
        firefox = SHARED.parent / "firefox-client"
        settings = json.loads(read(firefox / "device-proof.gecko.json"))
        settings["gecko"]["id"] = "first-enrollment@kagishiro.invalid"
        manifest.update(browser_specific_settings=settings, background={"scripts": ["device-proof-install.js"]})
        files["device-proof-install.js"] = read(firefox / "device-proof-install.js")
    files["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
    directory = output / target
    directory.mkdir()
    for name, data in files.items():
        (directory / name).write_bytes(data)
    archive = pack["package_zip"](files)
    (output / (target + ".zip")).write_bytes(archive)
    pack["check_target"](output, target, files, archive)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    output = parser.parse_args().output
    output.mkdir(exist_ok=False)
    for target in ("chromium", "firefox"):
        build(output, target)
