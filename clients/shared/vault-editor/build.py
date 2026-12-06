"""Build the two offline extension packages for a pinned local Vault endpoint."""
import argparse
import hashlib
import json
import runpy
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
SHARED = HERE.parent
base = runpy.run_path(str(SHARED / "browser-envelope-lab/build.py"))
read = base["content"]


def build(output, origin, contract, integrated=False, daily_controls=False):
    url = urlsplit(origin)
    if (url.hostname != "127.0.0.1" or url.username or url.password or url.path or
            url.query or url.fragment or not url.port or
            url.scheme not in (("http", "https") if contract else ("https",))):
        raise ValueError("Supply the exact loopback origin including port, without a path")
    files = {name: read(HERE / name) for name in (
        "index.html", "editor.css", "editor.js", "keys.js", "profile.js", "background.js", "api.js","connect.js")}
    # The standalone page also serves this module at its original public asset URL.
    files["backup-status.js"] = read(SHARED.parent / "local-web/endpoint.js")
    files["identity.js"] = read(SHARED / "local-transport/page.js")
    files["base.js"] = read(SHARED / "first-enrollment-lab/vault.js")
    for name, expected in base["VENDOR"].items():
        data = read(SHARED / "browser-envelope-lab/vendor" / name)
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError("Unexpected local vendor file " + name)
        files[name] = data
    files["endpoint.js"] = ("export const origin = " + json.dumps(origin) + ";\nexport const integrated = "
                            + json.dumps(integrated) + ";\nexport const dailyControls = "
                            + json.dumps(daily_controls) + ";\n").encode()
    if daily_controls:
        controls = SHARED / "daily-controls"
        for name in ("controls.js", "receiver.html", "receiver.js"):
            files[name] = read(controls / name)
        files["index.html"] = files["index.html"].replace(b"</section>", read(controls / "controls.html") + b"</section>")
    output.mkdir(parents=True, exist_ok=False)
    for target in ("chromium", "firefox"):
        manifest = {
            "manifest_version": 3, "name": "Kagishiro Local Vault", "version": "0.4.0",
            "action": {"default_title": "開啟 Kagishiro Vault"},
            "options_ui": {"page": "index.html", "open_in_tab": True},
            "background": {"service_worker": "background.js"},
            "host_permissions": [f"{url.scheme}://127.0.0.1/*"],
            "content_security_policy": {"extension_pages":
                f"default-src 'self'; object-src 'none'; connect-src {origin}; "
                + (f"frame-src 'self' {origin}; " if daily_controls else "frame-src 'none'; ")
                + "form-action 'none'; base-uri 'none'"},
        }
        if target == "firefox":
            settings = json.loads(read(SHARED.parent / "firefox-client/device-proof.gecko.json"))
            settings["gecko"]["id"] = "vault-editor@kagishiro.invalid"
            manifest.update(browser_specific_settings=settings, background={"scripts": ["background.js"]})
        package = {**files, "manifest.json": (json.dumps(manifest, indent=2) + "\n").encode()}
        directory = output / target
        directory.mkdir()
        for name, data in package.items():
            (directory / name).write_bytes(data)
        archive = base["BUILDER"]["package_zip"](package)
        (output / (target + ".zip")).write_bytes(archive)
        base["BUILDER"]["check_target"](output, target, package, archive)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--origin", default="https://127.0.0.1:9443")
    parser.add_argument("--contract", action="store_true", help="permit a pinned HTTP loopback test double")
    parser.add_argument("--integrated", action="store_true", help="use the Rancher Portal and device-bound grant")
    parser.add_argument("--daily-controls", action="store_true", help="enable the SP05 daily policy service and per-use controls")
    args = parser.parse_args()
    if args.integrated and args.contract:
        parser.error("integrated packages require HTTPS")
    if args.daily_controls and not args.integrated:
        parser.error("daily controls require --integrated")
    build(args.output, args.origin, args.contract,args.integrated,args.daily_controls)
