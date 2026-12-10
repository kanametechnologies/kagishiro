"""Prepare public deployment pins on the Owner host, then build the offline Chrome package."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import socket
import ssl
import sys

HERE = Path(__file__).resolve().parent
LOCAL = HERE.parents[1] / "core/infra/local"
sys.path.insert(0, str(LOCAL / "persistent-stack"))
import stack

PATH = "/.well-known/kagishiro-binding"
PATTERNS = {
    "protocol": re.escape(stack.FORMAT), "origin": r"https://127\.0\.0\.1:[1-9][0-9]{0,4}",
    "caSha256": r"[a-f0-9]{64}", "leafSha256": r"[a-f0-9]{64}",
    "deployment": r"local-[a-f0-9]{24}", "source": r"[a-f0-9]{32}", "vault": r"vault-[a-f0-9]{24}",
}


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify_pins(pins):
    if not isinstance(pins, dict) or set(pins) != set(PATTERNS):
        raise ValueError("Expected the exact public descriptor fields")
    if not all(isinstance(pins[k], str) and re.fullmatch(pattern, pins[k]) for k, pattern in PATTERNS.items()):
        raise ValueError("Unsupported or invalid public descriptor")
    if int(pins["origin"].rsplit(":", 1)[1]) > 65535:
        raise ValueError("Invalid port")


def prepare(folder):
    config = json.loads((folder / "deployment.json").read_bytes())
    stack.check_package()
    project = stack.Stack(config)
    project.preflight()
    bound = project.admin("binding")
    identity = config["identity"]
    origin = "https://127.0.0.1:" + str(config["port"])
    fields = ("installation", "caSha256", "deployment", "source", "vault")
    ca = ssl.PEM_cert_to_DER_cert(config["caPem"])
    if (any(bound[k] != identity[k] for k in fields) or bound["url"] != origin
            or sha(ca) != bound["caSha256"] or bound["vault"] != config["vault"]
            or bound["format"] != config["format"]):
        raise ValueError("Local installation binding mismatch")
    # The only trusted root in this context is the installation CA. Host and cert dates are checked.
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_verify_locations(cadata=config["caPem"])
    with socket.create_connection(("127.0.0.1", config["port"]), timeout=8) as sock:
        with tls.wrap_socket(sock, server_hostname="127.0.0.1") as channel:
            leaf = channel.getpeercert(binary_form=True)
    pins = {k: bound[k] for k in ("caSha256", "deployment", "source", "vault")}
    pins.update(protocol=bound["format"], origin=origin, leafSha256=sha(leaf))
    verify_pins(pins)
    return pins


def build(pins, output):
    verify_pins(pins)
    origin = pins["origin"]
    manifest = {
        "manifest_version": 3, "version": "0.7.2", "name": "Kagishiro Local Vault",
        "permissions": ["storage", "webRequest"], "host_permissions": ["https://127.0.0.1/*"],
        "action": {"default_popup": "index.html"}, "options_page": "index.html",
        "content_security_policy": {"extension_pages": "default-src 'none'; script-src 'self'; "
                                    f"connect-src 'self' {origin}; style-src 'self'; "
                                    "base-uri 'none'; object-src 'none'; form-action 'none'"},
    }
    files = {name: (HERE/name).read_text(encoding="utf8").encode("utf8")
             for name in ("index.html", "binding.js", "style.css")}
    files.update({"manifest.json": json_bytes(manifest), "deployment.json": json_bytes(pins)})
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("Build into a new or empty directory")
    package = output/"chromium"
    package.mkdir()
    for name, data in files.items():
        (package/name).write_bytes(data)
    # Same deterministic ZIP and source validation as the SP04 editor's upstream tooling.
    builder = runpy.run_path(str(HERE.parent/"shared/device-proof/build.py"))
    archived = builder["package_zip"](files)
    (output/"chromium.zip").write_bytes(archived)
    builder["check_target"](output, "chromium", files, archived)
    inventory = {name:sha(data) for name,data in files.items()}
    inventory["chromium.zip"] = sha(archived)
    (output/"checksums.json").write_bytes(json_bytes(inventory))
    return inventory


def configure(folder, recreate=False):
    config = json.loads((folder/"deployment.json").read_bytes())
    stack.check_package()
    project = stack.Stack(config)
    project.preflight()
    cmd = project.docker + ["compose", "-p", config["project"]]
    for f in [*stack.FILES, LOCAL/"chrome-binding/compose.yaml"]:
        cmd.extend(["-f", str(f)])
    # Changing the command of a customized backend would discard its other routes.
    # Compare actual running Compose hashes for every service we are about to replace.
    roles = ("backend","gateway","receiver") if recreate else ("backend",)
    for role in roles:
        cid = project.compose("ps","-q",role)
        info, = json.loads(stack.call(project.docker+["inspect",cid]))
        current = info["Config"]["Labels"]["com.docker.compose.config-hash"]
        base = project.compose("config","--hash",role).split()[-1]
        enabled = stack.call(cmd+["config","--hash",role],env=project.env).split()[-1]
        if current not in (base, enabled):
            raise ValueError("Additional Compose configuration on "+role+
                             ": integrate BindingRoute with its existing handler and keep its full Compose configuration")
    if recreate:
        stack.call(cmd+["up","-d","--wait","--force-recreate","backend","receiver"],env=project.env)
        stack.call(cmd+["up","-d","--wait","--force-recreate","--no-deps","gateway"],env=project.env)
    else:
        stack.call(cmd+["up","-d","--no-deps","--wait","backend"], env=project.env)
    return prepare(folder)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="command", required=True)
    for name in ("enable","prepare"):
        p = commands.add_parser(name)
        p.add_argument("installation", type=Path)
        p.add_argument("descriptor", type=Path)
    commands.add_parser("recreate").add_argument("installation", type=Path)
    offline = commands.add_parser("build")
    offline.add_argument("descriptor", type=Path)
    offline.add_argument("output", type=Path)
    args = cli.parse_args()
    if args.command == "build":
        print(json.dumps(build(json.loads(args.descriptor.read_bytes()), args.output)))
    elif args.command == "recreate":
        print(json.dumps(configure(args.installation, recreate=True)))
    else:
        if args.descriptor.exists():
            cli.error("Choose a new descriptor file")
        pins = (configure if args.command == "enable" else prepare)(args.installation)
        with args.descriptor.open("xb") as out:
            out.write(json_bytes(pins))
        print(sha(json_bytes(pins)), args.descriptor)
