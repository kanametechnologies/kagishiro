"""Local installation CLI and offline build for SP07-04."""
import argparse
from getpass import getpass
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PLUGIN = ROOT / "clients/chrome-plugin"
SHARED = ROOT / "clients/shared"
sys.path.insert(0, str(PLUGIN))
import build as binding


def compile_pair(output):
    output.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "GOPROXY": "off", "GOSUMDB": "off", "CGO_ENABLED": "0", "GOTOOLCHAIN": "local"}
    env["GOCACHE"] = str((output/"go-cache").resolve())
    module = ROOT / "core/recovery/proof-lab"
    go = "go"
    if "go1.26." not in subprocess.check_output([go, "version"], env=env, text=True):
        cache = Path(subprocess.check_output([go,"env","GOMODCACHE"], env=env, text=True).strip())
        root = cache/"golang.org/toolchain@v0.0.1-go1.26.5.windows-amd64"
        env["GOROOT"] = str(root)
        go = str(root/"bin/go.exe")
    for target, arch, name, dest in (("linux", "amd64", "pair-authority", "authority"),
                                     ("js", "wasm", "pair-browser", "pair.wasm")):
        subprocess.run([go, "build", "-mod=readonly", "-buildvcs=false", "-trimpath", "-o",
                        str((output/dest).resolve()), "./cmd/"+name], cwd=module, check=True,
                       env={**env, "GOOS": target, "GOARCH": arch})
    goroot = subprocess.check_output([go, "env", "GOROOT"], cwd=module, env=env, text=True).strip()
    (output/"wasm_exec.js").write_bytes((Path(goroot)/"lib/wasm/wasm_exec.js").read_bytes())


def compose(project, binaries, *args):
    cmd = project.docker + ["compose", "-p", project.c["project"]]
    pair = ROOT / "core/enrollment/pair-request"
    for path in [*binding.stack.FILES, binding.LOCAL/"chrome-binding/compose.yaml", pair/"compose.yaml", HERE/"compose.yaml"]:
        cmd.extend(["-f", str(path)])
    return binding.stack.call(cmd+list(args), env={**project.env, "PAIR_SOURCE": str(pair),
                              "PAIR_AUTHORITY": str((binaries/"authority").resolve())})


def control(project, op, body):
    # The host sends private grants/factors through stdin to the private Unix socket.
    if op == "first-authorize":
        body = {**body, "installationIdentity":project.c["identity"]}
    args = project.docker + ["exec", "-i", project.compose("ps", "-q", "backend"),
                             "/usr/bin/python3", "-B", "/devices/socket_client.py", op]
    return json.loads(binding.stack.call(args, body=json.dumps(body)))


def enable(installation, binaries, target):
    if target.exists() and any(target.iterdir()):
        raise ValueError("choose an empty package directory")
    project = binding.stack.Stack(json.loads((installation/"deployment.json").read_bytes()))
    pins = binding.prepare(installation)
    cid = project.compose("ps", "-q", "backend")
    current = binding.stack.call(project.docker+["inspect", cid, "--format", '{{index .Config.Labels "com.docker.compose.config-hash"}}'])
    binding_cmd = project.docker+["compose", "-p", project.c["project"]]
    for file in [*binding.stack.FILES, binding.LOCAL/"chrome-binding/compose.yaml"]:
        binding_cmd.extend(["-f", str(file)])
    hashes = [project.compose("config", "--hash", "backend"), binding.stack.call(
        binding_cmd+["config", "--hash", "backend"], env=project.env), compose(project,binaries,"config","--hash","backend")]
    if current not in {value.split()[-1] for value in hashes}:
        raise ValueError("preserve existing custom backend overlays; integrate their handlers before switching")
    compose(project, binaries, "up", "-d", "--wait", "sms", "email", "backend")
    if pins != binding.prepare(installation):
        raise ValueError("deployment changed")
    trust = control(project, "device-pair-trust", {})
    if trust["scope"]["deployment"] != pins["deployment"] or trust["scope"]["vault"] != pins["vault"]:
        raise ValueError("pairing scope mismatch")
    return package(pins, trust, binaries, target)


def package(pins, trust, binaries, target):
    binding.verify_pins(pins)
    binding.build(pins, target)
    dest = target/"chromium"
    def source(path):
        return path.read_bytes().replace(b"\r\n", b"\n")
    files = {p.name: p.read_bytes() for p in dest.iterdir()}
    manifest = json.loads(files["manifest.json"])
    manifest["version"] = "0.7.4"
    manifest["options_page"] = "devices.html"
    manifest["action"] = {"default_title":"開啟本機 Vault 設備"}
    manifest["background"] = {"service_worker":"open-devices.js"}
    manifest["content_security_policy"]["extension_pages"] = manifest["content_security_policy"]["extension_pages"].replace(
        "script-src 'self';", "script-src 'self' 'wasm-unsafe-eval';")
    files.update({"manifest.json": binding.json_bytes(manifest), "pair-trust.json": binding.json_bytes(trust),
                  "endpoint.js": ("export const origin = "+json.dumps(pins["origin"])+";\n").encode(),
                  "identity.js": source(SHARED/"local-transport/page.js"),
                  "base.js": source(SHARED/"first-enrollment-lab/vault.js")})
    for name in ("keys.js","profile.js"):
        files[name] = source(SHARED/"vault-editor"/name)
    vendor = runpy.run_path(str(SHARED/"browser-envelope-lab/build.py"))["VENDOR"]
    for name, expected in vendor.items():
        files[name] = source(SHARED/"browser-envelope-lab/vendor"/name)
        if binding.sha(files[name]) != expected:
            raise ValueError("unexpected vendor source")
    for name in ("pair.js", "approval-intent.js"):
        files[name] = source(SHARED/"pair-request"/name)
    files["delivery.js"] = source(SHARED/"pair-delivery/delivery.js")
    for name in ("pair.wasm", "wasm_exec.js"):
        files[name] = (binaries/name).read_bytes()
    for f in (PLUGIN/"devices").iterdir():
        if f.is_file():
            files[f.name] = source(f)
    for name, data in files.items():
        (dest/name).write_bytes(data)
    builder = runpy.run_path(str(SHARED/"device-proof/build.py"))
    archive = builder["package_zip"](files)
    (target/"chromium.zip").write_bytes(archive)
    builder["check_target"](target, "chromium", files, archive)
    inventory = {name:binding.sha(data) for name,data in files.items()}
    inventory["chromium.zip"] = binding.sha(archive)
    (target/"checksums.json").write_bytes(binding.json_bytes(inventory))
    return inventory


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("compile").add_argument("binaries", type=Path)
    configure = commands.add_parser("enable")
    configure.add_argument("installation",type=Path)
    configure.add_argument("binaries",type=Path)
    configure.add_argument("target",type=Path)
    grant = commands.add_parser("authorize")
    grant.add_argument("installation",type=Path)
    args = parser.parse_args()
    if args.action == "compile":
        compile_pair(args.binaries)
    elif args.action == "enable":
        print(enable(args.installation, args.binaries, args.target)["chromium.zip"])
    else:
        project = binding.stack.Stack(json.loads((args.installation/"deployment.json").read_bytes()))
        print("Deployment", project.c["identity"]["deployment"], "Vault", project.c["vault"])
        result = control(project, "first-authorize", {"owner":input("Owner: ").strip(),
                         "key":json.loads(input("Chrome public JWK: ")), "fingerprint":input("Confirm fingerprint: ").strip(),
                         "codes":{"ownerCode":getpass("Local Owner code: "), "mfaCode":getpass("Local MFA: ")}})
        print("Single-use first-device grant (90 seconds):", result["grant"])
