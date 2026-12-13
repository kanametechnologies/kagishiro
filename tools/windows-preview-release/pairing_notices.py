"""Collect the license texts for the two shipped pairing programs from local sources."""
import argparse
import os
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "core/recovery/proof-lab"
OUTPUT = ROOT / "docs/third-party/windows-preview/pairing-notices.txt"
TEMPLATE = "{{.Dir}}\t{{if .Module}}{{.Module.Dir}}\t{{.Module.Path}}\t{{.Module.Version}}{{end}}"


def collect(go):
    env = dict(os.environ, GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local", CGO_ENABLED="0")

    def run(*args):
        return subprocess.check_output([go, *args], cwd=MODULE, env=env, encoding="utf-8").strip()

    goroot = Path(run("env", "GOROOT")).resolve()
    version = run("env", "GOVERSION")
    notices = {}
    for system, arch, command in (("linux", "amd64", "pair-authority"), ("js", "wasm", "pair-browser")):
        env.update(GOOS=system, GOARCH=arch)
        for line in run("list", "-mod=readonly", "-deps", "-f", TEMPLATE, "./cmd/" + command).splitlines():
            path, *module = line.rstrip().split("\t")
            directory = Path(path).resolve()
            if module and module[1].startswith("kagishiro.local/"):
                continue
            if module:
                root, name, module_version = module
                origin = Path(root).resolve()
                component = f"{name} {module_version}"
            else:
                origin = goroot
                component = f"Go {version} (runtime, standard library and wasm_exec.js)"
            directory.relative_to(origin)
            for base in [directory, *directory.parents]:
                for leaf in base.iterdir():
                    if leaf.name.upper().partition(".")[0] in {"LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "PATENTS"} and leaf.is_file():
                        key = (component, leaf.relative_to(origin).as_posix())
                        notices[key] = leaf
                if base == origin:
                    break
    notices["scrypt-js 3.0.1", "LICENSE.txt"] = ROOT / "clients/shared/browser-envelope-lab/vendor/LICENSE.txt"
    return notices


def render(notices):
    components = sorted({component for component, _ in notices})
    sections = ["Kagishiro Windows preview: pairing and Chrome third-party notices",
                "Scope: the Linux pairing authority, the browser pairing WASM, the Go JS bridge and scrypt-js.",
                "Components (" + str(len(components)) + ")\n" + "\n".join(components)]
    for (component, relative), path in sorted(notices.items()):
        sections.extend([f"=== {component} / {relative} ===", path.read_text(encoding="utf-8").rstrip("\n")])
    return ("\n\n".join(sections) + "\n").encode("utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default="go", help="installed Go toolchain used for the release build")
    parser.add_argument("--check", action="store_true", help="compare the local closure with the packaged notices")
    args = parser.parse_args()
    notices = collect(args.go)
    data = render(notices)
    if args.check:
        if OUTPUT.read_bytes().replace(b"\r\n", b"\n") != data:
            raise SystemExit("pairing notice file differs from the local dependency closure")
    else:
        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        OUTPUT.write_bytes(data)
    print(f"{len(notices)} license and patent notices, {len(data)} bytes")
