"""Build an offline native verifier and trusted Chrome extension in the supplied private directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MODULE = ROOT / "core/recovery/proof-lab"
CLIENT = ROOT / "clients/shared/pair-request"

def build(out,origin,daily_controls=False):
    env = {**os.environ, "GOPROXY":"off","GOSUMDB":"off","CGO_ENABLED":"0","GOTOOLCHAIN":"local"}
    launcher="go"
    version=subprocess.check_output([launcher,"version"],env=env,text=True)
    if " go1.26." not in version:
        modcache=Path(subprocess.check_output([launcher,"env","GOMODCACHE"],env=env,text=True).strip())
        root=modcache/"golang.org/toolchain@v0.0.1-go1.26.5.windows-amd64"
        launcher=str(root/"bin/go.exe")
        env["GOROOT"]=str(root)
    def go(osname,arch,name,dest):
        subprocess.run([launcher,"build","-mod=readonly","-trimpath","-buildvcs=false","-o",str(dest),"./cmd/"+name],
                       cwd=MODULE,env={**env,"GOOS":osname,"GOARCH":arch},check=True)
    out.mkdir(exist_ok=True)
    native=out/"authority"
    wasm=out/"pair.wasm"
    go("linux","amd64","pair-authority",native)
    go("js","wasm","pair-browser",wasm)
    goroot=subprocess.check_output([launcher,"env","GOROOT"],env=env,cwd=MODULE,text=True).strip()
    base=runpy.run_path(str(ROOT/"clients/shared/vault-editor/build.py"))
    dest=out/"extension"
    base["build"](dest,origin,False,True,daily_controls)
    return {"native":native,"wasm":wasm,"gojs":Path(goroot)/"lib/wasm/wasm_exec.js","dest":dest}

def bind(build,trust):
    d=build["dest"]/"chromium"
    pkg=json.loads((d/"manifest.json").read_bytes())
    policy=pkg["content_security_policy"]["extension_pages"]
    pkg["content_security_policy"]["extension_pages"]=policy+"; script-src 'self' 'wasm-unsafe-eval'"
    (d/"manifest.json").write_text(json.dumps(pkg),"utf8")
    for f in [build["wasm"],build["gojs"],*CLIENT.glob("*.js"),*CLIENT.glob("*.html")]:
        shutil.copyfile(f,d/f.name)
    (d/"pair-trust.json").write_text(json.dumps(trust),"utf8")
    with (d/"index.html").open("ab") as f:
        f.write(b'<p><a href="pair.html">Pair a device / pair request</a></p>')
    # This story delivers only the chromium extension; avoid exposing unbound upstream packages as artifacts.
    for unused in (build["dest"]/"chromium.zip",build["dest"]/"firefox.zip"):unused.unlink()
    with ZipFile(build["dest"]/"pair-chromium.zip","x") as archive:
        for f in sorted(d.iterdir()):archive.write(f,f.name)
    return d
