"""Exercise the format adapter in installed Chrome and a local, disposable Rancher reference fixture."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
from urllib.error import URLError
from urllib.request import urlopen

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[3]
DOCKER=["docker","--context","default"]
IMAGE="sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b"
MOUNTS=("clients/shared/chrome-item-format","clients/shared/first-enrollment-lab","clients/shared/typed-items",
        "clients/shared/vault-envelope-lab","core/infra/local/persistent-stack","core/auth/device-proof-lab","core/server/items")


def run(*args):
    p=subprocess.run(DOCKER+list(args),capture_output=True,encoding="utf8",timeout=60)
    if p.returncode:
        raise RuntimeError(p.stderr.strip() or "local Rancher command failed")
    return p.stdout.strip()


def suite(chrome):
    engine=run("info","--format","{{.OperatingSystem}} {{.ServerVersion}}")
    endpoint=json.loads(run("context","inspect","default"))[0]["Endpoints"]["docker"]["Host"]
    if "Rancher Desktop" not in engine or not endpoint.startswith(("npipe://","unix://")):
        raise ValueError("local Rancher required")
    if run("image","inspect",IMAGE,"--format","{{.Id}}")!=IMAGE:
        raise ValueError("local image digest mismatch")
    container="kg-sp0703-"+secrets.token_hex(6)
    mounts=[]
    for name in MOUNTS:
        mounts.extend(["-v",f"{ROOT/name}:/repo/{name}:ro"])
    cid=run("run","-d","--name",container,"--pull=never","--read-only","--cap-drop=ALL",
            "--security-opt","no-new-privileges","--tmpfs","/tmp:rw,nosuid,nodev,size=20m",
            "-p","127.0.0.1::8080",*mounts,IMAGE,"/usr/bin/python3","-B",
            "/repo/clients/shared/chrome-item-format/acceptance/server.py")
    try:
        port=run("port",cid,"8080/tcp")
        if not port.startswith("127.0.0.1:"):
            raise ValueError("expected loopback-only endpoint")
        url="http://"+port
        deadline=time.monotonic()+90
        while True:
            try:
                with urlopen(url+"/result",timeout=2) as res:
                    assert json.load(res) is None
                break
            except (ValueError,OSError,URLError):
                if time.monotonic()>=deadline or run("inspect",cid,"--format","{{.State.Running}}")!="true":
                    raise RuntimeError(run("logs",cid) or "local reference not ready")
                time.sleep(.2)
        trial=ROOT/".trial"/container
        trial.mkdir(parents=True,exist_ok=False)
        proc=subprocess.Popen([str(chrome),"--headless=new","--disable-background-networking","--disable-extensions",
            "--disable-component-update","--disable-sync","--no-first-run","--disable-default-apps",
            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1","--user-data-dir="+str(trial),url],
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            result=None
            while not result and time.monotonic()<deadline and proc.poll() is None:
                with urlopen(url+"/result",timeout=5) as res:
                    result=json.load(res)
                if not result: time.sleep(.2)
            if not result or "error" in result:
                raise RuntimeError(str(result) + " " + run("logs",cid))
        finally:
            proc.terminate()
            proc.wait(timeout=12)
        sources=["clients/shared/first-enrollment-lab/vault.js","clients/shared/chrome-item-format/item.js",
                 "clients/shared/typed-items/items.py","core/infra/local/persistent-stack/client.py",
                 "clients/shared/vault-envelope-lab/writer.py","core/server/items/store.py",
                 *["clients/shared/chrome-item-format/acceptance/"+name for name in ("test.js","run.py","server.py","vectors.py")]]
        result["inputsSha256LF"]={p:hashlib.sha256((ROOT/p).read_bytes().replace(b"\r\n",b"\n")).hexdigest() for p in sources}
        result.update(run=container,rancher=engine,image=IMAGE,loopback=port)
        if os.name=="nt":
            chrome_version=subprocess.check_output(["powershell.exe","-NoProfile","-Command",
                "(Get-Item -LiteralPath $env:KG_FORMAT_CHROME).VersionInfo.ProductVersion"],
                env={**os.environ,"KG_FORMAT_CHROME":str(chrome)},text=True).strip()
            result["chromeBinaryVersion"]=chrome_version
        return result
    finally:
        run("rm","-f",cid)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence",type=Path)
    parser.add_argument("--chrome",type=Path,default=Path(os.environ.get("ProgramFiles","C:/Program Files"))/"Google/Chrome/Application/chrome.exe")
    args=parser.parse_args()
    if not __debug__ or not args.chrome.is_file() or args.evidence.exists():
        raise SystemExit("use installed Chrome and a new evidence path with assertions enabled")
    result=suite(args.chrome)
    result["testContainerRemaining"]=0
    assert not run("ps","-aq","--filter","name=^/"+result["run"]+"$")
    args.evidence.parent.mkdir(parents=True,exist_ok=True)
    with args.evidence.open("x",encoding="utf8",newline="\n") as f:
        json.dump(result,f,indent=2,ensure_ascii=False)
        f.write("\n")
    print(result["run"], result["totals"])
