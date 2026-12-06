"""Build an offline, checksum-indexed acceptance overlay for the existing INT1 image bundle."""
import argparse
import hashlib
import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT=Path(__file__).resolve().parents[2]
BASE="docs/reports/sp04-int1/kagishiro-local-trial.zip"
BASE_SHA="efd0d6bfa02cac8e575105a227e81549c8c3ef6a3cc9406af155225be937d3ea"
IMAGE="sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b"
DIRECTORIES=("core/server/items","core/infra/local/rancher","core/infra/local/web-demo","core/infra/local/disaster-reader",
    "core/infra/local/backup-worker","core/infra/local/backup-destination","core/infra/local/backup-attachments",
    "clients/disaster-restore","clients/local-web","clients/shared/vault-editor","tools/backup-integration",
    "tools/backup-timing","tools/backup-history","tools/backup-status","tools/backup-restore","tools/backup-events")
FILES=("LICENSE","clients/shared/browser-envelope-lab/build.py","clients/shared/browser-envelope-lab/vendor/scrypt.js",
    "clients/shared/browser-envelope-lab/vendor/LICENSE.txt","clients/shared/device-proof/build.py","clients/firefox-client/device-proof.gecko.json",
    "clients/shared/first-enrollment-lab/vault.js","clients/shared/local-transport/page.js","clients/shared/lifecycle/browser.mjs",
    "clients/shared/vault-envelope-lab/writer.py","core/auth/device-proof-lab/protocol.py","tools/sprint04-trial/stack.py",
    "tools/sprint04-trial/firefox_trust.py","tools/local-web/verify.py","docs/stories/sprint-04/sp04-int2.md",
    "docs/sprint-04-backup-restore-stories.md")
EXTENSIONS={".py",".js",".mjs",".html",".yaml",".json",".css",".csv",".md"}


def build(output):
    assert hashlib.sha256((ROOT/BASE).read_bytes()).hexdigest()==BASE_SHA
    files={p:(ROOT/p).read_bytes() for p in FILES}
    for path in DIRECTORIES:
        for file in (ROOT/path).rglob("*"):
            if file.is_file() and file.suffix in EXTENSIONS:
                files[file.relative_to(ROOT).as_posix()]=file.read_bytes()
    files["REQUIRED-INPUT.json"]=json.dumps(dict(baseline=BASE,sha256=BASE_SHA,image=IMAGE),indent=2).encode()
    manifest={k:hashlib.sha256(v).hexdigest() for k,v in sorted(files.items())}
    files["SHA256SUMS"]="".join(value+"  "+name+"\n" for name,value in manifest.items()).encode()
    with ZipFile(output,"x") as archive:
        for name,body in sorted(files.items()):
            info=ZipInfo(name)
            info.compress_type=ZIP_DEFLATED
            archive.writestr(info,body)
    with ZipFile(output) as archive:
        assert archive.testzip() is None
        assert all(hashlib.sha256(archive.read(k)).hexdigest()==h for k,h in manifest.items())
    print(output,len(files),hashlib.sha256(output.read_bytes()).hexdigest())


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path)
    build(p.parse_args().output)
