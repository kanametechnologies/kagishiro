"""Produce or check a self-contained local SP06-INT1 trial kit."""
import argparse
import hashlib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LOCAL = ROOT/"core/infra/local"
BASE = ROOT/"docs/reports/sp04-int1/kagishiro-local-trial.zip"
BASE_SHA = "efd0d6bfa02cac8e575105a227e81549c8c3ef6a3cc9406af155225be937d3ea"
VERSION = "sp06-int1-local-v2"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def inputs():
    pinned = LOCAL/"persistent-stack/SHA256SUMS"
    files = {ROOT/name for _, name in (line.split("  ", 1) for line in pinned.read_text().splitlines())}
    files.update({pinned, ROOT/"LICENSE", ROOT/"tools/backup-integration/probe.py", ROOT/"tools/backup-timing/judge.py",
                  ROOT/"clients/local-web/login.js", ROOT/"clients/local-web/endpoint.js",
                  ROOT/"clients/shared/first-enrollment-lab/vault.js", ROOT/"clients/shared/vault-editor/keys.js",
                  ROOT/"clients/shared/local-transport/page.js", ROOT/"clients/shared/browser-envelope-lab/vendor/scrypt.js",
                  ROOT/"clients/shared/browser-envelope-lab/vendor/LICENSE.txt", ROOT/"docs/stories/sprint-06/sp06-int1.md"})
    for folder in [HERE, ROOT/"clients/disaster-restore", *(LOCAL/d for d in
            ("backup-worker","backup-destination","backup-attachments","disaster-reader","persistent-backup",
             "persistent-restore","backup-deadline","volume-restore"))]:
        files.update(f for f in folder.rglob("*") if f.is_file() and f.suffix in
                     {".py",".yaml",".js",".mjs",".html",".md",".json"})
    return sorted(files)


def build(output):
    if sha(BASE.read_bytes()) != BASE_SHA:
        raise ValueError("SP04 image bundle digest mismatch")
    with ZipFile(BASE) as base:
        files = {"image.tar":base.read("image.tar"), "IMAGE-ID":base.read("IMAGE-ID"), "KIT-VERSION":VERSION.encode()+b"\n"}
    for path in inputs():
        files[path.relative_to(ROOT).as_posix()] = path.read_bytes().replace(b"\r\n",b"\n")
    files["SHA256SUMS"] = "".join(f"{sha(value)}  {name}\n" for name,value in sorted(files.items())).encode()
    output.parent.mkdir(parents=True,exist_ok=True)
    with ZipFile(output,"x") as target:
        for name,value in sorted(files.items()):
            info = ZipInfo(name)
            info.compress_type = ZIP_DEFLATED
            target.writestr(info,value)
    print(sha(output.read_bytes()), output)


def verify():
    manifest = ROOT/"SHA256SUMS"
    lines = manifest.read_text().splitlines()
    for line in lines:
        digest,name=line.split("  ",1)
        path=(ROOT/name).resolve()
        if not path.is_relative_to(ROOT) or sha(path.read_bytes())!=digest:
            raise ValueError("kit digest mismatch: "+name)
    if (ROOT/"KIT-VERSION").read_text().strip()!=VERSION:
        raise ValueError("unexpected kit version")
    return {"version":VERSION,"manifestSha256":sha(manifest.read_bytes()),"files":len(lines)}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=["build","verify"])
    parser.add_argument("output",nargs="?",type=Path)
    args=parser.parse_args()
    if args.command=="build":
        build(args.output)
    else:
        print(verify())
