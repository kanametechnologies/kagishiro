"""Assemble the tested offline bundle from selected source files and one local Docker image."""
import argparse
import hashlib
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]


def digest(filename):
    with filename.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()


def build(output,packages,image):
    files={}
    def include(rel):
        path=ROOT/rel
        if not path.is_file():
            raise ValueError("missing kit input "+rel)
        files[rel]=path
    for rel in ("LICENSE","tools/local-web/verify.py","clients/shared/lifecycle/browser.mjs",
                "clients/shared/vault-editor/ui-test.mjs","clients/shared/vault-editor/keys.js",
                "clients/shared/first-enrollment-lab/vault.js","clients/shared/local-transport/page.js",
                "clients/shared/browser-envelope-lab/vendor/scrypt.js","clients/shared/browser-envelope-lab/vendor/LICENSE.txt",
                "clients/shared/vault-envelope-lab/writer.py","core/auth/device-proof-lab/protocol.py"):
        include(rel)
    for directory,names in {
        "core/infra/local/rancher":"compose.yaml trial.yaml backup-status.yaml trial.py runtime.py verify.py build_image.py",
        "core/server/items":"store.py entrypoint.py",
        "core/infra/local/web-demo":"server.py compose.yaml backup-status.yaml",
        "clients/local-web":"app.js index.html login.js endpoint.js style.css",
        "tools/sprint04-trial":"stack.py open.py firefox_trust.py verify.mjs",
    }.items():
        for name in names.split():
            include(directory+"/"+name)
    for path in packages.rglob("*"):
        if path.is_file():
            files["packages/"+path.relative_to(packages).as_posix()]=path
    files["TRIAL.md"]=ROOT/"tools/sprint04-trial/TRIAL.md"
    with tempfile.TemporaryDirectory() as directory:
        tmp=Path(directory)
        image_file=tmp/"image.tar"
        image_id=subprocess.check_output(["docker","image","inspect",image,"--format","{{.Id}}"],text=True).strip()
        subprocess.run(["docker","save","-o",str(image_file),image],check=True)
        files["image.tar"]=image_file
        files["IMAGE-ID"]=tmp/"IMAGE-ID"
        files["IMAGE-ID"].write_text(image_id+"\n",encoding="ascii")
        manifest="".join(digest(p)+"  "+name+"\n" for name,p in sorted(files.items()))
        files["SHA256SUMS"]=tmp/"SHA256SUMS"
        files["SHA256SUMS"].write_text(manifest,encoding="utf-8",newline="\n")
        with zipfile.ZipFile(output,"x",compression=zipfile.ZIP_DEFLATED) as z:
            for name,p in sorted(files.items()):
                z.write(p,name)
        with zipfile.ZipFile(output) as z:
            assert z.testzip() is None
            for name,p in files.items():
                with z.open(name) as archived:
                    assert hashlib.file_digest(archived,"sha256").hexdigest()==digest(p)
    print(output.name,output.stat().st_size,digest(output))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path)
    p.add_argument("packages",type=Path)
    p.add_argument("--image",default="kagishiro-sp04-local:ef40a320eef61e95")
    args=p.parse_args()
    build(args.output,args.packages,args.image)
