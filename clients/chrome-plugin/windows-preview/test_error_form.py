"""Record the frozen installer's real WinForms error text with isolated, synthetic release fixtures."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZIP_DEFLATED

from offline import ROOT, HERE
sys.path.insert(0,str(ROOT/"tools/windows-preview-release"))
import issuer


def run(bundle,output):
    output.mkdir(parents=True,exist_ok=False)
    result={}
    with TemporaryDirectory(dir=ROOT/".trial",prefix="wrel02-form-") as work:
        work=Path(work)
        owner=work/"fixture-signer"
        issuer.enroll(owner)
        lock=work/"lock.json"
        lock.write_bytes(issuer.encoded({"baseCommit":json.loads((bundle/"release-manifest.json").read_bytes())["commit"],
                                         "case":"wrel02-isolated-form"}))
        for name in ("missing-zip","incompatible-protocol"):
            folder=work/name
            folder.mkdir()
            shutil.copyfile(bundle/issuer.EXE,folder/issuer.EXE)
            with ZipFile(bundle/issuer.ZIP) as src, ZipFile(folder/issuer.ZIP,"w",ZIP_DEFLATED) as out:
                for member in src.infolist():
                    data=src.read(member)
                    if name=="incompatible-protocol" and member.filename=="metadata.json":
                        meta=json.loads(data)
                        meta["protocol"]="incompatible-test-only"
                        data=issuer.encoded(meta)
                    out.writestr(member,data)
            issuer.sign(owner,folder,lock)
            if name=="missing-zip":
                (folder/issuer.ZIP).rename(folder/"moved.zip")
            home=work/(name+"-home")
            image=output/(name+".png")
            subprocess.run(["powershell.exe","-NoProfile","-STA","-File",str(HERE/"test_error_form.ps1"),
                            str(bundle/issuer.EXE),str(folder),str(owner/"trusted-pin.txt"),
                            str(home),str(image)],check=True,timeout=90)
            receipt=json.loads((home/"last-operation.json").read_text(encoding="utf-8-sig"))
            message=image.with_suffix(".txt").read_text(encoding="utf-8")
            assert not receipt["ok"] and "ZIP" in message and "重選" in message,(receipt,message)
            if name=="incompatible-protocol":
                assert "PLUGIN_INCOMPATIBLE" in message
            assert not (home/"Chrome/extension").exists()
            result[name]=dict(actualForm=message,stage=receipt["reason"],createdExtensionDirectory=False)
        result["setupSha256"]=issuer.sha(bundle/issuer.EXE)
        result["method"]="frozen EXE WinForms ActionRun after file selection; disposable signed fixture"
    (output/"cases.json").write_bytes(issuer.encoded(result))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("bundle",type=Path)
    p.add_argument("output",type=Path)
    a=p.parse_args()
    run(a.bundle.resolve(),a.output.resolve())
