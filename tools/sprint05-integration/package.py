"""Build both browsers from the same client and bind to the new deployment's public trust."""
import json
from pathlib import Path
import runpy
import shutil
from zipfile import ZipFile, ZIP_DEFLATED

ROOT=Path(__file__).resolve().parents[2]
base=runpy.run_path(str(ROOT/"tools/pair-request/build.py"))
inflight=runpy.run_path(str(ROOT/"tools/inflight/build.py"))
def package(build,trust):
    chromium=inflight["bind"](build,trust)
    firefox=chromium.parent/"firefox"
    for source in chromium.iterdir():
        if source.name!="manifest.json":
            shutil.copyfile(source,firefox/source.name)
    manifest=json.loads((firefox/"manifest.json").read_bytes())
    manifest["content_security_policy"]=json.loads((chromium/"manifest.json").read_bytes())["content_security_policy"]
    (firefox/"manifest.json").write_text(json.dumps(manifest),"utf8")
    for ext in (chromium,firefox):
        with ZipFile(ext.with_suffix(".zip"),"w",ZIP_DEFLATED) as archive:
            for file in sorted(ext.iterdir()):
                archive.write(file,file.name)
    return chromium.parent
