"""Package the regular SP05-08 trusted UI against a provisioned loopback deployment."""
import argparse
import json
from pathlib import Path
import runpy
from zipfile import ZipFile

ROOT=Path(__file__).resolve().parents[2]
delivery=runpy.run_path(str(ROOT/"tools/pair-delivery/build.py"))


def bind(build, trust):
    ext=delivery["bind"](build,trust)
    for name,tag,replacement in (("index.html",'<html lang="zh-Hant">','<html lang="zh-Hant" data-reconnect="lock">'),
        ("pair.html",'id="receive-key"','id="receive-key" data-staged="true"')):
        file=ext/name
        page=file.read_text("utf8")
        if page.count(tag)!=1:raise ValueError("missing or ambiguous template field "+name)
        file.write_text(page.replace(tag,replacement),"utf8")
    with ZipFile(ext.parent/"pair-chromium.zip","w") as archive:
        for file in sorted(ext.iterdir()):archive.write(file,file.name)
    return ext


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("output",type=Path);ap.add_argument("--origin",required=True);ap.add_argument("--trust",type=Path,required=True)
    args=ap.parse_args()
    compiled=delivery["BASE"]["build"](args.output,args.origin)
    print(bind(compiled,json.loads(args.trust.read_bytes())))
