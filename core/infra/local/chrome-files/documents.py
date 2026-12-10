"""Install the document page and versioned file routes on an enrolled local Chrome deployment."""
import argparse
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

HERE=Path(__file__).resolve().parent
LOCAL=HERE.parent
ROOT=LOCAL.parents[2]
sys.path.insert(0,str(LOCAL/"chrome-devices"))
import control
from bundle import extend_package


def compose(project, binaries, extension, *args, markers=None):
    if not re.fullmatch(r"chrome-extension://[a-p]{32}",extension):
        raise ValueError("expected the installed extension origin")
    pair=ROOT/"core/enrollment/pair-request"
    files=[*control.binding.stack.FILES,LOCAL/"chrome-binding/compose.yaml",pair/"compose.yaml",
           LOCAL/"chrome-devices/compose.yaml",HERE/"compose.yaml"]
    env={**project.env,"PAIR_SOURCE":str(pair),"PAIR_AUTHORITY":str((binaries/"authority").resolve()),
         "KG_FILE_EXTENSION":extension}
    if markers is not None:
        files.append(HERE/"acceptance/compose.yaml")
        env["KG_FILE_MARKERS"]=json.dumps(markers)
    cmd=project.docker+["compose","-p",project.c["project"]]
    for file in files:
        cmd.extend(["-f",str(file)])
    return control.binding.stack.call(cmd+list(args),env=env)


def enable(installation,binaries,extension,target,*,markers=None):
    descriptor=control.binding.prepare(installation)
    if json.loads((target/"chromium/deployment.json").read_bytes())!=descriptor:
        raise ValueError("package does not belong to the retained installation")
    project=control.binding.stack.Stack(json.loads((installation/"deployment.json").read_bytes()))
    cid=project.compose("ps","-q","backend")
    current=control.binding.stack.call(project.docker+["inspect",cid,"--format",'{{index .Config.Labels "com.docker.compose.config-hash"}}'])
    hashes=[control.compose(project,binaries,"config","--hash","backend"),compose(project,binaries,extension,"config","--hash","backend",markers=markers)]
    if current not in [s.split()[-1] for s in hashes]:
        raise ValueError("retain custom backend overlays before enabling file routes")
    compose(project,binaries,extension,"up","-d","--wait","backend",markers=markers)
    if control.binding.prepare(installation)!=descriptor:
        raise ValueError("installation identity changed")
    return package(target)


def package(target, trust=None):
    dest=target/"chromium"
    manifest=json.loads((dest/"manifest.json").read_bytes())
    pins=json.loads((dest/"deployment.json").read_bytes())
    existing=(dest/"reader-trust.json")
    if trust is None and existing.exists():
        trust=json.loads(existing.read_bytes())
    if trust is not None:
        if any(trust[k]!=pins[k] for k in ("source","vault","deployment")):
            raise ValueError("archive belongs to another installation")
        authority=trust["authority"]
        if not re.fullmatch(r"http://127\.0\.0\.1:[1-9]\d{0,4}",authority) or urlsplit(authority).port is None:
            raise ValueError("expected a fixed loopback verifier")
        policy=manifest["content_security_policy"]["extension_pages"].split(";")
        for i,line in enumerate(policy):
            if line.strip().startswith("connect-src "):
                words=[w for w in line.split() if not w.startswith("http://127.0.0.1:")]
                policy[i]=" "+" ".join(words+[authority])
        manifest["content_security_policy"]["extension_pages"]=";".join(policy)
        permission="http://127.0.0.1/*"
        if permission not in manifest["host_permissions"]:
            manifest["host_permissions"].append(permission)
    files={p.name:p.read_bytes().replace(b"\r\n",b"\n") for p in (ROOT/"clients/chrome-plugin/files").iterdir() if p.is_file()}
    for name in ("archive.js","read-grant.js"):
        files[name]=(ROOT/"clients/disaster-restore"/name).read_bytes().replace(b"\r\n",b"\n")
    for name in ("chrome-item-format/item.js","first-enrollment-lab/vault.js"):
        files[name]=(control.SHARED/name).read_bytes().replace(b"\r\n",b"\n")
    files["reader-trust.json"]=control.binding.json_bytes(trust)
    page=(dest/"devices.html").read_bytes()
    if b'href="documents.html"' not in page:
        files["devices.html"]=page.replace(b"</h1>",'</h1><a href="documents.html">文件與附件</a>'.encode(),1)
    return extend_package(target,files,manifest=manifest)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="mode",required=True)
    route=sub.add_parser("enable")
    route.add_argument("installation",type=Path);route.add_argument("binaries",type=Path)
    route.add_argument("extension");route.add_argument("target",type=Path)
    args=parser.parse_args()
    ledger=enable(args.installation,args.binaries,args.extension,args.target)
    print(ledger["chromium.zip"])
