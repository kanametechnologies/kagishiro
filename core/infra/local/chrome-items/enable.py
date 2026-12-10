"""Enable the item UI on an SP07-04 deployment that has an SP06 backup installation."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/"chrome-devices"),str(HERE.parent/"backup-deadline")]
import control
from ops import Backup
from bundle import extend_package


def enable(installation, binaries, backup_path, target):
    if target.exists() and any(target.iterdir()):
        raise ValueError("choose a new or empty package folder")
    cfg=json.loads((installation/"deployment.json").read_bytes())
    project=control.binding.stack.Stack(cfg)
    pins=control.binding.prepare(installation)
    backup=Backup(backup_path)
    backup.binding()
    if [backup.c[k] for k in ("sourceVolume","sourceId","vaultId","database")] != [
            cfg["volume"],pins["source"],pins["vault"],"enrollment.sqlite"]:
        raise ValueError("backup installation does not belong to this source")
    progress=backup.c["project"]+"_progress"
    labels=json.loads(control.binding.stack.call(project.docker+["volume","inspect",progress]))[0]["Labels"]
    if labels.get("com.docker.compose.project")!=backup.c["project"] or labels.get("com.docker.compose.volume")!="progress":
        raise ValueError("different backup progress volume")
    pair=control.ROOT/"core/enrollment/pair-request"
    files=[*control.binding.stack.FILES,control.binding.LOCAL/"chrome-binding/compose.yaml",
           pair/"compose.yaml",control.HERE/"compose.yaml",HERE/"compose.yaml"]
    cmd=project.docker+["compose","-p",cfg["project"]]
    for f in files: cmd.extend(["-f",str(f)])
    env={**project.env,"PAIR_SOURCE":str(pair),"PAIR_AUTHORITY":str((binaries/"authority").resolve()),
         "KG_ITEM_PROGRESS":progress}
    call=control.binding.stack.call
    cid=project.compose("ps","-q","backend")
    current=json.loads(call(project.docker+["inspect",cid]))[0]["Config"]["Labels"]["com.docker.compose.config-hash"]
    allowed=[control.compose(project,binaries,"config","--hash","backend"),call(cmd+["config","--hash","backend"],env=env)]
    if current not in {value.split()[-1] for value in allowed}:
        raise ValueError("enable SP07-04 first; retain additional overlays in a composed handler")
    call(cmd+["up","-d","--no-deps","--wait","backend"],env=env)
    if control.binding.prepare(installation)!=pins:
        raise ValueError("different source after enabling editor")
    trust=control.control(project,"device-pair-trust",{})
    control.package(pins,trust,binaries,target)
    return package(target)


def package(target):
    assets={p.name:p.read_bytes().replace(b"\r\n",b"\n") for p in (control.PLUGIN/"item-editor").iterdir() if p.is_file()}
    for name,src in [("chrome-item-format/item.js",control.SHARED/"chrome-item-format/item.js"),
                     ("first-enrollment-lab/vault.js",control.SHARED/"first-enrollment-lab/vault.js"),
                     ("backup-status.js",control.ROOT/"clients/local-web/endpoint.js")]:
        assets[name]=src.read_bytes().replace(b"\r\n",b"\n")
    devices=(target/"chromium/devices.html").read_text(encoding="utf8")
    if 'href="items.html"' not in devices:
        assets["devices.html"]=devices.replace('<h2>目前設備</h2>','<p><a href="items.html">登入項目與安全筆記</a></p><h2>目前設備</h2>').encode()
    return extend_package(target,assets)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("installation","binaries","backup","target"):
        parser.add_argument(name,type=Path)
    a=parser.parse_args()
    print(enable(a.installation,a.binaries,a.backup,a.target)["chromium.zip"])
