"""Prepare one offline Chrome package and operate its combined retained Rancher stack."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
LOCAL = HERE.parent
sys.path[:0] = [str(LOCAL/"chrome-devices"), str(LOCAL/"chrome-files"), str(LOCAL/"backup-deadline")]
import control
import documents
from ops import Backup


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


management = load("management_setup", LOCAL/"management-web/install.py")
items = load("items_setup", LOCAL/"chrome-items/enable.py")
OVERLAYS = tuple(LOCAL/name/"compose.yaml" for name in ("chrome-items", "chrome-files", "chrome-stack"))


def create_backup(installation, config_path):
    """Start the independent destination with empty volumes before the first device is enrolled."""
    pins = control.binding.prepare(installation)
    cfg = json.loads((installation/"deployment.json").read_bytes())
    project = control.binding.stack.Stack(cfg)
    name = cfg["project"]+"-backup"
    archive = cfg["project"]+"-archive"
    if project.admin("state")["linked"]:
        raise ValueError("empty installation required for first backup setup")
    if (control.binding.stack.call(project.docker+["ps","-aq","--filter","label=com.docker.compose.project="+name])
            or archive in control.binding.stack.call(project.docker+["volume","ls","-q"]).splitlines()
            or control.binding.stack.call(project.docker+["volume","ls","-q","--filter","label=com.docker.compose.project="+name])):
        raise ValueError("existing backup resources must use their original backup configuration")
    with config_path.open("x",encoding="utf8") as out:
        json.dump(dict(project=name,sourceVolume=cfg["volume"],archiveVolume=archive,sourceId=pins["source"],
                       vaultId=pins["vault"],database="enrollment.sqlite",baselineSeconds=3600,retentionSeconds=86400),out,indent=2)
    backup=Backup(config_path)
    backup.run("up","-d","--wait","destination","reader","worker","snapshot")
    return backup


def prepare(installation, binaries, target):
    control.enable(installation, binaries, target)
    management.prepare(target)
    items.package(target)
    return documents.package(target)


def export_backup(backup_file, directory):
    backup=Backup(backup_file)
    backup.binding()
    directory=directory.resolve()
    directory.mkdir(exist_ok=False)
    return json.loads(backup.run("run","--rm","--no-deps","-T","-v",str(directory)+":/exports","reader",
                       "/usr/bin/python3","-B","/destination/reader.py","--export","/exports/portable"))


def settings(installation, backup_file, extension):
    if not re.fullmatch(r"chrome-extension://[a-p]{32}", extension):
        raise ValueError("expected the installed extension origin")
    config = json.loads((installation/"deployment.json").read_bytes())
    project = control.binding.stack.Stack(config)
    backup = Backup(backup_file)
    identity = config["identity"]
    expected = [config["volume"], identity["source"], identity["vault"], "enrollment.sqlite"]
    if [backup.c[k] for k in ("sourceVolume","sourceId","vaultId","database")] != expected:
        raise ValueError("backup source binding mismatch")
    volume = backup.c["project"]+"_progress"
    labels = json.loads(control.binding.stack.call(project.docker+["volume","inspect",volume]))[0]["Labels"] or {}
    if (labels.get("com.docker.compose.project"), labels.get("com.docker.compose.volume")) != (backup.c["project"], "progress"):
        raise ValueError("unexpected backup progress volume")
    return project, {"KG_ITEM_PROGRESS":volume, "KG_FILE_EXTENSION":extension}


def operate(action, installation, binaries, backup_file, extension, public=None):
    project, env = settings(installation, backup_file, extension)
    pin = installation/"management-public.json"
    if action == "enable":
        return management.enable(installation, binaries, public, OVERLAYS, env)
    # Keep the full Compose topology on every rebuild. Check the active configuration first.
    pins = control.binding.prepare(installation)
    compose = management.composition(project, binaries, pin, OVERLAYS, env)
    cid = project.compose("ps","-q","backend")
    actual = control.binding.stack.call(project.docker+["inspect",cid,"--format",'{{index .Config.Labels "com.docker.compose.config-hash"}}'])
    if actual != compose("config","--hash","backend").split()[-1]:
        raise ValueError("refusing to replace an unknown backend configuration")
    compose("up","-d","--force-recreate","--wait","backend","gateway","receiver","sms","email")
    if control.binding.prepare(installation) != pins:
        raise ValueError("installation changed during rebuild")
    return pins["origin"]+"/manage/"


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    subs = cli.add_subparsers(dest="action", required=True)
    backup_parser=subs.add_parser("create-backup")
    backup_parser.add_argument("installation",type=Path)
    backup_parser.add_argument("backup",type=Path)
    export_parser=subs.add_parser("export-backup")
    export_parser.add_argument("backup",type=Path)
    export_parser.add_argument("directory",type=Path)
    for action in ("prepare","enable","recreate"):
        parser = subs.add_parser(action)
        for key in ("installation","binaries"):
            parser.add_argument(key,type=Path)
        if action == "prepare":
            parser.add_argument("target",type=Path)
        else:
            parser.add_argument("backup",type=Path)
            parser.add_argument("extension")
            if action == "enable":
                parser.add_argument("public",type=Path)
    a = cli.parse_args()
    if a.action == "create-backup":
        print(create_backup(a.installation,a.backup).c["project"])
    elif a.action == "export-backup":
        print(export_backup(a.backup,a.directory))
    elif a.action == "prepare":
        print(prepare(a.installation, a.binaries, a.target)["chromium.zip"])
    else:
        print(operate(a.action,a.installation,a.binaries,a.backup,a.extension,getattr(a,"public",None)))

