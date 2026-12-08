"""Local status and alert entry point for an installed SP06-02 backup."""
import argparse
import json
import os
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
BACKUP=HERE.parent/"persistent-backup"
sys.path.insert(0,str(BACKUP))
from install import DOCKER, IMAGE, IMAGE_ID, settings, command, require_result


class Backup:
    def __init__(self, config_path):
        self.path=config_path
        self.c=c=settings(config_path)
        self.env={**os.environ,"KAGISHIRO_LOCAL_IMAGE":IMAGE,"SOURCE_VOLUME":c["sourceVolume"],
                  "ARCHIVE_VOLUME":c["archiveVolume"],"SOURCE_DB_FILE":c["database"],"SOURCE_ID":c["sourceId"],
                  "VAULT_ID":c["vaultId"],"BASELINE_SECONDS":str(c["baselineSeconds"]),
                  "RETENTION_SECONDS":str(c["retentionSeconds"])}
        self.compose=DOCKER+["compose","-p",c["project"],"-f",str(BACKUP/"compose.yaml"),"-f",str(HERE/"compose.yaml")]

    def run(self,*args,body=None):
        return require_result(command(self.compose+list(args),self.env,body),"backup-command")

    def status(self):
        cid=self.bound_monitor()
        view=json.loads(require_result(command(DOCKER+["exec",cid,"/usr/bin/python3","-B","/deadline/monitor.py","status"]),"monitor-status"))
        if (view["source"],view["vault"])!=(self.c["sourceId"],self.c["vaultId"]):
            raise ValueError("status belongs to a different source or Vault")
        return view

    def binding(self):
        pin=json.loads(self.path.with_name(self.path.name+".binding.json").read_text(encoding="utf8"))
        if pin["binding"]!={k:self.c[k] for k in ("project","sourceVolume","archiveVolume","database","sourceId","vaultId")}:
            raise ValueError("installed backup binding mismatch")
        return pin

    def bound_monitor(self):
        self.binding()
        cid=self.run("ps","-q","monitor")
        if not cid:
            raise ValueError("backup monitor is offline")
        info,=json.loads(require_result(command(DOCKER+["inspect",cid]),"monitor-inspect"))
        env=dict(v.split("=",1) for v in info["Config"]["Env"])
        labels=info["Config"]["Labels"]
        mounts={v["Destination"]:(v["Name"],v["RW"]) for v in info["Mounts"] if v["Type"]=="volume"}
        project=self.c["project"]
        expected_mounts={"/source":(self.c["sourceVolume"],False),"/progress":(project+"_progress",False),
                         "/monitor":(project+"_monitoring",True)}
        expected_scope=(self.c["sourceId"],self.c["vaultId"],"/source/"+self.c["database"])
        observed_scope=tuple(env.get(k) for k in ("SOURCE_ID","VAULT_ID","SOURCE_DB"))
        if (info["Image"]!=IMAGE_ID or labels.get("com.docker.compose.project")!=project or
            labels.get("com.docker.compose.service")!="monitor" or labels.get("kagishiro.backup.archive")!=self.c["archiveVolume"] or
            mounts!=expected_mounts or observed_scope!=expected_scope):
            raise ValueError("running monitor scope or mounts differ from backup configuration")
        return cid

    def alerts(self):
        cid=self.bound_monitor()
        # The verified container ID binds the log stream even if Compose replaces the monitor concurrently.
        args=DOCKER+["logs",cid]
        result=command(args)
        require_result(result,"monitor-logs")
        return result.stdout.strip()

    def verify_binding(self):
        pin=self.binding()
        engine=require_result(command(DOCKER+["info","--format","{{.OperatingSystem}}"]),"runtime")
        image=require_result(command(DOCKER+["image","inspect",IMAGE,"--format","{{.Id}}"]),"runtime")
        if "Rancher Desktop" not in engine or image!=IMAGE_ID:
            raise ValueError("local Rancher image mismatch")
        observed=self.run("exec","-T","reader","/usr/bin/python3","-Bc",
                          "import hashlib; print(hashlib.sha256(open('/role/trust.pub','rb').read()).hexdigest())")
        if observed!=pin["signerSha256"]:
            raise ValueError("installed backup signer mismatch")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("install","status","alerts"))
    parser.add_argument("configuration",type=Path)
    args=parser.parse_args()
    backup=Backup(args.configuration)
    if args.action=="install":
        backup.verify_binding()
        backup.run("up","-d","--no-deps","monitor")
    elif args.action=="status":
        print(json.dumps(backup.status(),ensure_ascii=False,indent=2))
    else:
        print(backup.alerts())


if __name__=="__main__":
    main()
