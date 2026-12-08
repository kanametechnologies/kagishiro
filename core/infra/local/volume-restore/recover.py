"""Owner entry point for a local Rancher replacement of a single SP06 source volume."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE=Path(__file__).resolve().parent
STACK=HERE.parent/"persistent-stack"
BACKUP=HERE.parent/"persistent-backup"
sys.path.insert(0,str(STACK))
from stack import DIGEST, Stack, check_package, locked, save

PY="/usr/bin/python3"


def cmd(args, body=None, env=None):
    return subprocess.run([str(x) for x in args],input=body,text=True,capture_output=True,encoding="utf8",env=env)


def result(proc):
    if proc.returncode:
        raise ValueError((proc.stderr or proc.stdout).strip().splitlines()[-1][:350])
    return proc.stdout.strip()


def read(path):
    return json.loads(path.read_bytes())


class Recovery:
    def __init__(self,deployment,backup,owner,cut,volume):
        check_package()
        self.folder=Path(deployment)
        self.backup=Path(backup)
        self.b=read(self.backup)
        self.deploy=read(self.folder/"deployment.json")
        self.s=Stack(self.deploy)
        self.d=self.s.docker
        self.bpin=read(self.backup.with_name(self.backup.name+".binding.json"))
        ident=self.deploy["identity"]
        project=self.deploy["project"]
        original=self.b["sourceVolume"]
        if (self.bpin["binding"]!={k:self.b[k] for k in self.bpin["binding"]} or
            (self.b["sourceId"],self.b["vaultId"])!=(ident["source"],ident["vault"]) or
            self.deploy["volume"] not in (original,volume) or not re.fullmatch(r"[A-Za-z0-9_-]{2,110}",volume)
            or volume in (original,self.b["archiveVolume"],project+"_continuity",project+"_registry")
            or not re.fullmatch(r"[A-Za-z0-9_-]{43}",owner)):
            raise ValueError("wrong source, replacement or backup configuration")
        self.c={**ident,"cut":cut,"original":original,"replacement":volume,"owner":owner,"signer":self.bpin["signerSha256"]}
        self.project=project
        self.be={**os.environ,"KAGISHIRO_LOCAL_IMAGE":DIGEST,"SOURCE_VOLUME":original,"ARCHIVE_VOLUME":self.b["archiveVolume"],
                 "SOURCE_DB_FILE":self.b["database"],"SOURCE_ID":ident["source"],"VAULT_ID":ident["vault"],
                 "BASELINE_SECONDS":str(self.b["baselineSeconds"]),"RETENTION_SECONDS":str(self.b["retentionSeconds"])}

    def docker(self,*parts):
        return result(cmd([*self.d,*parts]))

    def backup_compose(self,*parts):
        return result(cmd([*self.d,"compose","-p",self.b["project"],"-f",BACKUP/"compose.yaml",*parts],env=self.be))

    def helper(self,action,mounts,body=None):
        opts=[]
        for source,target,readonly in mounts:
            opts+=["--mount",f"type={'bind' if isinstance(source,Path) else 'volume'},src={source},dst={target}"+(",readonly" if readonly else "")]
        args=[*self.d,"run","--rm","-i","--pull=never","--network","none","--read-only","--cap-drop","ALL",
              "--security-opt","no-new-privileges","--tmpfs","/tmp",*opts,DIGEST,PY,"-B","/tool/volume.py",action]
        return cmd(args,json.dumps({"config":self.c,**(body or {})}))

    def worker(self,action,archive=None,confirm=None,interrupt=0):
        for name in ("continuity","registry"):
            self.docker("volume","inspect",self.project+"_"+name)
        mounts=[(HERE,"/tool",True),(STACK,"/persistent",True),(STACK.parents[2]/"server/items","/items",True),
                (self.project+"_continuity","/continuity",action=="preview"),(self.project+"_registry","/registry",True)]
        if action=="prepare":
            mounts.append((self.c["original"],"/original",True))
        if action in ("preview","restore"):
            archive=Path(archive).resolve(strict=True)
            mounts.append((archive,"/archive",True))
        if action=="restore":
            volume=self.c["replacement"]
            if volume not in self.docker("volume","ls","-q").splitlines():
                self.docker("volume","create","--label","com.docker.compose.project="+self.project,
                            "--label","com.docker.compose.volume=vault","--label","kagishiro.restore="+self.c["installation"],volume)
            labels=json.loads(self.docker("volume","inspect",volume))[0]["Labels"] or {}
            if labels.get("kagishiro.restore")!=self.c["installation"] or labels.get("com.docker.compose.project")!=self.project:
                raise ValueError("replacement not allocated to this installation")
            mounts.append((volume,"/target",False))
        proc=self.helper(action,mounts,{"confirm":confirm,"interrupt":interrupt})
        if interrupt and proc.returncode==75:
            return {"interruptedAfter":interrupt,"exitCode":75}
        return json.loads(result(proc))

    def detach(self):
        if self.deploy["volume"]!=self.c["original"]:
            raise ValueError("source already switched")
        self.s.compose("down")
        self.backup_compose("rm","--stop","--force","worker","snapshot")
        if self.docker("ps","-aq","--filter","volume="+self.c["original"]):
            raise ValueError("original volume still mounted")
        return self.worker("fence")

    def activate(self,archive,confirmation,interrupt=0):
        if self.docker("ps","-aq","--filter","volume="+self.c["original"]):
            raise ValueError("original volume still mounted")
        installed=self.worker("restore",archive,confirmation,interrupt)
        if interrupt:
            return installed
        self.deploy["volume"]=self.c["replacement"]
        save(self.folder,self.deploy)
        bound=Stack(self.deploy).up()
        return {**installed,"activeVolume":bound["volume"],"topology":bound["topology"]}

    def exports(self,dest):
        dest=Path(dest).absolute()
        if dest.exists():
            raise ValueError("select unused export directory")
        dest.parent.mkdir(exist_ok=True,parents=True)
        args=[*self.d,"compose","-p",self.b["project"],"-f",BACKUP/"compose.yaml","run","--rm","--no-deps","-T",
              "-v",str(dest.parent)+":/exports","reader",PY,"-B","/destination/reader.py","--export","/exports/"+dest.name]
        return json.loads(result(cmd(args,env=self.be)))

    def rebind_backup(self,path):
        if self.deploy["volume"]!=self.c["replacement"]:
            raise ValueError("activate replacement first")
        new={**self.b,"sourceVolume":self.c["replacement"]}
        pin={**self.bpin,"binding":{**self.bpin["binding"],"sourceVolume":new["sourceVolume"]}}
        for p,data in ((path,new),(path.with_name(path.name+".binding.json"),pin)):
            if p.exists():
                if read(p)!=data: raise ValueError("new backup path already holds another binding")
            else:
                with p.open("x",encoding="utf8") as out:
                    json.dump(data,out)
        return json.loads(result(cmd([sys.executable,"-B",BACKUP/"install.py","install",path])))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["prepare","export","fence","preview","restore","rebind-backup"])
    p.add_argument("deployment",type=Path)
    p.add_argument("backup",type=Path)
    p.add_argument("--owner",required=True)
    p.add_argument("--volume",required=True)
    p.add_argument("--cut",required=True,type=int)
    p.add_argument("--archive",type=Path)
    p.add_argument("--confirm")
    p.add_argument("--new-backup",type=Path)
    a=p.parse_args()
    with locked(a.deployment):
        r=Recovery(a.deployment,a.backup,a.owner,a.cut,a.volume)
        if a.action=="fence": out=r.detach()
        elif a.action=="export": out=r.exports(a.archive)
        elif a.action=="restore": out=r.activate(a.archive,a.confirm)
        elif a.action=="rebind-backup": out=r.rebind_backup(a.new_backup)
        else: out=r.worker(a.action,a.archive)
    print(json.dumps(out,ensure_ascii=False,indent=2))


if __name__=="__main__":
    main()
