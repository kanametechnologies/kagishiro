"""Exercise the actual owner page while a bounded destination object filesystem is full."""
import argparse
import json
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

from trial import ROOT, PY, Trial, checked_browser, dr, ev, fingerprints, label, sha, until, wire


def exercise(trial):
    config=json.loads(trial.compose_file.read_bytes())
    config["services"]["destination"]={"tmpfs":["/archive/objects:size=4194304,mode=0700"]}
    trial.compose_file.write_bytes(wire(config))
    with trial.start() as browser:
        checked_browser("web",browser,trial.master,trial.p,True)
        trial.configure(browser)
        trial.pin_recovery()
        item=str(uuid4())
        trial.settle_view(browser,trial.save(browser,item,1,None,"normal",True))
        fill="""from pathlib import Path
import os,json
p=Path('/archive/objects')
def free():return os.statvfs(p).f_bavail*os.statvfs(p).f_frsize
before=free()
assert 0<before<=4194304
with (p/'reservation').open('xb') as f:
 os.posix_fallocate(f.fileno(),0,before);os.fsync(f.fileno())
assert free()==0
print(json.dumps([before,free()]))"""
        capacity=json.loads(trial.compose("exec","-T","destination",PY,"-Bc",fill))
        second=trial.save(browser,item,2,None,"fault")
        until(lambda:"可還原 v1" in (label(browser,"backup") or "") and "待備份" in label(browser,"backup"),"previous recoverable version")
        from trial import click
        click(browser,"reload")
        until(lambda:"拉取" in (label(browser,"notice") or ""),"read while full")
        actual=browser.js("Object.fromEntries(['title','username','password','site'].map(k=>[k,document.getElementById(k).value]))")
        assert actual==trial.expected[second["operation"]]["fields"]
        time.sleep(5.1)
        second["backupUI"]=label(browser,"backup")
        blocked=trial.progress()
        assert blocked["pending"]==1 and any("503" in (r.get("detail") or "") for r in blocked["events"])
        catalog=trial.probe("archive-clock","inventory")
        assert catalog["catalog"]["versions"]==[1] and "待備份" in second["backupUI"]
        trial.evidence.update(outageCatalog=catalog,bytesFree=capacity,workerWhenFull=blocked,
            readWhileFull={k:sha(v.encode()) for k,v in actual.items()})
    trial.compose("exec","-T","destination",PY,"-Bc","from pathlib import Path;Path('/archive/objects/reservation').unlink()")
    until(lambda:trial.progress()["settled"]==2,"automatic retry after space freed",70)
    trial.isolate_and_read("capacity")
    trial.evidence["composeSha256"]=sha(trial.compose_file.read_bytes())


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    output=parser.parse_args().output
    assert __debug__ and not output.exists()
    assert "rancher" in dr.run("docker","info","--format","{{.OperatingSystem}}").lower()
    inputs=fingerprints()
    with tempfile.TemporaryDirectory(prefix=".kg-int2-",dir=ROOT) as work, ExitStack() as stack:
        trial=Trial(Path(work),"web",stack)
        trial.evidence.update(mode="capacity",startedUtc=ev.utc(),sourcesSha256LF=inputs,
            driverSha256=sha(Path(__file__).read_bytes().replace(b"\r\n",b"\n")))
        exercise(trial)
        assert fingerprints()==inputs
        trial.evidence["completedUtc"]=ev.utc()
    assert not dr.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+trial.project)
    trial.evidence["cleaned"]=True
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open("x",encoding="utf-8") as f:
        json.dump(trial.evidence,f,ensure_ascii=False,indent=2)
