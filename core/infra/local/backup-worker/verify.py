"""Run the SP04-07 worker acceptance cases on fresh, local Rancher projects."""
import argparse
import hashlib
import json
import os
import secrets
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEST = HERE.parent/"backup-destination"
ROOT = HERE.parents[3]
IMAGE = "kagishiro-sp04-local:ef40a320eef61e95"
IMAGE_ID = "sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b"
PY = "/usr/bin/python3"


def utc():
    return datetime.now(timezone.utc).isoformat()


class Project:
    def __init__(self, capacity):
        self.name = "kgsp0407-"+secrets.token_hex(6)
        self.volume = self.name+"-source"
        self.delayed = self.name+"-delayed"
        self.env = {**os.environ,"KAGISHIRO_LOCAL_IMAGE":IMAGE,"VAULT_ID":"vault-"+secrets.token_hex(6),
                    "SOURCE_DB_FILE":"web.sqlite","SOURCE_VOLUME":self.volume,"SOURCE_ID":"preparing"}
        self.cmd = ["docker","compose","-p",self.name,"-f",str(DEST/"compose.yaml"),
                    "-f",str(HERE/"compose.yaml"),"-f",str(HERE/"acceptance/compose.yaml")]
        if capacity:
            self.cmd.extend(["-f",str(HERE/"acceptance/capacity.yaml")])

    def run(self,*cmd,data=None):
        r = subprocess.run(cmd,input=data,capture_output=True,env=self.env,timeout=90)
        if r.returncode:
            raise RuntimeError(f"{cmd[0]} {r.returncode}: {r.stderr.decode(errors='replace')[-1600:]}")
        return r.stdout.decode().strip()

    def compose(self,*args):
        return self.run(*self.cmd,*args)

    def source(self,*args):
        return json.loads(self.compose("run","--rm","-T","--no-deps","client",*args))

    def code(self,service,script):
        return self.compose("exec","-T",service,PY,"-Bc",script)

    def jsoncode(self,service,script):
        return json.loads(self.code(service,script))

    def observe(self):
        return json.loads(self.compose("exec","-T","reader",PY,"-B","/worker/worker.py","status"))

    def catalog(self):
        return self.jsoncode("reader","from api import checked; import json,time,pathlib; "
                             "start=time.monotonic_ns(); entries=json.loads(checked('GET','/catalog')); "
                             "print(json.dumps(dict(entries, startMonoNs=start,endMonoNs=time.monotonic_ns(),"
                             "bootID=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip())))")

    def inventory(self):
        return json.loads(self.compose("exec","-T","reader",PY,"-B","reader.py"))

    def action(self,actor,mode=None,seq=None):
        path = "/control/"+actor+".arm"
        if mode:
            marker = "/control/"+actor+".hit"
            self.code("reader",f"from pathlib import Path; Path({marker!r}).unlink(missing_ok=True);"
                      f"p=Path({path!r});t=p.with_suffix('.new');"
                      f"t.write_text({json.dumps(dict(mode=mode,seq=seq))!r});t.replace(p)")
        else:
            self.code("reader",f"from pathlib import Path; Path({path!r}).unlink(missing_ok=True)")

    def hit(self,actor):
        path = "/control/"+actor+".hit"
        return self.jsoncode("reader",f"from pathlib import Path; p=Path({path!r}); print(p.read_text() if p.exists() else 'null')")

    def wait(self,fn,predicate,description):
        until = time.monotonic()+85
        while time.monotonic()<until:
            value = fn()
            if predicate(value):
                return value
            time.sleep(0.16)
        raise TimeoutError(description)

    def drained(self,count):
        return self.wait(self.observe,lambda s:s["settled"]==count and s["pending"]==0,"expected settled count")

    def cid(self,service):
        return self.compose("ps","-q",service)

    def topology(self,service):
        v = json.loads(self.run("docker","inspect",self.cid(service)))[0]
        return {"container":v["Id"],"image":v["Image"],"network":v["HostConfig"]["NetworkMode"],
                "ports":v["HostConfig"]["PortBindings"] or {},"tmpfs":v["HostConfig"].get("Tmpfs",{}),
                "mounts":[{"path":m["Destination"],"rw":m["RW"],"volume":m.get("Name")} for m in v["Mounts"]]}


def triplets(p):
    source, reader, status = p.source("ledger"),p.inventory(),p.observe()
    baseline = status["initialBaseline"]
    assert baseline["cut"]==0 and reader["baselines"]["0"]["sha256"]==baseline["receipt_sha"]
    assert len(source)==len(reader["versions"])==status["settled"] and status["pending"]==0
    for event,job in zip(source,status["jobs"],strict=True):
        receipt=reader["versions"][str(event["seq"])]
        assert event["seq"]==job["seq"] and event["version"]==job["version"] and event["item_id"]==job["item"]
        assert event["operation_id"]==job["op"]==receipt["operation"]
        item = [o for o in receipt["objects"] if o["kind"]=="item"]
        assert len(item)==1 and item[0]["sha256"]==event["ciphertext_sha256"]==job["item_sha"]
        assert job["intended_sha"]==job["receipt_sha"]==receipt["sha256"]
    return {"source":source,"destinationRead":reader,"progress":status}


def disconnected(p):
    p.code("destination","from pathlib import Path; Path('/writer/api.sock').rename('/writer/disconnected.sock')")
    disconnected_at = utc()
    commits = [p.source("append",item,str(n)) for item,n in [("login",2),("login",3),("travel",1)]]
    missing = p.wait(p.observe,lambda s:s["pending"]==3 and any(e["event"]=="retry" for e in s["events"]),
                     "three durable pending versions during outage")
    old_id = p.cid("worker")
    p.compose("up","-d","--no-deps","--force-recreate","worker")
    new_id = p.cid("worker")
    assert old_id!=new_id
    rebooted = p.wait(p.observe,lambda s:s["pending"]==3 and s["jobs"][1]["tries"]>missing["jobs"][1]["tries"],
                      "retry after worker replacement")
    upper = max(c["commitHiMonoNs"] for c in commits)
    probe = p.wait(p.catalog,lambda s:s["startMonoNs"]>upper+5_000_000_000,"independent late-missing probe")
    assert probe["versions"]==[1] and all(c["bootID"]==probe["bootID"] for c in commits)
    assert rebooted["latestAcknowledgedByItem"]=={"login":1}
    assert not p.compose("ps","-q","client")
    p.compose("stop","worker")
    p.action("delayed","late-response",2)
    p.compose("run","-d","--name",p.delayed,"-e","TEST_ACTOR=delayed","--no-deps","worker")
    p.code("destination","from pathlib import Path; Path('/writer/disconnected.sock').rename('/writer/api.sock')")
    online = utc()
    wait_ack = p.wait(lambda:p.hit("delayed"),bool,"old worker awaiting v2 reply")
    published = p.wait(p.catalog,lambda s:s["versions"]==[1,2],"independently visible v2")
    p.compose("start","worker")
    before_old = p.drained(4)
    assert before_old["latestAcknowledgedByItem"]=={"login":3,"travel":1}
    p.action("delayed")
    after_old = p.wait(p.observe,lambda s:any(e["event"]=="duplicate-ack" and e["seq"]==2 for e in s["events"]),
                       "original v2 acknowledgement delivered after v3 settlement")
    assert after_old["jobs"]==before_old["jobs"]
    events = after_old["events"]
    assert max(e["id"] for e in events if e["event"]=="duplicate-ack" and e["seq"]==2)>max(
        e["id"] for e in events if e["event"]=="settled" and e["seq"]==3)
    for early,late in zip(missing["jobs"],after_old["jobs"],strict=True):
        assert (early["precommit_utc"],early["first_seen_ns"])==(late["precommit_utc"],late["first_seen_ns"])
    assert any(e["seq"]==2 and e["event"]=="recovered" for e in events)
    p.run("docker","rm","-f",p.delayed)
    replay=triplets(p)
    return {"disconnectedUtc":disconnected_at,"reconnectedUtc":online,"commits":commits,
            "beforeWorkerRestart":missing,"afterWorkerRestart":rebooted,"workerContainers":[old_id,new_id],
            "independentMissing":probe,"minimumMissingDelayNs":[probe["startMonoNs"]-c["commitHiMonoNs"] for c in commits],
            "ephemeralClientsRunning":0,"delayedRequest":wait_ack,"beforeReplay":published,
            "beforeLateResponse":before_old,"afterLateResponse":after_old,"reconciled":replay}


def crash(p,mode,seq):
    p.action("worker",mode,seq)
    commit = p.source("append","faults",str(seq-4))
    hit = p.wait(lambda:p.hit("worker"),bool,"worker reached "+mode)
    expected_last = seq-1 if mode=="half-object" else seq
    before = p.wait(p.catalog,lambda s:max(s["versions"])==expected_last,"pre-kill independent visibility")
    pre = p.observe()
    assert pre["pending"]==1 and pre["jobs"][-1]["settled_ns"] is None
    receipt_before = None
    if expected_last==seq:
        receipt_before = p.inventory()["versions"][str(seq)]["sha256"]
    cid = p.cid("worker")
    killed_at = utc()
    p.run("docker","kill","--signal","KILL",cid)
    assert p.run("docker","inspect","-f","{{.State.ExitCode}}",cid)=="137"
    if mode=="half-object":
        assert hit["sentBytes"]*2==hit["bodyBytes"] and hit["path"].startswith("/objects/")
        unseen = p.code("destination",f"from pathlib import Path; print(Path('/archive{hit['path']}').exists())")
        assert unseen=="False"
    p.action("worker")
    p.compose("start","worker")
    resumed=utc()
    post = p.drained(seq)
    row = post["jobs"][-1]
    assert row["tries"]>=2 and row["first_seen_ns"]==pre["jobs"][-1]["first_seen_ns"]
    read = p.inventory()["versions"][str(seq)]
    assert row["receipt_sha"]==read["sha256"]
    event=next(e for e in post["events"] if e["seq"]==seq and e["event"]=="settled")
    if receipt_before:
        assert event["detail"]=="200 "+receipt_before and read["sha256"]==receipt_before
    else:
        assert event["detail"]=="201 "+read["sha256"]
    return {"mode":mode,"commit":commit,"boundary":hit,"beforeCatalog":before,"preKill":pre["jobs"][-1],
            "beforeDurableReceipt":receipt_before,"killedUtc":killed_at,"processExit":137,"restartedUtc":resumed,
            "settled":row,"settleEvent":event,"readBack":read,"catalogAfter":p.catalog()}


def capacity(p):
    usage = p.jsoncode("destination","import os,json; from pathlib import Path; d=Path('/archive/objects');"
                       "free=lambda:os.statvfs(d).f_bavail*os.statvfs(d).f_frsize;n=free();"
                       "f=(d/'capacity-reservation').open('xb');os.posix_fallocate(f.fileno(),0,n);"
                       "os.fsync(f.fileno());f.close();print(json.dumps(dict(before=n,after=free())))")
    assert usage["after"]==0 and 0<usage["before"]<=4*1024*1024
    commit=p.source("append","login","2")
    blocked=p.wait(p.observe,lambda s:any(e["event"]=="retry" and "503" in e["detail"] for e in s["events"]),
                   "destination ENOSPC observed by worker")
    before=p.catalog()
    assert before["versions"]==[1] and blocked["pending"]==1
    errno=p.code("destination","import os; d='/archive/objects/no-room';\ntry:\n f=open(d,'wb',buffering=0);"
                 " f.write(b'x'*4096)\nexcept OSError as e:\n print(e.errno)\nfinally:\n"
                 " if os.path.exists(d): os.unlink(d)")
    assert errno=="28"
    freed=int(p.code("destination","from pathlib import Path; import os; p=Path('/archive/objects');"
                     "(p/'capacity-reservation').unlink(); print(os.statvfs(p).f_bavail*os.statvfs(p).f_frsize)"))
    assert freed>=usage["before"]
    done=p.drained(2)
    assert done["jobs"][-1]["tries"]>1
    return {"reservedCapacity":usage,"verifiedWriteErrno":int(errno),"commit":commit,"whenFull":blocked,
            "whenFullCatalog":before,"releasedBytes":freed,"reconciled":triplets(p)}


def suite(capacity_only):
    p=Project(capacity_only)
    assert not p.run("docker","ps","-a","-q","--filter","label=com.docker.compose.project="+p.name)
    assert not p.run("docker","volume","ls","-q","--filter","name="+p.volume)
    p.run("docker","volume","create","--label","sp0407.test="+p.name,p.volume)
    try:
        p.env["SOURCE_ID"]=p.source("prepare")["sourceID"]
        p.compose("up","-d","--wait","destination","reader","worker")
        topology={s:p.topology(s) for s in ["worker","reader","destination"]}
        assert all(t["network"]=="none" and not t["ports"] and t["image"]==IMAGE_ID for t in topology.values())
        roles={m["path"]:m for m in topology["worker"]["mounts"]}
        assert not roles["/source"]["rw"] and not roles["/role"]["rw"] and roles["/progress"]["rw"]
        v1=p.source("append","login","1")
        p.drained(1)
        results={"project":p.name,"topology":topology,"first":v1}
        if capacity_only:
            results["capacity"]=capacity(p)
        else:
            results["outageAndLateAck"]=disconnected(p)
            results["crashes"]=[crash(p,m,n) for n,m in enumerate(
                ["half-object","drop-response","before-settlement"],5)]
            results["final"]=triplets(p)
        return results
    finally:
        pending=p.run("docker","ps","-aq","--filter","name=^/"+p.delayed+"$")
        if pending:
            p.run("docker","rm","-f",pending)
        p.compose("down","--volumes","--remove-orphans")
        if p.run("docker","volume","inspect","-f",'{{ index .Labels "sp0407.test" }}',p.volume)==p.name:
            p.run("docker","volume","rm",p.volume)
        assert not p.run("docker","volume","ls","-q","--filter","name="+p.name)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence",type=Path)
    args=parser.parse_args()
    if not __debug__ or args.evidence.exists():
        raise SystemExit("Use assertions and a fresh evidence path")
    p=Project(False)
    engine=p.run("docker","info","--format","{{.OperatingSystem}} {{.ServerVersion}}")
    assert "rancher" in engine.lower() and p.run("docker","image","inspect","-f","{{.Id}}",IMAGE)==IMAGE_ID
    result={"story":"SP04-07","startedUtc":utc(),"engine":engine,"image":IMAGE_ID}
    result["normalVolume"]=suite(False)
    result["boundedCapacity"]=suite(True)
    judge_dir=ROOT/"tools/backup-timing"
    result["outageTiming"]=json.loads(p.run("docker","run","--rm","-i","--pull=never","--network","none",
            "--read-only","--cap-drop","ALL","--security-opt","no-new-privileges:true","--user","65532:65532",
            "-v",f"{HERE}:/worker:ro","-v",f"{judge_dir}:/clock:ro","-e","PYTHONPATH=/clock",IMAGE,PY,"-B",
            "/worker/acceptance/clock.py",data=json.dumps(result["normalVolume"]).encode()))
    result["finishedUtc"]=utc()
    result["sourceSha256LF"]={f.relative_to(ROOT).as_posix():hashlib.sha256(f.read_bytes().replace(b"\r\n",b"\n")).hexdigest()
                            for f in [*HERE.rglob("*.py"),*HERE.rglob("*.yaml"),DEST/"store.py",DEST/"api.py",
                                      DEST/"reader.py",ROOT/"core/server/items/store.py",judge_dir/"judge.py"]}
    result["checks"]={"AC01":"pass","AC02":"pass","AC03":"pass"}
    with args.evidence.open("x",encoding="utf-8") as f:
        json.dump(result,f,indent=2)
        f.write("\n")
    print(args.evidence)


if __name__=="__main__":
    main()
