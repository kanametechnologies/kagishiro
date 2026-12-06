"""Run SP04-05 on a fresh, unexposed Rancher Desktop Compose project and write redacted evidence."""
import argparse
import base64
import hashlib
import json
import os
import secrets
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

HERE=Path(__file__).resolve().parent
IMAGE="kagishiro-sp04-local:ef40a320eef61e95"
IMAGE_ID="sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b"


def wire(obj):
    return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def utc():
    return datetime.now(timezone.utc).isoformat()


class Project:
    def __init__(self):
        self.name="kgsp0405-"+secrets.token_hex(6)
        self.env={**os.environ,"KAGISHIRO_LOCAL_IMAGE":IMAGE,"SOURCE_ID":"src-"+secrets.token_hex(10),
                  "VAULT_ID":"vault-"+secrets.token_hex(10),"BASELINE_SECONDS":"2"}
        self.config=["docker","compose","-p",self.name,"-f",str(HERE/"compose.yaml")]

    def run(self,*args,body=None):
        r=subprocess.run(args,input=wire(body) if body is not None else b"",stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE,env=self.env,timeout=90)
        if r.returncode:
            raise RuntimeError(f"command {args[0]} failed: {r.stderr.decode(errors='replace')[-1200:]}")
        return r.stdout.decode().strip()

    def compose(self,*args,body=None):
        return self.run(*self.config,*args,body=body)

    def probe(self,service,action,**values):
        return json.loads(self.compose("exec","-T",service,"/usr/bin/python3","-B","fixture.py","probe",
                                       body={"action":action,**values}))

    def http(self,service,method,path,expected,body=b""):
        result=self.probe(service,"request",method=method,path=path,body=base64.b64encode(body).decode())
        assert result["status"] == expected,(method,path,expected,result)
        return result

    def topology(self,service):
        cid=self.compose("ps","-q",service)
        data=json.loads(self.run("docker","inspect",cid))[0]
        return {"cid":cid,"image":data["Image"],"network":data["HostConfig"]["NetworkMode"],
                "publishedPorts":data["HostConfig"]["PortBindings"] or {},
                "mounts":[{"target":m["Destination"],"kind":m["Type"],"readOnly":not m["RW"],
                           "volume":m.get("Name")} for m in data["Mounts"]]}

    def wait_event(self,name,cut):
        deadline=time.monotonic()+45
        while time.monotonic()<deadline:
            for line in self.compose("logs","--no-log-prefix","--no-color","snapshot").splitlines():
                if line.startswith("{"):
                    record=json.loads(line)
                    if record.get("event")==name and record.get("cut")==cut:
                        return record
            time.sleep(0.25)
        raise RuntimeError("scheduler did not record "+name+" at "+str(cut))


def acceptance(project):
    p=project
    p.compose("up","-d","--wait","destination","source","reader")
    top={s:p.topology(s) for s in ("destination","source","reader")}
    assert all(v["network"]=="none" and not v["publishedPorts"] and v["image"]==IMAGE_ID for v in top.values())
    def mounts(container):
        return {m["target"]:m for m in container["mounts"] if m["kind"]=="volume"}
    dest,src,rd=(mounts(top[k]) for k in ("destination","source","reader"))
    assert set(dest)=={"/writer","/reader","/archive","/authority"} and set(src)=={"/source","/role"}
    assert set(rd)=={"/role"} and rd["/role"]["readOnly"] and src["/role"]["readOnly"]
    assert dest["/reader"]["volume"]==rd["/role"]["volume"] and dest["/writer"]["volume"]==src["/role"]["volume"]
    assert len({src["/source"]["volume"],*(m["volume"] for m in dest.values())})==5
    rows=json.loads(p.compose("run","--rm","--no-deps","-T","generator"))
    expected={str(r["manifest"]["seq"]):sha(wire(r["manifest"])) for r in rows}
    assert p.probe("reader","catalog")=={"versions":[],"baselines":[]}
    p.compose("exec","-T","source","/usr/bin/python3","-B","snapshot.py","once")
    empty=p.probe("reader","read")
    assert empty["versions"]=={} and empty["baselines"]["0"]["versions"]==[]
    assert p.http("reader","GET","/versions/1",404)["response"]["error"]=="not-published"
    p.probe("source","append",row=rows[0])
    p.compose("exec","-T","source","/usr/bin/python3","-B","snapshot.py","once")
    partial=[]
    for row,missing_kind in zip(rows[1:3],["attachment","keywrap"]):
        m=row["manifest"]; seq=m["seq"]
        uri="/versions/"+str(seq)
        p.probe("source","append",row=row)
        missing=next(ref["sha256"] for ref in m["objects"] if ref["kind"]==missing_kind)
        for digest,data in row["blobs"].items():
            if digest!=missing:
                p.http("source","PUT","/objects/"+digest,200,base64.b64decode(data))
        rejected=p.http("source","PUT",uri,409,wire(m))
        assert rejected["response"]["error"]=="materials-incomplete"
        hidden=p.http("reader","GET",uri,404)
        catalog=p.probe("reader","catalog")
        assert seq not in catalog["versions"]
        damaged=p.http("source","PUT","/objects/"+missing,422,b"wrong ciphertext")
        p.http("source","PUT","/objects/"+missing,200,base64.b64decode(row["blobs"][missing]))
        first=p.http("source","PUT",uri,201,wire(m))
        again=p.http("source","PUT",uri,200,wire(m))
        assert first["response"]==again["response"] and first["response"]["sha256"]==expected[str(seq)]
        conflict=p.http("source","PUT",uri,409,wire({**m,"operation":"different-operation"}))
        assert conflict["response"]["error"]=="immutable-conflict"
        verified=p.probe("reader","read")
        assert all(v["sha256"]==expected[k] for k,v in verified["versions"].items())
        partial.append({"seq":seq,"withheld":missing_kind,"missingDigest":missing,"catalogWhileMissing":catalog,
                        "publishWhileMissing":rejected,"readWhileMissing":hidden,"incorrectBlob":damaged,
                        "publishStatus":first["status"],"retryStatus":again["status"],"sameSignedReceipt":True,
                        "conflict":conflict,"verifiedVersion":verified["versions"][str(seq)]["sha256"]})
    permissions={"writerDeleteVersion":p.http("source","DELETE","/versions/1",403),
                 "writerDeleteBaseline":p.http("source","DELETE","/baselines/1",403),
                 "writerDeleteObject":p.http("source","DELETE","/objects/"+rows[0]["manifest"]["objects"][0]["sha256"],403),
                 "readerChangeVersion":p.http("reader","PUT","/versions/1",403,wire(rows[0]["manifest"])),
                 "readerChangeBaseline":p.http("reader","PUT","/baselines/1",403,b"{}")}
    prior=p.probe("reader","read")
    assert list(prior["versions"])==["1","2","3"] and list(prior["baselines"])==["0","1"]
    # Hold real destination I/O at the boundary. The scheduler's frozen read transaction
    # must coexist with the subsequent SQLite write (WAL) and exclude that new row.
    p.run("docker","pause",top["destination"]["cid"])
    try:
        p.compose("up","-d","--no-deps","snapshot")
        cut=p.wait_event("baseline-cut",3)
        same_window=p.probe("source","append",row=rows[3])
        appended=utc()
    finally:
        p.run("docker","unpause",top["destination"]["cid"])
    applied=p.wait_event("baseline-complete",3)
    # Explicit delta delivery: this card does not run a catch-up worker.
    fourth=rows[3]
    for digest,data in fourth["blobs"].items():
        p.http("source","PUT","/objects/"+digest,200,base64.b64decode(data))
    status=p.probe("source","request",method="PUT",path="/versions/4",
                   body=base64.b64encode(wire(fourth["manifest"])).decode())
    assert status["status"] in (200,201) and status["response"]["sha256"]==expected["4"]
    next_base=p.wait_event("baseline-complete",4)
    before=p.probe("reader","read")
    assert before["baselines"]["3"]["versions"]==[expected[str(i)] for i in range(1,4)]
    assert before["baselines"]["4"]["versions"]==[expected[str(i)] for i in range(1,5)]
    assert before["baselines"]["1"]==prior["baselines"]["1"]
    assert all(before["versions"][k]==v for k,v in prior["versions"].items())
    p.compose("rm","--stop","--force","source","snapshot","reader")
    assert all(p.compose("ps","-q","-a",s)=="" for s in ("source","snapshot","reader"))
    # Boot a new independent reader with only its destination-issued capability.
    p.compose("up","-d","--no-deps","reader")
    reader=p.topology("reader")
    assert reader["cid"]!=top["reader"]["cid"] and reader["network"]=="none" and set(mounts(reader))=={"/role"}
    isolated=p.probe("reader","read")
    assert isolated==before
    p.compose("up","-d","--no-deps","--force-recreate","--wait","destination")
    rebuilt=p.topology("destination")
    assert rebuilt["cid"]!=top["destination"]["cid"] and mounts(rebuilt)==dest
    after=json.loads(p.compose("exec","-T","reader","/usr/bin/python3","-B","reader.py","--export","/tmp/verified"))
    assert after==before
    exported=json.loads(p.compose("exec","-T","reader","/usr/bin/python3","-Bc",
        "from pathlib import Path;import json,hashlib;d=Path('/tmp/verified');"
        "print(json.dumps({str(p.relative_to(d)):hashlib.sha256(p.read_bytes()).hexdigest() "
        "for p in d.rglob('*') if p.is_file()}))"))
    expected_objects={"objects/"+r["sha256"]:r["sha256"] for v in rows for r in v["manifest"]["objects"]}
    assert {k:v for k,v in exported.items() if k.startswith("objects/")} == expected_objects
    assert set(exported)==set(expected_objects)|{"signer.pub"}|{
        kind+"/"+seq+".json" for kind in ("versions","baselines") for seq in before[kind]}
    return {"scope":{"source":p.env["SOURCE_ID"],"vault":p.env["VAULT_ID"]},"initialTopology":top,
            "emptySourceBaseline":empty,"initialBaselineAndDeltas":prior,"materialsChecks":partial,"permissions":permissions,
            "scheduled":{"intervalSeconds":2,"frozen":cut,"concurrentCommit":same_window,
                         "commitObservedUtc":appended,"published":applied,"nextPublished":next_base},
            "sourceContainerAndSchedulerRemoved":True,"isolatedReader":reader,"rebuiltDestination":rebuilt,
            "expectedManifestSha256":expected,"afterRebuild":after,"isolatedReadEqualsBefore":isolated==before,
            "rebuiltReadEqualsBefore":after==before,"viewInventorySha256":sha(wire(before)),"portableExportFiles":exported,
            "clockNote":"Host and container UTC observations are not a calibrated timing measurement."}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    args=parser.parse_args()
    if not __debug__ or args.output.exists():
        parser.error("enable assertions and use a new output path")
    p=Project()
    assert p.run("docker","image","inspect",IMAGE,"--format","{{.Id}}")==IMAGE_ID
    settings=json.loads(p.run("rdctl","list-settings"))
    assert settings["containerEngine"]["name"]=="moby"
    assert not p.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+p.name)
    names=("compose.yaml","api.py","store.py","snapshot.py","reader.py","fixture.py","verify.py")
    evidence={"story":"SP04-05","project":p.name,"startedUtc":utc(),"image":IMAGE_ID,
              "engine":p.run("docker","version","--format","{{.Server.Version}}"),"rancherEngine":"moby",
              "compose":p.run("docker","compose","version","--short"),
              "sourceSha256LF":{n:sha((HERE/n).read_bytes().replace(b"\r\n",b"\n")) for n in names}}
    try:
        evidence.update(acceptance(p))
    finally:
        p.compose("down","--volumes","--remove-orphans")
    evidence["projectVolumesAfterCleanup"]=p.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+p.name).splitlines()
    assert not evidence["projectVolumesAfterCleanup"]
    evidence.update(finishedUtc=utc(),verdict={"AC01":"pass","AC02":"pass","AC03":"pass"})
    args.output.parent.mkdir(exist_ok=True,parents=True)
    with args.output.open("x",encoding="utf-8",newline="\n") as f:
        json.dump(evidence,f,indent=2)
        f.write("\n")
    print(p.name,"AC01/02/03 PASS",args.output)


if __name__=="__main__":
    main()
