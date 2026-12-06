"""Recover a physically copied pre-backup SQLite volume from its signed migration cut."""
import argparse
import json
import tempfile
import zipfile
from contextlib import ExitStack
from pathlib import Path

from trial import ROOT, PY, Browser, Trial, dr, ev, fields, fingerprints, sha, until, wire, b64, oracle


def check(t,folder,stack):
    assert sha(ev.BASELINE.read_bytes())==ev.BASELINE_HASH
    kit=folder/"legacy"
    with zipfile.ZipFile(ev.BASELINE) as archive:
        for file in archive.namelist():
            if file.startswith(("core/","clients/")):
                archive.extract(file,kit)
    original=ev.Project(folder,"web",kit,ev.random_port())
    stack.callback(original.command,"down","--volumes")
    original.start()
    versions=[fields() for _ in range(3)]
    ui=ev.web_ui(original,t.profile,t.master,versions,0,3)
    old=original.sql("SELECT item_id,version,operation_id,sha256 FROM item_versions ORDER BY version")
    assert not original.sql("SELECT 1 FROM sqlite_master WHERE name='item_backup_events'")
    original.command("down")
    t.p.command("create")
    copy="""import hashlib,shutil,json
from pathlib import Path
src=Path('/original');dst=Path('/copy')
assert not list(dst.iterdir())
out={}
for p in src.iterdir():
 assert p.is_file()
 copied=Path(shutil.copy2(p,dst/p.name))
 out[p.name]=hashlib.sha256(p.read_bytes()).hexdigest()
 assert hashlib.sha256(copied.read_bytes()).hexdigest()==out[p.name]
print(json.dumps(out))"""
    old_volume=original.project+"_vault"
    digest=json.loads(dr.run("docker","run","--pull=never","--rm","--network","none","--read-only",
        "-v",old_volume+":/original:ro","-v",t.p.project+"_vault:/copy",dr.IMAGE,PY,"-Bc",copy))
    t.p.start()
    events=t.p.observe()
    cut=events["cut"]["baseline_through_seq"]
    assert cut==3 and len(events["events"])==cut
    assert [(r["item_id"],r["version"],r["operation_id"],r["ciphertext_sha256"]) for r in events["events"]]==[tuple(r) for r in old]
    assert all(r["origin"]=="baseline" and r["precommit_utc"] is None for r in events["events"])
    header=t.p.http("GET","/api/vault")[1]["header"]
    t.scope={"source":events["cut"]["source_id"],"vault":header["vault"]}
    t.spki=header["publicKey"]
    t.env.update(SOURCE_ID=t.scope["source"],VAULT_ID=t.scope["vault"])
    t.compose("up","-d","--wait","worker","destination","reader")
    status=until(lambda:t.progress() if t.progress()["initialBaseline"] else None,"migration cut published")
    assert status["initialBaseline"]["cut"]==cut and status["settled"]==3
    public=bytes.fromhex(t.compose("exec","-T","reader",PY,"-Bc","print(open('/role/trust.pub','rb').read().hex())"))
    anchor=status["initialBaseline"]["receipt_sha"]
    verifier=dr.ed25519.Ed25519PrivateKey.generate()
    (t.identity/"signer").write_bytes(verifier.private_bytes(dr.ser.Encoding.Raw,dr.ser.PrivateFormat.Raw,dr.ser.NoEncryption()))
    pinned=b64(verifier.public_key().public_bytes(dr.ser.Encoding.Raw,dr.ser.PublicFormat.Raw))
    dr.package.install(t.static,dict(format="web",authority=t.authority,**t.scope,archivePublic=b64(public),
        verifierPublic=pinned,ownerSpki=t.spki,cut=cut,baseline=anchor))
    (t.identity/"scope.json").write_bytes(wire({**t.scope,"ownerSpki":t.spki,"origin":t.web_origin}))
    t.set_status("active")
    t.compose("rm","-s","-f","worker")
    t.p.command("down")
    for name in (old_volume,t.p.project+"_vault"):assert not dr.run("docker","ps","-q","--filter","volume="+name)
    before=t.source_hash()
    archive=json.loads(t.compose("exec","-T","reader",PY,"-B","reader.py","--export","/exports/fixed"))
    assert archive["baselines"][str(cut)]["sha256"]==anchor
    t.compose("up","-d","verifier","pages")
    reads=[]
    with Browser(ev.CHROME,t.profile) as b:
        b.visit(t.web_origin+"/restore.html")
        for (item,v,op,cipher),expected in zip(old,versions,strict=True):
            m=archive["versions"][str(v)]
            assert m["operation"]==op and next(o["sha256"] for o in m["objects"] if o["kind"]=="item")==cipher
            ans={"fields":expected,"attachments":[]}
            actual=b.open_version(t.export_parent/"fixed",dict(seq=v,item=item,version=v),t.master,ans)
            reads.append(dict(operation=op,expected=oracle(ans),actual=actual,manifest=m["sha256"]))
    assert t.source_hash()==before
    return dict(sourceProject=t.p.project,originalVolume=old_volume,originalCopyHashes=digest,cloneHashAfterIsolation=before,
        startedFromKit=ev.BASELINE_HASH,originalUI=ui,legacyVersions=old,source=events,worker=status,archive=archive,reads=reads,
        sourceVolumesMountedDuringRestore=0,scope=t.scope,originalCommitTimeKnown=False)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path)
    out=p.parse_args().output
    assert __debug__ and not out.exists() and "rancher" in dr.run("docker","info","--format","{{.OperatingSystem}}").lower()
    inputs=fingerprints()
    with tempfile.TemporaryDirectory(prefix=".kg-int2-",dir=ROOT) as work, ExitStack() as stack:
        t=Trial(Path(work),"web",stack)
        result=check(t,Path(work),stack)
    assert not dr.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+t.project)
    assert fingerprints()==inputs
    result.update(cleaned=True,image=ev.IMAGE_ID,sourcesSha256LF=inputs,
                  driverSha256LF=sha(Path(__file__).read_bytes().replace(b"\r\n",b"\n")))
    with out.open("x",encoding="utf-8") as f:json.dump(result,f,indent=2,ensure_ascii=False)
