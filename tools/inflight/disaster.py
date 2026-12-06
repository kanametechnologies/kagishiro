"""Drive the existing SP04 independent archive and trusted extension using a live read-only directory."""
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import runpy
import secrets
import sys
import time
import uuid

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"tools/backup-restore"))
dr=runpy.run_path(str(ROOT/"tools/backup-restore/verify.py"),run_name="sp04_recovery")
SCRIPT="""import json,sys,uuid
sys.path.insert(0,'/directory')
from directory import Directory
v=json.load(sys.stdin);d=Directory('/freshness/devices.sqlite')
if v['op']=='seed': d.seed(v['a'],v['b'],v['c'])
if v['op']=='revoke': d.apply(v['a'],'revoke',v['b'],'',str(uuid.uuid4()))
if v['op']=='offline':
 with d.transaction() as db: db.execute('UPDATE authority_availability SET live=0')
with d.connect() as db:
 print(json.dumps({'revision':db.execute('SELECT MAX(seq) FROM events').fetchone()[0],
  'state':db.execute('SELECT state FROM devices WHERE id=?',(v['b'],)).fetchone()[0],
  'order':[dict(r) for r in db.execute('SELECT * FROM protection_order ORDER BY position')]}))
"""


def rehearse(folder):
    folder.mkdir()
    with ExitStack() as cleanup:
        sample=dr["Rehearsal"](folder,"extension",cleanup)
        config=json.loads(sample.compose_file.read_bytes())
        fresh="inflight-independent-authority"
        config["volumes"]={fresh:{}}
        def volume(read_only):
            return {"type":"volume","source":fresh,"target":"/freshness","read_only":read_only}
        services=config["services"]
        services["verifier"]["volumes"].append(volume(True))
        services["authority"]={"image":dr["IMAGE"],"pull_policy":"never","network_mode":"none","read_only":True,
            "command":[dr["PY"],"-B","-c","import time;time.sleep(600)"],
            "volumes":[volume(False),dr["mount"](ROOT/"core/enrollment/device-admin","/directory")]}
        sample.compose_file.write_bytes(dr["wire"](config))
        sample.seed()
        device=sample.evidence["registeredDevice"]
        args={"a":secrets.token_urlsafe(32),"b":device,"c":secrets.token_urlsafe(32)}
        sample.compose("up","-d","authority")
        def authority(op):
            return json.loads(sample.compose("exec","-T","authority",dr["PY"],"-Bc",SCRIPT,body={**args,"op":op}))
        initial=authority("seed")
        cfg=sample.identity/"scope.json"
        cfg.write_bytes(dr["wire"]({**json.loads(cfg.read_bytes()),"directoryDevice":device}))
        recognized={"source":sample.scope["source"],"vault":sample.scope["vault"],"key":sample.spki,
                    "status":"active","revision":initial["revision"],"validUntil":int(time.time()*1000)+600000}
        policy=sample.policy/"current.json"
        def publish(row):
            temp=sample.policy/"update.tmp";temp.write_bytes(dr["wire"](row));temp.replace(policy)
        publish(recognized)
        sample.isolate()
        target={"item":sample.scope["item"],"version":3,"seq":3}
        with dr["Browser"](dr["events"].CHROME,sample.profile,sample.client) as browser:
            browser.visit(sample.client_origin+"/restore.html")
            good=browser.open_version(sample.export,target,sample.master,sample.answers[2])
            change=authority("revoke")
            assert change["revision"]>initial["revision"] and change["state"]=="revoked"
            old=browser.open_version(sample.export,target,sample.master)
            assert old["status"]=="拒絕：stale-authorization" and recognized["validUntil"]>time.time()*1000
            publish({**recognized,"status":"revoked","revision":change["revision"]})
            revoked=browser.open_version(sample.export,target,sample.master)
            assert revoked["status"]=="拒絕：device-revoked"
            event=next(r for r in change["order"] if r["kind"]=="revoked")
            authority("offline")
            unknown=browser.open_version(sample.export,target,sample.master)
            assert unknown["status"]=="拒絕：authorization-unknown"
        assert not sample.source.command("ps","-a","-q") and sample.source_hash()==sample.before_hash
        return {"project":sample.project,"sourceProject":sample.source.project,"device":device,"target":target,
            "archiveBaseline":sample.baseline,"archiveVersionDigests":sample.evidence["signedManifests"],
            "snapshotRevision":initial["revision"],"snapshotExpiresUnixMs":recognized["validUntil"],
            "r":event,"currentRevision":change["revision"],"validRead":good,"staleRead":old,
            "revokedRead":revoked,"unknownRead":unknown,"isolation":sample.evidence["isolation"]}
