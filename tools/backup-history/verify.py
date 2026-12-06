"""Run the SP04-11 history comparison on a fresh Rancher project using the SP04-06 web client."""
import argparse
import base64
import importlib.util
import json
import secrets
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path
from urllib.request import urlopen

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RECOVERY = ROOT / "tools/backup-restore"
sys.path.insert(0,str(RECOVERY))
spec = importlib.util.spec_from_file_location("history_restore_fixture",RECOVERY/"verify.py")
dr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dr)
from browser import Browser, until

wire, sha, b64 = dr.wire, dr.sha, dr.b64
CUTS = {3:"S0",5:"S1",6:"L"}
KEYS = ("title","username","password","site")


def expected_versions():
    entries = []
    for seq,(item,version) in enumerate([("P1",1),("P2",1),("P3",1),("P1",2),("P2",2),("P3",2)],1):
        deleted = seq == 5
        fields = ({k:secrets.token_urlsafe(12) for k in KEYS} if not deleted else
                  {"title":"D06 synthetic tombstone","username":"","password":"","site":""})
        objects = []
        if item == "P1" or deleted:
            name = "d06-fixture-tombstone" if deleted else "fixture-file"
            blob = wire({"item":item,"version":version,"deleted":True}) if deleted else secrets.token_bytes(157*version)
            objects.append({"name":name,"plain":b64(blob)})
        entries.append({"item":item,"version":version,"fields":fields,"attachments":objects})
    return entries


def answers(entry):
    return {"fields":entry["fields"], "attachments":[{"name":ref["name"],"length":len(base64.b64decode(ref["plain"])),
            "sha256":sha(base64.b64decode(ref["plain"]))} for ref in entry["attachments"]]}


def redacted(answer):
    return {"fields":{k:sha(v.encode()) for k,v in answer["fields"].items()},"attachments":answer["attachments"]}


class Trial(dr.Rehearsal):
    def __init__(self, root, stack):
        super().__init__(root,"web",stack)
        self.client = self.static
        self.client_origin = self.web_origin
        self.snapshots = self.work / "snapshots"
        self.snapshots.mkdir()
        overlay = json.loads(self.compose_file.read_bytes())
        overlay["volumes"] = {"checkpoints":{},"publisher-private":{},"devices":{}}
        role_mounts = {"publisher":["checkpoints:/reference","publisher-private:/private"],
                       "device":["devices:/device"],"compare":["checkpoints:/reference:ro","devices:/device:ro",
                       dr.mount(self.snapshots,"/portable"),dr.mount(ROOT/"tools/backup-timing","/timing")],
                       "audit":["archive:/audit:ro"]}
        for role,mounts in role_mounts.items():
            overlay["services"][role] = {"image":dr.IMAGE,"pull_policy":"never","network_mode":"none","read_only":True,
                "cap_drop":["ALL"],"security_opt":["no-new-privileges:true"],
                "command":[dr.PY,"-Bc","import signal;signal.pause()"],
                "environment":{"SOURCE_ID":"${SOURCE_ID}","VAULT_ID":"${VAULT_ID}","CRYPTOGRAPHY_OPENSSL_NO_LEGACY":"1"},
                "volumes":[dr.mount(dr.DEST,"/opt/backup"),dr.mount(HERE,"/history"),*mounts]}
        for role in ("source","reader"):
            overlay["services"][role] = {"volumes":[dr.mount(HERE,"/history")]}
        self.compose_file.write_bytes(wire(overlay))
        self.states, self.ledger = {}, []

    def probe(self,role,action,**payload):
        output = self.compose("exec","-T","-e","PYTHONPATH=/opt/backup:/history",role,
                              dr.PY,"-B","/history/probe.py",action,body=payload)
        return json.loads(output)

    def prepare(self):
        self.source.start()
        source = self.source.sql("SELECT source_id FROM item_backup_cut")[0][0]
        dr.package.install(self.static,{"format":"web","authority":self.authority})
        self.compose("up","-d","pages")
        until(lambda:urlopen(self.web_origin+"/restore.html",timeout=3).status==200,"local restore page")
        self.versions = expected_versions()
        self.oracle = [redacted(answers(r)) for r in self.versions]
        self.evidence = {"oracleBeforeFirstWrite":self.oracle,"oracleDigest":sha(wire(self.oracle)),
                         "expectedAtUtc":dr.events.utc(),"project":self.project,"sourceProject":self.source.project}
        with Browser(dr.events.CHROME,self.profile) as browser:
            browser.visit(self.web_origin+"/restore.html")
            call = "("+ (HERE/"seed.js").read_text(encoding="utf-8") +")"
            sealed = browser.js(call+"("+json.dumps({"master":self.master,"source":source,"versions":self.versions})+")")
            header = sealed["header"]
            self.scope = {"source":source,"vault":header["vault"]}
            self.env.update(SOURCE_ID=source,VAULT_ID=header["vault"])
            self.spki = header["publicKey"]
            origin = {"Origin":self.source.origin}
            assert self.source.http("POST","/api/vault",header,origin)[0] == 200
            status, challenge = self.source.http("POST","/api/challenge",{},origin)
            assert status == 200
            signature = browser.js("signHistoryChallenge("+json.dumps(challenge["challenge"])+")")
            status, login = self.source.http("POST","/api/login",{**challenge,"signature":signature},origin)
            assert status == 200
        self.compose("up","-d","--wait","source","reader","destination","publisher","device","compare","audit")
        self.pinned = self.probe("publisher","publisher-init")
        headers = {**origin,"Authorization":"Bearer "+login["session"]}
        digests, heads = [], {}
        for seq,row in enumerate(sealed["rows"],1):
            item,version = row["item"],row["version"]
            op = secrets.token_hex(12)
            body = {"expectedVersion":version-1 or None,"operationId":op,"ciphertext":row["ciphertext"]}
            lo = self.probe("reader","time")
            status, receipt = self.source.http("PUT","/api/items/"+item,body,headers)
            hi = self.probe("reader","time")
            assert status == 200 and (receipt["id"],receipt["version"],receipt["operationId"]) == (item,version,op)
            rows = self.source.sql("SELECT item_id,version,operation_id,hex(ciphertext) FROM item_versions ORDER BY rowid")
            assert len(rows) == seq and rows[-1][:3] == [item,version,op]
            raw = bytes.fromhex(rows[-1][3])
            assert sha(raw) == receipt["ciphertextSha256"]
            # Use the bytes committed in the source, including its native password-wrapped header.
            keywrap = self.source.sql("SELECT header FROM vaults")[0][0].encode()
            bodies = [("item",item,version,raw),("keywrap","owner-slot",1,keywrap)]
            bodies += [("attachment",a["name"],version,base64.b64decode(a["blob"])) for a in row["attachments"]]
            refs = [{"kind":kind,"name":name,"revision":rev,"size":len(data),"sha256":sha(data)} for kind,name,rev,data in bodies]
            m = {"schema":"kagishiro-backup-version-v1",**self.scope,"seq":seq,"item":item,"version":version,
                 "operation":op,"previous":heads.get(item),"objects":refs}
            if seq==6:
                self.before_data = self.probe("reader","missing-baseline",cut=6)
            digest = self.probe("source","publish-version",manifest=m,objects={sha(b):b64(b) for _,_,_,b in bodies},
                                cut=seq if seq in (1,3,5,6) else None,previousReceipts=digests)
            assert digest == sha(wire(m))
            digests.append(digest)
            heads[item] = digest
            self.ledger.append({"manifest":m,"receipt":digest,"t0":[lo["ns"],hi["ns"]],"boot":hi["boot"]})
            assert lo["boot"] == hi["boot"]
            if seq in CUTS:
                self.capture(CUTS[seq],seq)
        assert self.source.http("POST","/api/logout",{},headers)[0] == 200
        self.evidence.update(scope=self.scope,sourceLedger=self.ledger,captures=self.states,
                             checkpointPublic=self.pinned)
        self.configure_reader()

    def capture(self, alias, cut):
        state = self.probe("reader","capture",alias=alias,cut=cut)
        self.states[alias] = state
        if alias in ("S0","S1"):
            state["deviceSaved"] = self.probe("device","record-device",label=alias,state=state["state"])
        if alias == "L":
            self.missing_cp = self.probe("compare","missing-checkpoint",label=alias,
                                         notBefore=self.ledger[-1]["t0"][1]+5_300_000_000,offered=state["state"])
        state["checkpointWrite"] = self.probe("publisher","checkpoint",label=alias,state=state["state"])
        state["checkpointRead"] = self.probe("compare","checkpoint-visible",label=alias,pinned=self.pinned,
                                            scope=state["state"])
        assert state["checkpointRead"]["state"] == state["state"]

    def configure_reader(self):
        state = self.states["S0"]
        atomic = self.probe("publisher","exercise-publication",state=state["state"])
        independent = self.probe("compare","checkpoint-visible",label="atomic-probe",pinned=self.pinned,scope=state["state"])
        assert independent["state"] == state["state"]
        self.evidence["atomicCheckpointPublication"]={**atomic,"independentVerifiedThrough":independent["state"]["cut"]}
        self.baseline = state["state"]["baseline"]
        foreign = {**self.states["L"]["state"],"vault":"unrelated-"+secrets.token_hex(12)}
        self.probe("publisher","checkpoint",label="foreign",state=foreign)
        signer = ed25519.Ed25519PrivateKey.generate()
        (self.identity/"signer").write_bytes(signer.private_bytes(ser.Encoding.Raw,ser.PrivateFormat.Raw,ser.NoEncryption()))
        public = signer.public_key().public_bytes(ser.Encoding.Raw,ser.PublicFormat.Raw)
        dr.package.install(self.static,{"format":"web","authority":self.authority,**self.scope,
            "archivePublic":b64(bytes.fromhex(state["signer"])),"verifierPublic":b64(public),
            "ownerSpki":self.spki,"cut":3,"baseline":self.baseline})
        (self.identity/"scope.json").write_bytes(wire({**self.scope,"ownerSpki":self.spki,"origin":self.client_origin}))
        self.set_status("active")
        self.evidence["archiveSigner"]=state["signer"]
        self.evidence["authorizationSignerSha256"]=sha(public)

    def read_restore(self):
        self.isolate()
        # isolate() switches off both sources and starts the SP04-06 authority.
        dest_before = self.probe("audit","volume-hashes")
        for alias in self.states:
            folder = self.snapshots/alias
            folder.mkdir()
            for name,blob in self.probe("reader","export-files",alias=alias).items():
                target = (folder/name).resolve()
                assert target.is_relative_to(folder) and not target.exists()
                target.parent.mkdir(exist_ok=True,parents=True)
                target.write_bytes(base64.b64decode(blob,validate=True))
        results = {}
        gated = {}
        with Browser(dr.events.CHROME,self.profile) as browser:
            browser.visit(self.web_origin+"/restore.html")
            for alias,capture in self.states.items():
                # Previewing the selected historical cut never opens a field. An explicit choice
                # must pass this candidate and the browser's independent current authorization.
                candidate, reference, mandatory = ("A","S1",False) if alias=="S0" else ("B",alias,alias=="L")
                def authorize_view(explicit, key=reference):
                    return self.select(candidate,key,alias,explicit,True,mandatory)
                preview = authorize_view(False)
                assert not preview["readOnlyDelivery"]
                assert browser.js("document.getElementById('details').hidden")
                if mandatory:
                    for key in ("absent","S1"):
                        unavailable = authorize_view(True,key)
                        assert not unavailable["readOnlyDelivery"] and not unavailable["formatMaterialsComplete"]
                        assert browser.js("document.getElementById('details').hidden")
                chosen = authorize_view(True)
                assert chosen["readOnlyDelivery"]
                gated[alias]={"preview":preview,"explicitChoice":chosen}
                latest = {r["item"]:r for r in capture["state"]["entries"]}
                views = {}
                for item,head in latest.items():
                    seq = head["seq"]
                    target = {"item":item,"seq":seq,"version":head["version"]}
                    view = browser.open_version(self.snapshots/alias,target,self.master,answers(self.versions[seq-1]))
                    assert view["fieldHashes"] == self.oracle[seq-1]["fields"]
                    views[item] = {**view,"deleted":head["deleted"],"manifest":head["receipt"]}
                results[alias] = views
            self.set_status("revoked")
            denied = browser.open_version(self.snapshots/"S0",{"item":"P2","version":1,"seq":2},self.master)
            assert denied["status"].endswith("device-revoked") and denied["fieldsDelivered"]==0 and not denied["attachments"]
            self.set_status("active")
        self.evidence["readOnlyRestores"]=results
        self.evidence["beforeOpeningViews"]=gated
        self.evidence["revokedS0Read"]=denied
        self.compare_cases()
        source_after = self.source_hash()
        dest_after = self.probe("audit","volume-hashes")
        assert self.before_hash == source_after and dest_before == dest_after
        self.evidence["isolation"].update(sourceVolumeFilesAfter=source_after,
                        destinationFilesBefore=dest_before,destinationFilesAfter=dest_after)

    def select(self,candidate,reference,selected,choice,authorized,required=False):
        capture = self.states[selected]
        return self.probe("compare","compare",candidate=candidate,reference=reference,selected=selected,
                          cut=capture["state"]["cut"],signer=capture["signer"],pinned=self.pinned,
                          explicit=choice,authorized=authorized,required=required)

    def compare_cases(self):
        rows = []
        denied = self.evidence["revokedS0Read"]
        for candidate, reference, selected, choice, allow in [
            ("A","S1","S0",False,True),("A","S0","S0",False,True),("A","absent","S0",False,True),
            ("A","S1","S0",True,True),("A","absent","S0",True,True),("A","S1","S0",True,False),
            ("B","S1","S0",True,True),("B","S1","S1",True,True),("B","S1","L",True,True),
            ("B","L","S0",True,True),("B","L","L",True,True),("B","S0","L",True,True),
            ("B","absent","L",True,True),("B","foreign","L",True,True),("B","L","S0",True,False)]:
            views = self.evidence["readOnlyRestores"][selected]
            auth = all(v["visible"] and v["status"].startswith("已唯讀") for v in views.values()) if allow else denied["visible"]
            assert auth == allow
            capture = self.states[selected]
            row = self.select(candidate,reference,selected,choice,auth)
            bound = {"S0":3,"S1":5,"L":6}.get(reference)
            assert row["referenceCut"] == bound and row["contentIntegrity"]=="complete" and not row["currentClaim"]
            assert row["readOnlyDelivery"] == (allow and choice)
            if bound is None or bound <= row["selectedCut"]:
                assert row["message"]=="無法確認最新" and not row["knownOmittedChanges"]
            else:
                assert row["message"]=="拒絕將已知舊版當作目前版本"
                expected = [("P1",2,False),("P2",2,True)] + ([("P3",2,False)] if bound==6 else [])
                assert [(c["item"],c["version"],c["deleted"]) for c in row["knownOmittedChanges"]]==expected
            assert row["knownTombstones"] == (["P2"] if (bound or 0)>=5 else [])
            row["authorizationEvidence"] = f"readOnlyRestores/{selected}" if auth else "revokedS0Read"
            row["backupVerifiedByNs"] = capture["end"]
            row["checkpointVerifiedByNs"] = self.states[reference]["checkpointRead"]["end"] if candidate=="B" and bound else None
            row["contentEvidence"] = "readOnlyRestores/"+selected
            rows.append(row)
        self.evidence["comparison"] = rows

    def timing(self):
        last = self.ledger[-1]
        m = last["manifest"]
        key = [m["source"],m["vault"],m["item"],m["version"],m["operation"]]
        boot = last["boot"]
        clock = "linux-monotonic-"+boot
        record = self.states["L"]
        cp = record["checkpointRead"]
        assert all(x["boot"]==boot for x in (self.before_data,record,self.missing_cp,cp))
        view = self.evidence["readOnlyRestores"]["L"]["P3"]
        content = sha(wire({"fields":view["fieldHashes"],"attachments":view["attachments"]}))
        assert content == sha(wire(self.oracle[-1]))
        baseline = "baseline-"+record["state"]["baseline"]
        # This comparison declares the complete L inventory as its restore format. Include the
        # original S0 trust anchor, every intervening manifest, every ciphertext and every wrap.
        materials = [baseline,"baseline-"+self.baseline]
        for entry in self.ledger:
            materials.append("version-"+entry["receipt"])
            materials.extend(r["kind"]+"-"+r["sha256"] for r in entry["manifest"]["objects"])
        materials = list(dict.fromkeys(materials))
        def observed(name, lo, hi):
            return {"clock":clock,"id":name,"loNs":lo,"hiNs":hi}
        seen_commit = {**observed("original-web-commit",*last["t0"]),"basis":"commit-bracket"}
        target = self.project+"/destination"
        cases = {}
        for needs_witness in (False,True):
            role = "required" if needs_witness else "history-only"
            must_have = materials + (["checkpoint-"+record["state"]["baseline"]] if needs_witness else [])
            absent = self.missing_cp if needs_witness else self.before_data
            complete = cp if needs_witness else record
            body = {"schema":"kagishiro/backup-timing/1","referenceClock":clock,"runId":self.project+"-"+role,
                "target":target,"clocks":{clock:{"referenceClock":clock,"calibrationId":boot,"sampleIntervalNs":1,
                "referenceMinusLocalNs":0,"maxErrorNs":1}},
                "durableLedger":[{"key":key,"group":"fault" if needs_witness else "normal","requiredMaterials":must_have,
                    "durableCommit":seen_commit,"expectedContentSha256":sha(wire(self.oracle[-1]))}],
                "destinationObservations":[{"key":key,"target":target,"independentReader":True,
                    "missing":{"material":must_have[-1] if needs_witness else baseline,
                               "observed":observed("independent-missing-"+role,absent["start"],absent["end"])},
                    "complete":{"manifest":view["manifest"],"materials":must_have,"basis":"last-missing-to-first-complete",
                               "observed":observed("reader-complete-"+role,absent["start"],complete["end"])}}],
                "isolatedRestores":[{"key":key,"actualKey":key,"target":target,"isolated":True,"manifest":view["manifest"],
                    "result":"read","id":"browser-L-P3","isolationId":"disconnected-web-source","elapsedNs":view["restoreNs"],
                    "contentSha256":content}],"attempts":[]}
            if needs_witness:
                assert self.evidence["beforeOpeningViews"]["L"]["explicitChoice"]["readOnlyDelivery"]
            judgement = json.loads(self.compose("exec","-T","compare",dr.PY,"-B","/timing/judge.py","-",body=body))
            verdict = judgement["rows"][0]
            assert verdict["fixedVersionRestored"] and verdict["t1BoundsNs"] is not None
            if needs_witness:
                assert verdict["status"]=="fail" and "confirmed-missing-after-deadline" in verdict["reasons"]
            cases[role] = {"input":body,"result":judgement}
        self.evidence["timing"] = {"missingBeforePublication":self.before_data,"checkpointMissingAfterDeadline":self.missing_cp,
                                   "formats":cases}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    args = parser.parse_args()
    if not __debug__ or args.output.exists():
        raise SystemExit("Enable assertions and select a new evidence filename")
    engine = dr.run("docker","info","--format","{{.OperatingSystem}} {{.ServerVersion}}")
    assert "rancher" in engine.lower()
    assert dr.run("docker","image","inspect","--format","{{.Id}}",dr.IMAGE) == dr.events.IMAGE_ID
    started = dr.events.utc()
    with tempfile.TemporaryDirectory(prefix=".kg-history-",dir=ROOT) as tmp, ExitStack() as stack:
        s = Trial(Path(tmp),stack)
        s.prepare()
        print("Three signed cuts recorded; required checkpoint published after independent missing observation",flush=True)
        s.read_restore()
        s.timing()
        topology = {}
        for role in ("publisher","device","compare","audit"):
            cid = s.compose("ps","-q",role)
            meta = json.loads(dr.run("docker","inspect",cid))[0]
            mounts = [(m["Destination"],m["RW"],m.get("Name","bind")) for m in meta["Mounts"]]
            topology[role]={"network":meta["HostConfig"]["NetworkMode"],"container":cid,"mounts":mounts}
            assert topology[role]["network"]=="none"
            if role in ("compare","audit"):
                assert not any(writable for _,writable,_ in mounts)
        s.evidence["referenceTopology"]=topology
    for proj in (s.project,s.source.project):
        assert not dr.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+proj)
    inputs = [HERE/"verify.py",HERE/"history.py",HERE/"probe.py",HERE/"seed.js",RECOVERY/"verify.py",
              RECOVERY/"browser.py",ROOT/"clients/disaster-restore/archive.js",ROOT/"clients/disaster-restore/restore.js",
              ROOT/"core/infra/local/disaster-reader/verifier.py",dr.DEST/"store.py",dr.DEST/"reader.py",
              ROOT/"tools/backup-timing/judge.py",ROOT/"clients/shared/vault-editor/keys.js",ROOT/"clients/local-web/login.js"]
    report={"story":"SP04-11","engine":engine,"image":dr.events.IMAGE_ID,"startedUtc":started,"finishedUtc":dr.events.utc(),
            **s.evidence,"sourceSha256LF":{p.relative_to(ROOT).as_posix():sha(p.read_bytes().replace(b"\r\n",b"\n"))
            for p in inputs},"projectVolumesAfterCleanup":0,"checks":{"AC01":"pass","AC02":"pass"}}
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open("x",encoding="utf-8") as out:
        json.dump(report,out,indent=2,ensure_ascii=False)
        out.write("\n")
    print("AC01/AC02 passed",flush=True)


if __name__ == "__main__":
    main()
