"""Local Rancher role commands. All payloads are synthetic. No key material is logged."""
import base64
import json
import sys
import time
from pathlib import Path

from api import BASELINE, checked, request, scope, sha, wire
from history import compare, inspect_cut, make_publisher, publish, trusted_checkpoint
from reader import export
from store import Refused, immutable

NOW = time.monotonic_ns
BOOT = Path("/proc/sys/kernel/random/boot_id")
PUBLIC, PRIVATE, DEVICE = Path("/reference"), Path("/private"), Path("/device")


def command(action, data):
    if action == "time":
        return {"ns":NOW(),"boot":BOOT.read_text().strip()}
    if action == "publisher-init":
        return make_publisher(PRIVATE)
    if action == "publish-version":
        for digest, text in data["objects"].items():
            raw = base64.b64decode(text, validate=True)
            assert sha(raw) == digest
            checked("PUT","/objects/"+digest,raw)
        manifest = data["manifest"]
        receipt = json.loads(checked("PUT","/versions/"+str(manifest["seq"]),wire(manifest)))
        assert receipt["sha256"] == sha(wire(manifest))
        if data["cut"] is not None:
            cut = data["cut"]
            base = {"schema":BASELINE, **scope(),"cut":cut,"versions":data["previousReceipts"]+[receipt["sha256"]]}
            checked("PUT","/baselines/"+str(cut),wire(base))
        return receipt["sha256"]
    if action == "missing-baseline":
        start = NOW()
        status, _ = request("GET","/baselines/"+str(data["cut"]))
        assert status == 404
        return {"start":start,"end":NOW(),"boot":BOOT.read_text().strip()}
    if action == "capture":
        start = NOW()
        folder = Path("/tmp") / data["alias"]
        inventory = export(folder)
        signer = (Path("/role") / "trust.pub").read_bytes().hex()
        state = inspect_cut(folder,data["cut"],scope(),signer)
        assert inventory["baselines"][str(data["cut"])]["sha256"] == state["baseline"]
        return {"state":state,"signer":signer,"start":start,"end":NOW(),"boot":BOOT.read_text().strip()}
    if action == "export-files":
        folder = Path("/tmp") / data["alias"]
        return {p.relative_to(folder).as_posix():base64.b64encode(p.read_bytes()).decode()
                for p in folder.rglob("*") if p.is_file()}
    if action == "record-device":
        immutable(DEVICE / data["label"],wire(data["state"]))
        return {"timeNs":NOW()}
    if action == "exercise-publication":
        # Pause at the same filesystem link used by SP04-05, after the entire temp file was fsynced.
        from unittest.mock import patch
        path = PUBLIC / "atomic-probe"
        observations = {}
        def interrupted(temporary, final):
            assert Path(final) == path
            observations["completeTempBytes"] = Path(temporary).stat().st_size
            observations["finalVisibleBeforeLink"] = path.exists()
            raise InterruptedError("test interruption before publish")
        with patch("os.link", side_effect=interrupted):
            try:
                publish(PUBLIC,PRIVATE,path.name,data["state"])
            except InterruptedError:
                pass
            else:
                raise AssertionError("injected interruption not observed")
        observations["finalVisibleAfterInterruption"] = path.exists()
        assert not path.exists() and not observations["finalVisibleBeforeLink"]
        publish(PUBLIC,PRIVATE,path.name,data["state"])
        first = path.read_bytes()
        publish(PUBLIC,PRIVATE,path.name,data["state"])
        assert path.read_bytes() == first
        try:
            publish(PUBLIC,PRIVATE,path.name,{**data["state"],"vault":"conflicting-scope"})
        except Refused as e:
            assert e.status == 409
            observations["conflictStatus"] = e.status
        else:
            raise AssertionError("conflicting checkpoint overwrote published state")
        assert path.read_bytes() == first and len(first)==observations["completeTempBytes"]
        return {**observations,"sameContentReplay":True,"previousBytesPreserved":True,"publishedSha256":sha(first)}
    if action == "checkpoint":
        start = NOW()
        publish(PUBLIC,PRIVATE,data["label"],data["state"])
        return {"start":start,"end":NOW()}
    if action == "missing-checkpoint":
        time.sleep(max(0,(data["notBefore"]-NOW())/1e9))
        start = NOW()
        assert not (PUBLIC / data["label"]).exists()
        gate = compare(data["offered"],None,explicit_history=True,authorized=True,checkpoint_required=True)
        assert not gate["readOnlyDelivery"] and not gate["formatMaterialsComplete"]
        return {"start":start,"end":NOW(),"boot":BOOT.read_text().strip(),"requiredFormatGate":gate}
    if action == "checkpoint-visible":
        start = NOW()
        state, status = trusted_checkpoint(PUBLIC/data["label"],data["pinned"],data["scope"])
        assert status == "verified"
        return {"start":start,"end":NOW(),"state":state,"boot":BOOT.read_text().strip()}
    if action == "compare":
        folder = Path("/portable") / data["selected"]
        offered = inspect_cut(folder,data["cut"],scope(),data["signer"])
        if data["candidate"] == "A":
            path = DEVICE / data["reference"]
            reference = json.loads(path.read_bytes()) if path.is_file() else None
            status = "retained-device-state" if reference else "missing"
        else:
            reference, status = trusted_checkpoint(PUBLIC/data["reference"],data["pinned"],offered)
        return {"candidate":data["candidate"],"selection":data["selected"],"reference":data["reference"],
                "referenceValidation":status,**compare(offered,reference,
                explicit_history=data["explicit"],authorized=data["authorized"],
                checkpoint_required=data.get("required",False))}
    if action == "volume-hashes":
        return {p.relative_to("/audit").as_posix():sha(p.read_bytes())
                for p in Path("/audit").rglob("*") if p.is_file()}
    raise ValueError("unknown role command")


if __name__ == "__main__":
    print(json.dumps(command(sys.argv[1],json.load(sys.stdin)),ensure_ascii=False))
