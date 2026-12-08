"""Verify the integration ledger, independently of the Rancher project that produced it."""
import argparse
import base64
import csv
import hashlib
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()


def check_inputs(e):
    expected=e["inputs"]
    reports=ROOT/"docs/reports"
    kit=reports/"sp06-int1/sp06-int1-local.zip"
    assert sha(kit.read_bytes())==expected["kitSha256"]==json.loads((kit.parent/"witness.json").read_bytes())["archiveSha256"]
    for name,checksum in expected["reportSha256"].items():
        assert sha((reports/("sp06-"+name)/"README.md").read_bytes())==checksum
    for name,checksum in expected["sourceSha256LF"].items():
        assert sha((ROOT/name).read_bytes().replace(b"\r\n",b"\n"))==checksum


def check_files(e, rows):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    run=ROOT/".trial/sp06-int2"/e["run"]
    assert run.resolve().parent==(ROOT/".trial/sp06-int2").resolve()
    # Verify retained evidence against signed raw manifests and ciphertext on disk.
    for folder,summary,subset in [(run/"manual-offline-copy",e["manual"]["baseline"],e["manual"]["independentVersionReads"]),
                                  (run/"exports/scheduled-final",e["schedule"]["policy"]["digest"],rows)]:
        pub=(folder/"signer.pub").read_bytes()
        assert sha(pub)==e["manual"]["signer"]==e["initial"]["backup"]["signerSha256"]
        signer=Ed25519PublicKey.from_public_bytes(pub)
        def verified(path):
            envelope=json.loads(path.read_bytes())
            raw=canonical(envelope["manifest"])
            signer.verify(base64.b64decode(envelope["signature"],validate=True),raw)
            assert sha(raw)==envelope["sha256"]
            return envelope
        base=verified(folder/"baselines"/f"{len(subset)}.json")
        assert base["sha256"]==summary and base["manifest"]["versions"]==[r["manifest"] for r in subset]
        for row in subset:
            manifest=verified(folder/"versions"/f"{row['seq']}.json")
            m=manifest["manifest"]
            assert (m["source"],m["vault"])==(e["scope"]["source"],e["scope"]["vault"])
            assert (m["operation"],m["item"],m["version"],manifest["sha256"])==(row["operation"],row["item"],row["version"],row["manifest"])
            for ref in m["objects"]:
                blob=(folder/"objects"/ref["sha256"]).read_bytes()
                assert len(blob)==ref["size"] and sha(blob)==ref["sha256"]
    assert sha((run/"encrypted-only/vault.kgx").read_bytes())==e["export"]["sha256"]
    for name,target in e["csv"].items():
        f=run/"owner-selected"/(name+".csv")
        assert sha(f.read_bytes())==target["sha256"]
        with f.open(encoding="utf8",newline="") as stream:
            assert len(list(csv.DictReader(stream,strict=True)))==target["rows"]


def check(e):
    rows=e["scheduledVersionReads"]
    aliases=e["online"]["aliases"]
    ids=set(aliases.values())
    assert e["online"]["deviceA"]!=e["online"]["deviceB"] and len(ids)==len(aliases)
    assert e["sourceVolume"]!=e["archiveVolume"] and set(e["initial"]["firstRead"]["fieldHashes"])=={"title","username","password","site"}
    assert [r["seq"] for r in rows]==list(range(1,len(rows)+1))
    assert len({r["operation"] for r in rows})==len(rows)
    for r in rows:
        assert r["expectedRecordSha256"]==r["actualRecordSha256"]
        assert r["authority"]==["restore-challenge","allowed","read-complete"]
        if "file" in r:
            assert r["file"]["expected"]==r["file"]["actual"]
    manual=e["manual"]
    assert manual["cut"]==len(manual["independentVersionReads"]) and manual["independentVersionReads"]==rows[:manual["cut"]]
    assert e["schedule"]["cutAbsentBefore"] and e["schedule"]["policy"]["cut"]==len(rows)
    for isolation in (e["initial"]["isolation"],e["schedule"]["isolation"]):
        assert isolation["sourceVolumeMounts"]==isolation["runningSourceContainers"]==0
    per_id={}
    for r in rows:
        assert r["version"]==per_id.get(r["item"],{}).get("version",0)+1
        per_id[r["item"]]=r
    assert set(per_id)==ids and all(r["state"]=="deleted" for r in per_id.values())
    race=e["race"]["writes"]
    assert sorted(w["status"] for w in race.values())==[200,409]
    assert all((w["operation"] in {r["operation"] for r in rows})==(w["status"]==200) for w in race.values())
    purge=e["purge"]
    assert len(purge["refusals"])==2 and all(v["processed"]==0 and v["http"]==409 for v in purge["refusals"])
    assert 0<purge["partial"]["processed"]<purge["done"]["processed"]==len(purge["done"]["steps"])
    assert not purge["done"]["pending"] and purge["containerBefore"]!=purge["containerAfter"]
    assert set(purge["remainingIds"])==ids-{aliases["document"]}
    retired=e["retirement"]
    assert set(retired["dailyAfter"])==ids and set(retired["dailyAfter"].values())=={410}
    assert retired["managedDirectoryGone"] and not retired["originalBackupReceipt"]["available"] and not retired["remaining"]
    assert retired["incrementalPolicy"]["physicalExpiry"] is None
    offline=e["export"]["offlineAfterRetirement"]
    assert sha(canonical(offline["records"]))==offline["expectedCleartextLedgerSha256"] and offline["network"]=="none"
    assert {r["id"] for r in offline["records"]}==ids and (offline["source"],offline["vault"])==(e["scope"]["source"],e["scope"]["vault"])
    assert len(offline["denied"])==3 and all(r["targetReadback"] is None for r in e["csv"].values())
    for name,count in [("1password",4),("apple-passwords",2)]:
        result=e["csv"][name]
        assert result["rows"]==count and result["cancelledFilesAdded"]==0 and result["readableAfterRetirement"]
        assert sum(len(r["mapped"]) for r in result["mapping"])==result["mappedFields"]
        assert sum(bool(r["csvRecord"]) for r in result["mapping"])==count and len(result["mapping"])==len(ids)
    assert e["testContainersRemaining"]==e["testVolumesRemaining"]==0
    assert e["verdicts"]=={"AC01":"pass","AC02":"pass","AC03":"partial-target-imports-pending"}
    return rows


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--owner-files",action="store_true")
    args=cli.parse_args()
    if not __debug__:
        raise ValueError("enable assertions for verification")
    record=json.loads((HERE/"acceptance.json").read_bytes())
    check_inputs(record)
    rows=check(record)
    if args.owner_files:
        check_files(record,rows)
    print(record["run"],len(rows),"versions verified",record["verdicts"])
