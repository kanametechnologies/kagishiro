"""Offline verification of SP07-01 receipts; optional comparison against fresh on-host reports."""
import argparse
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parents[2]/"core/infra/local/management-login"


def review(path):
    e=json.loads(path.read_bytes())
    assert e["story"]=="SP07-01" and e["verdicts"]==dict.fromkeys(("AC01","AC02","AC03"),"pass")
    if path.resolve() in {(HERE/name).resolve() for name in ("acceptance.json","independent.json")}:
        with ZipFile(HERE/"accepted-source.zip") as archived:
            hashes={name:hashlib.sha256(archived.read(name)).hexdigest() for name in archived.namelist()}
    else:
        hashes={p.relative_to(SOURCE).as_posix():hashlib.sha256(p.read_bytes().replace(b"\r\n",b"\n")).hexdigest()
                for p in SOURCE.rglob("*") if p.suffix in (".py",".yaml")}
    assert e["sourcesSha256LF"]==hashes
    env=e["environment"]
    assert len({v["project"] for v in env})==len({v["scope"]["vault"] for v in env})==2
    assert all("Rancher Desktop" in v["engine"] and v["gatewayPorts"]["8443/tcp"][0]["HostIp"]=="127.0.0.1" for v in env)
    success=e["positive"]
    listed=success["deviceList"]
    checked=success["challengePublic"]
    assert checked[:5]==["kg-management-login-v1",listed["deployment"],listed["source"],listed["vault"],listed["owner"]]
    assert checked[5]==next(d["id"] for d in listed["devices"] if d["current"])
    assert len(listed["devices"])==2 and checked[6]=="management-login"
    assert checked[7]==success["issuedAt59"]["request"] and success["challengeExpires"]-success["issuedAt59"]["issued"]==1
    assert success["after"]=={k:v+1 for k,v in success["before"].items()}
    cases=e["denials"]
    assert set(cases)=={"challenge-replay-before-claim","repeated-claim","other-page-claim","cookie-without-origin-bound-tab",
                        "authorized-unbound-device","daily-token-only","missing-session-and-proof","legacy-portal-login-only",
                        "missing-identity-mfa","wrong-password-no-proof","other-purpose","foreign-deployment",
                        "mfa-expired-after-confirm-before-claim","different-oidc-session","challenge-at-60","revoked-device"}
    assert all(v["before"]==v["after"] and v["http"]==403 and not v["devicesDelivered"] for v in cases.values())
    boundary=e["challengeBoundary"]
    assert boundary["checked"]==boundary["deadline"]==boundary["issued"]+60
    assert e["logout"]["oldSession"]["http"]==e["expiry"]["at900"]["http"]==e["revocation"]["oldSession"]["http"]==403
    assert e["expiry"]["at899"]==200
    receipts=[success["issuedAt59"],e["logout"]["fresh"],e["expiry"]["receipt"],e["expiry"]["newReceipt"]]
    assert len({r["request"] for r in receipts})==4 and all(r["expires"]-r["issued"]==900 for r in receipts)
    assert e["revocation"]["receipt"]["action"]=="revoke" and e["revocation"]["receipt"]["target"]==checked[5]
    assert e["counts"]=={"sessions":4,"listResponses":2}
    audit=e["scan"]
    for k in ("requests","database","logs","logSessionCredentials"):
        assert audit[k]["matches"]==0 and min(audit[k]["markers"],audit[k]["bytes"],audit[k]["samples"])>0
    assert len(audit["bindings"])==2
    assert all(not v for result in e["remaining"].values() for v in result.values())
    return {"projects":[v["project"] for v in env],"denials":len(cases),"signedIn":e["counts"]["sessions"],
            "maxChallenge":60,"maxSession":900,"secretHits":0,"source":e["sourcesSha256LF"]}


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("files",nargs="*",type=Path)
    args=cli.parse_args()
    if not __debug__:
        raise ValueError("enable assertions for evidence verification")
    runs=[review(p) for p in args.files or [HERE/"acceptance.json"]]
    projects=[name for run in runs for name in run["projects"]]
    assert len(projects)==len(set(projects))
    for run in runs:
        run.pop("source")
        print(json.dumps(run))
