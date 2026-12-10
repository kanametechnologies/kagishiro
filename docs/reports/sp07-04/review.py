"""Review the redacted evidence and match the approval, devices and original SP06 receipt."""
import argparse
import hashlib
import json
from pathlib import Path


def review(path):
    e=json.loads(path.read_bytes())
    a,b,c=(e[k] for k in ("AC01","AC02","AC03"))
    assert e["story"]=="SP07-04" and "Rancher Desktop" in e["engine"] and "Chrome/" in e["browser"]
    assert e["remainingTestProjects"]==0 and e["deployments"]["a"]["vault"]!=e["deployments"]["b"]["vault"]
    assert not a["before"]["vaults"] and not a["interruptedBeforeCommit"]["database"]["vaults"]
    assert set(a["publicRejected"].values())=={403} and len(a["publicRejected"])==3
    assert set(a["installerRejected"])=={"wrong-owner","wrong-fingerprint"}
    assert a["ledger"]["counts"]==[1,1,1,1] and a["replay"]["error"]=="/first/start 403"
    first=a["candidate"]["signing"]
    assert a["committed"]["device"]==first==c["firstReopen"]["device"] and not a["candidate"]["signExtractable"]
    link,=a["ledger"]["linked"]
    assert (link["publicKeyJkt"],link["request"],link["state"])==(first,a["committed"]["request"],"consumed")
    assert a["after"]["devices"]==[[first,"active"]] and a["before"]["source"]==a["after"]["source"]
    for case in ("wrongPassword","only-email","only-sms","awaitingApproval","wrongFingerprint"):
        assert b[case]["open"]=="/session/open 403" and b[case]["read"].endswith(" 403") and b[case]["contentItems"]==0
    assert b["wrongFingerprint"]["backendDecision"]==403
    original=b["originalSP06"]
    owner=original["fingerprint"]
    new=b["candidate"]["signing"]
    recipient=b["candidate"]["recipient"]
    assert not b["candidate"]["profileExists"] and not b["candidate"]["signExtractable"] and not b["candidate"]["receiveExtractable"]
    assert len({owner,new,recipient})==3
    grant=b["approval"]["binding"]
    assert (grant["signing"],grant["recipient"],grant["vault"])==(new,recipient,e["deployments"]["b"]["vault"])
    assert b["approval"]["state"]=="approved" and b["claim"]["state"]=="completed"
    assert b["after"]["events"]==[[b["claim"]["event"],owner,new]]
    assert b["after"]["paired"]==[[new,recipient,grant["request"]]]
    old=original["database"]
    assert b["beforeApproval"]==old and len(old["devices"])==1 and not old["paired"]
    assert sorted(b["after"]["devices"])==sorted([[owner,"active"],[new,"active"]])
    for k in ("vaults","source","versions"): assert old[k]==b["after"][k]
    receipt=original["receipt"]
    assert old["versions"]==[[receipt["id"],1,receipt["operationId"]]]
    assert c["readAfterNewLogin"]==b["read"]=={"device":new,"fieldsSha256":original["fieldsSha256"],
            **{k:receipt[k] for k in ("id","version","ciphertextSha256")}}
    assert c["originalB"]["signing"]==new and c["originalB"]["recipient"]==recipient
    assert c["originalB"]["profileExists"] and "error" in c["wrongMasterAfterRestart"]
    assert not c["cleanProfile"]["profileExists"] and c["cleanProfile"]["signing"]!=new
    assert c["sameBuildUnregistered"]["open"]=="/session/open 403" and c["sameBuildUnregistered"]["contentItems"]==0
    assert c["finalDatabase"]==b["after"]
    root=Path(__file__).resolve().parents[3]
    for name,expected in e["sourceSha256LF"].items():
        src=(root/name).resolve()
        assert src.is_relative_to(root)
        assert hashlib.sha256(src.read_bytes().replace(b"\r\n",b"\n")).hexdigest()==expected,name
    print(e["run"],"AC01/02/03 passed;",e["browser"],"1 original version; 5 refused pairing conditions")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("evidence",type=Path,nargs="+")
    args=p.parse_args()
    if not __debug__: p.error("enable assertions")
    for path in args.evidence: review(path)
