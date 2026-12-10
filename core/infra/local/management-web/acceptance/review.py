"""Check the recorded verdicts, HTTP observations and every archived Chrome screenshot offline."""
import argparse
from hashlib import sha256
import json
from pathlib import Path


def review(path, screens):
    run = json.loads(path.read_text("utf-8"))
    assert run["verdicts"] == {f"AC0{i}":"pass" for i in (1,2,3)}
    assert run["remainingProjectResources"] == 0
    assert run["timing"] == {"challenge":60,"session":900}
    one,two,three = (run[k] for k in ("AC01","AC02","AC03"))
    assert not one["before"]["detail"] and one["visible"]["detail"]
    assert [[r["id"],r["state"]] for r in one["visible"]["rows"]] == one["directory"]
    for case in ("wrongPassword","cancel","expiredChallenge","foreignScreen","directPage"):
        screen = two[case]
        assert not screen["detail"] and not screen["rows"] and not screen["scope"]
    for case in ("foreignClaim","foreignList","directAPI"):
        assert two[case]["http"] == 403 and two[case]["devices"] == 0
    assert three["itemExists"]["matches"] and three["revokeEffects"] == 0
    for case in ("logoutStale","expiredStale","itemWithManagementOnly","revokeWithManagementOnly","revokeConfirmation"):
        assert three[case] == dict(http=403,devices=0,ciphertext=False,receipt=False)
    for case in ("logoutNavigation","expiryNavigation"):
        for screen in three[case].values():
            assert not screen["detail"] and not screen["rows"] and not screen["scope"]
    receipts = run["wire"]["requests"]
    assert all(row["hits"]==0 and row["inBytes"]>0 and row["outBytes"]>0 for row in receipts)
    required = {("/manage/",200),("/manage/devices",303),("/management/claim",200),("/management/claim",403),
                ("/management/confirm",200),("/management/confirm",403),("/management/devices",200),
                ("/management/devices",403),("/management/logout",200),("/apply",403),("/prepare",403)}
    assert required.issubset({(row["path"], row["status"]) for row in receipts})
    assert run["logs"]["masterHits"]==0 and run["logs"]["bytes"]>0
    for shot in run["screens"]:
        assert sha256((screens/shot["file"]).read_bytes()).hexdigest()==shot["sha256"]
    return len(receipts),len(run["screens"])


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("evidence",type=Path)
    cli.add_argument("--screens",type=Path,required=True)
    args=cli.parse_args()
    if not __debug__:cli.error("enable assertions")
    count,shots=review(args.evidence,args.screens)
    print(f"AC01–AC03 verified; {count} HTTP requests and {shots} Chrome screenshots.")
