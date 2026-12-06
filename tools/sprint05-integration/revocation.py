"""Cross a real Owner revocation with the paired browser's existing operations."""
import hashlib
import time
from uuid import uuid4


def run_revocation(ui,p,devices,item,version,fields,expected,manage,restore):
    def rev(step, role="B", **kw):
        return ui("revocation",role,step=step,item=item,**kw)
    def use(kind,label,role="B",**kw):
        return rev("use",role,kind=kind,label=label,**kw)
    def pending():
        req=ui("start","C")["request"]
        for ch in ("sms","email"):
            code=p.inbox(ch,"receive",req)["code"]
            assert ui("confirm","C",request=req,ch=ch,code=code)["verified"]
        assert ui("pending","C",request=req)["state"]=="pending"
        card=ui("details","C",request=req)
        assert card["state"]=="pending" and card["binding"]["request"]==req
        return card
    def hashes(values):
        return {k:hashlib.sha256(v.encode()).hexdigest() for k,v in values.items()}
    def gate(op,kind,label):
        return p.control("flow-"+op,{"operation":label,"kind":kind})
    def assert_denied(result):
        assert result["status"]==403 and result["reason"]=="device-revoked",result
        assert result["issued"]==result["approved"]==result["ciphertextBytes"]==0
        assert result["items"]==[] and result["fields"]=={}

    # A genuine third-device pending intent tests the sponsor operation.
    # C does not receive a key packet or become a registered device.
    first=pending()
    ui("unlock","B",codes=p.admin("codes"))
    positive_approval=use("approve","b-approved-control",binding=first["binding"])
    assert positive_approval["approved"]==1
    contested=pending()
    ui("unlock","B",codes=p.admin("codes"))
    active=use("session","B-active")
    idle=rev("idle-login",codes=p.admin("codes"))
    assert active["device"]==idle["device"]==devices["B"]
    assert all(active[k]!=idle[k] for k in ("session","access","refresh"))
    assert all(active[k]==idle[k] for k in ("owner","vault","deployment"))
    listed=use("list","B-list-positive")
    assert listed["status"]==200 and item in listed["items"]
    old=use("read","B-read-original")
    assert old["status"]==200 and old["version"]==version and old["fields"]==expected
    prewrite=use("write","B-commit-"+uuid4().hex,version=version,fields=fields)
    version+=1
    assert prewrite["status"]==200 and prewrite["version"]==version
    rotated=use("refresh","B-renew-before-R")
    assert rotated["issued"]==1 and rotated["session"]["session"]==active["session"]
    assert rotated["session"]["refresh"]!=active["refresh"]
    before=use("read","B-read-renewed",hold=True)
    assert before["version"]==version and before["fields"]==hashes(fields)
    first_segment=use("segment","B-received-previous-segment",version=version,index=0)
    assert first_segment["status"]==200 and first_segment["ciphertextBytes"]>0
    assert before["ciphertextBytes"]>first_segment["ciphertextBytes"]
    flow=[("approval","approve",{"binding":contested["binding"]}),("write","write",{"version":version,"fields":fields}),
          ("read","read",{}),("segment","segment",{"version":version,"index":1})]
    paused={}
    labels={kind:"inflight-"+kind+"-"+uuid4().hex[:10] for kind,_,_ in flow}
    for kind,_,_ in flow:
        assert gate("arm",kind,labels[kind])["armed"]
    try:
        for kind,route,kw in flow:
            rev("start",kind=route,label=labels[kind],**kw)
        for kind,_,_ in flow:
            deadline=time.monotonic()+15
            while time.monotonic()<deadline:
                held=gate("wait",kind,labels[kind])
                if held["inside"]:
                    paused[kind]=held
                    break
                time.sleep(.05)
            assert paused.get(kind,{}).get("operations")==[labels[kind]],kind
        committed=manage("revoke",devices["B"])
        at=time.time()
        assert at < min(idle["expires"],rotated["session"]["expires"]), "access already expired at revocation"
    finally:
        for kind,_,_ in flow:
            gate("resume",kind,labels[kind])
    crossing={k:rev("get",label=labels[k]) for k,_,_ in flow}
    for result in crossing.values():assert_denied(result)
    blocked=[]
    for quiet in (False,True):
        for kind,kw in (("list",{}),("read",{}),("write",{"version":version,"fields":fields}),
                        ("approve",{"binding":contested["binding"]})):
            r=use(kind,("B-idle-" if quiet else "B-active-")+kind,idle=quiet,**kw)
            assert_denied(r);blocked.append(r)
    when=int(time.time()*1000)+700
    for name,quiet in (("B-active-refresh",False),("B-idle-refresh",True)):
        rev("start",kind="refresh",label=name,idle=quiet,when=when)
    retries=[rev("get",label=label) for label in ("B-active-refresh","B-idle-refresh")]
    for result in retries:assert_denied(result)
    detail=ui("details","C",request=contested["binding"]["request"])
    assert detail["state"]=="pending" and not detail.get("approval")
    online=manage("list")
    assert "4/5" in online["text"] and committed["event"]==online["event"]
    retained=use("held","old-bytes-already-received")
    assert retained["version"]==version and retained["fields"]==before["fields"]
    restore_denied=restore("B",item,version)
    assert restore_denied["status"]==403 and not restore_denied["fields"]
    all_paths=manage("list")
    assert "5/5" in all_paths["text"] and committed["event"]==all_paths["event"]
    assert committed["sequence"]==online["sequence"]==all_paths["sequence"]
    relogin=ui("portal-denied","B",codes=p.admin("codes"))
    assert relogin["denied"] and relogin["device"]==devices["B"]
    ui("restart","B");ui("editor","B")
    reopen=ui("portal-denied","B",codes=p.admin("codes"))
    assert reopen["denied"] and reopen["device"]==devices["B"]

    old_backend=p.command("ps","-q","backend")
    p.command("up","-d","--force-recreate","--no-deps","--wait","backend")
    new_backend=p.command("ps","-q","backend")
    assert old_backend and new_backend and old_backend!=new_backend
    restarted=ui("portal-denied","B",codes=p.admin("codes"))
    assert restarted["denied"] and restarted["device"]==devices["B"]
    ui("unlock","A",codes=p.admin("codes"))
    owner_fields={**fields,"password":fields["password"]+"-owner-after-revocation"}
    kept_write=use("write","A-commit-"+uuid4().hex,role="A",version=version,fields=owner_fields)
    kept_read=use("read","A-approved-read",role="A")
    assert kept_write["status"]==kept_read["status"]==200
    assert kept_write["version"]==kept_read["version"]==version+1 and kept_read["fields"]==hashes(owner_fields)
    surviving=manage("list")
    assert surviving["event"]==committed["event"] and "5/5" in surviving["text"]
    state=p.control("flow-state",{})
    R,=[o for o in state["order"] if o["kind"]=="revoked" and o["detail"]==committed["event"]]
    assert R["device"]==devices["B"] and R["revision"]==committed["sequence"]
    effects={"version-commit","read-sent","segment-sent","approved","recipient-registered","key-packet-sent","issued","delivered"}
    assert not any(o["device"]==devices["B"] and o["kind"] in effects and o["position"]>R["position"] for o in state["order"])
    assert [o["version"] for o in state["versions"] if o["item_id"]==item]==list(range(1,version+2))
    return {"devices":devices,"sessions":{"active":active,"idle":idle},"scope":active["deployment"],
            "preRevoke":{"approved":positive_approval,"list":listed,"oldRead":old,"committed":prewrite,
                         "renewed":rotated,"received":before,"firstSegment":first_segment},
            "pendingAtR":contested["binding"],"paused":paused,"revocation":R,"portalAtCommit":committed,
            "accessExpiresAfterRSeconds":{"active":rotated["session"]["expires"]-at,"idle":idle["expires"]-at},
            "crossing":crossing,"afterR":blocked,"twoNativeTabRefresh":retries,"candidateAfterR":detail,
            "sameEventOnline":online,"sameEventAllPaths":all_paths,"disaster":restore_denied,
            "previouslyReceived":{"inMemoryItem":retained,"previousCiphertextBytes":before["ciphertextBytes"],
                                 "segment0Bytes":first_segment["ciphertextBytes"]},
            "freshPortalLogin":relogin,"sameProfileBrowserRestart":reopen,
            "backendRestart":{"oldContainer":old_backend,"newContainer":new_backend,"revokedDevice":restarted,"portal":surviving},
            "ownerAfterR":{"write":kept_write,"read":kept_read},"order":state["order"],"versions":state["versions"]}
