"""Exercise the real editors and the shared authority after the pairing write race."""
import hashlib
import time


def run_policy_matrix(command, admin, devices, item, version, password_digest):
    assert set(devices) == {"A","B"} and devices["A"] != devices["B"]
    assert isinstance(password_digest,str) and len(password_digest) == hashlib.sha256().digest_size*2
    start = len(admin("daily-evidence", {})["events"])
    rows, mfa, changes, releases = [], [], [], []
    clock = int(time.time()) + 10

    def step(name, role="A", **kwargs):
        return command({"op":"policy","role":role,"step":name, **kwargs})

    def config(**kwargs):
        assert admin("daily-config",{"device":devices["A"], **kwargs})["configured"]

    def login(label, role="A"):
        result = step("login", role, codes=admin("codes",{}), item=item)
        assert result["verifierReady"] and result["device"] == devices[role]
        rows.append({"case":label,"role":role,"authorityClock":clock,**result})
        mfa.append(devices[role])
        return result["mode"]

    def pull(label, allow=True, role="A"):
        r = step("pull",role,item=item,allow=allow)
        if allow:
            assert r["version"] == version
        rows.append({"case":label,"role":role,"authorityClock":clock,**r})

    def handoff(kind, outcome="ok", password=True,role="A"):
        r=step("handoff",role,kind=kind,outcome=outcome,withPassword=password,digest=password_digest)
        rows.append({"case":"password-handoff","role":role,**r})
        if outcome=="ok":
            releases.append(r["operation"])
        return r

    def begin_switch(target):
        return step("change-start",to=target)

    def change(target, current):
        r=begin_switch(target)
        assert r["previous"] == current and r["operation"]
        if target == "per-use":
            assert r["mode"] == target
        else:
            assert r["mode"] == current
            accepted=step("change-finish",codes=admin("policy-inbox",{"device":devices["A"]}))
            assert accepted["operation"]==r["operation"] and accepted["mode"]==target
        peer=step("mode","B")
        assert peer == {"device":devices["B"],"mode":"per-use"}
        changes.append((current,target,r["operation"]))
        rows.append({"case":"device-mode-change","role":"A","previous":current,"target":target,"operation":r["operation"],
                     "peerBrowser":peer,"freshMasterAndBoundMfa":target!="per-use"})

    def tighten(previous):
        pending=step("hold-release")
        change("per-use",previous)
        result=step("resume-release",id=pending["operation"])
        assert result["after"]["copy"]==pending["before"]["copy"]
        rows.append({"case":"tighten-invalidates-pending-copy","from":previous,"role":"A",**result})
        handoff("reveal","wrong-master")
        handoff("reveal")

    def cutoff(mode):
        nonlocal clock
        clock+=100
        origin=clock
        config(clock=clock)
        assert login(mode+"-fresh-daily-MFA")==mode
        for offset in (86399,86400,86401):
            clock=origin+offset
            config(clock=clock)
            pull(mode+"-T+"+str(offset),allow=offset<86400)
        clock+=1
        config(clock=clock)
        assert login(mode+"-new-MFA-after-deadline")==mode
        pull(mode+"-new-session-can-read")

    config(clock=clock,bootEvidence="integration-controlled-A")
    try:
        assert login("paired-peer-initial","B")=="per-use"
        pull("paired-peer-current-version",role="B")
        assert login("paired-actor-initial")=="per-use"
        pull("paired-actor-current-version")
        for kind in ("reveal","copy","fill"):
            for repeat in range(2):
                handoff(kind)
        for outcome in ("wrong-master","cancel","tab","origin"):
            handoff("copy",outcome)
        cutoff("per-use")

        # Two real, individually approved switch attempts. The first challenge
        # is canceled; factors issued to it cannot complete the second attempt.
        canceled=begin_switch("24h")
        unused=admin("policy-inbox",{"device":devices["A"]})
        assert step("cancel")["mode"]=="per-use"
        next_op=begin_switch("24h")
        refused=step("change-finish",codes=unused,refuse=True)
        assert next_op["operation"]!=canceled["operation"] and refused["mode"]=="per-use"
        rows.append({"case":"canceled-challenge-factors-refused-on-next-switch","canceled":canceled["operation"],
                     "second":next_op["operation"],"role":"A",**refused})
        stale=begin_switch("24h")
        expired=admin("policy-inbox",{"device":devices["A"]})
        clock+=61
        config(clock=clock)
        refused=step("change-finish",codes=expired,refuse=True)
        assert refused["mode"]=="per-use"
        rows.append({"case":"expired-switch-refused","role":"A","expired":stale["operation"],**refused})

        change("24h","per-use")
        cutoff("24h")
        change("boot","24h")
        assert login("controlled-boot-A-first-MFA")=="boot"
        pull("controlled-same-boot-first-read")
        pull("controlled-same-boot-second-read")
        config(bootEvidence="integration-controlled-B")
        pull("controlled-new-boot-previous-session",allow=False)
        assert login("controlled-boot-B-new-MFA")=="boot"
        pull("controlled-boot-B-after-MFA")
        config(bootEvidence=None)
        pull("known-to-unknown-old-session",allow=False)
        assert login("unknown-boot-fresh-MFA")=="boot"
        pull("unknown-boot-first-authorized-read")
        handoff("reveal",password=False)
        handoff("reveal","refused",password=False)
        pull("unknown-boot-repeat-read",allow=False)
        assert login("fresh-MFA-for-unknown-boot-switch")=="boot"
        change("24h","boot")
        pull("trusted-item-before-tightening")
        tighten("24h")
        config(bootEvidence="integration-controlled-C")
        change("boot","per-use")
        tighten("boot")
        # The peer's previous session is older than 24h; its own new
        # interactive login must still yield its original mode and permissions.
        assert login("paired-peer-after-actor-mode-changes","B") == "per-use"
        pull("peer-current-version-after-actor-mode-changes",role="B")
        handoff("reveal",role="B")

        authority=admin("policy-evidence",{})
        events=authority["events"][start:]
        actual_mfa=[e["device"] for e in events if e["event"]=="interactive-mfa"]
        assert actual_mfa == mfa
        allowed={e["operation"] for e in events if e["event"]=="handoff-authorized"}
        assert set(releases) == allowed
        expected_edges={(x,y) for x in ("boot","24h","per-use") for y in ("boot","24h","per-use") if x!=y}
        assert {(x,y) for x,y,_ in changes}==expected_edges
        for before,after,op in changes:
            records=[e for e in events if e["operation"]==op]
            assert len([e for e in records if e["event"]=="policy-changed"])==1
            if after!="per-use":
                names=[e["event"] for e in records]
                assert names.index("fresh-master-proof") < names.index("switch-mfa") < names.index("policy-changed")
        for key in devices.values():
            assert authority["modes"].get(key,"per-use") == "per-use"
        cutoffs={"daily-mfa-expired":"24h","login-session-expired":"per-use"}
        for verdict,mode in cutoffs.items():
            t=next(r["authorityClock"] for r in rows if r["case"]==mode+"-fresh-daily-MFA")
            assert any(e["result"]==verdict and e["authorityTime"]==t+86400 and e["device"]==devices["A"] for e in events)
        return {"devices":devices,"item":item,"version":version,"rows":rows,"authorityEvents":events,
                "dailyInteractiveMFA":{key:mfa.count(device) for key,device in devices.items()},
                "authorizedHandoffs":len(allowed),"switches":len(changes),"clockSource":"private acceptance clock in seconds",
                "handoffTargets":"packaged reveal field and same-origin copy/fill test receiver",
                "physicalOsBoot":"pending","physicalSleepWake":"pending","controlledBootSignals":["A","B","C",None]}
    finally:
        admin("integration-clock-live",{})
