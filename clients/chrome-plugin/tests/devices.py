"""SP07-04. Real Chrome profiles, two disposable retained Rancher deployments, original SP06 writer."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import secrets
import sys

from acceptance import (PLUGIN, ROOT, TracingBrowser, enable_chain_observation, free_ports, initialize_profile,
                        project_at, trust_test_roots, until, build)
sys.path.insert(0,str(build.LOCAL/"chrome-devices"))
import control
import sponsor
from recipient import receive
from client import Client, profile_file, encode

NOW = lambda: datetime.now(timezone.utc).isoformat()
AUDIT = """
import json,sqlite3
def read(file,sql):
    db=sqlite3.connect('file:/data/'+file+'?mode=ro',uri=True)
    try: return db.execute(sql).fetchall()
    finally: db.close()
v='enrollment.sqlite'
print(json.dumps(dict(source=read(v,'SELECT source_id FROM item_backup_cut')[0][0],
 vaults=read(v,'SELECT vault,result FROM vaults'),versions=read(v,'SELECT item_id,version,operation_id FROM item_versions ORDER BY item_id,version'),
 devices=read('devices.sqlite','SELECT id,state FROM devices ORDER BY id'),
 paired=read(v,'SELECT signing,recipient,request FROM paired_devices ORDER BY signing'),
 events=read('devices.sqlite',"SELECT event_id,actor,target FROM events WHERE kind='paired'"))))
"""


def database(project):
    return json.loads(project.compose("exec","-T","backend","/usr/bin/python3","-Bc",AUDIT))


def open_page(binary, profile, ext):
    browser = TracingBrowser(binary, profile, ext)
    browser.__enter__()
    try:
        browser.tab.call("Network.enable")
        browser.visit(browser.origin+"/devices.html")
        until(lambda:browser.js("!document.querySelector('#check').disabled"),"binding initialization")
        browser.js("document.querySelector('#check').click()")
        until(lambda:browser.js("document.querySelector('#actions').hidden===false"),"verified device page")
        return browser
    except BaseException:
        browser.__exit__()
        raise


def click(browser, name, fields=None, output="device-result"):
    browser.js("""((fields,id,out)=>{for(const [k,v] of Object.entries(fields)){
        const el=document.getElementById(k);el.value=v;el.dispatchEvent(new Event('input'));}
        document.getElementById(out).textContent='';const b=document.getElementById(id);
        if(b.disabled)throw Error('disabled action');b.click();return true;})(%s,%s,%s)""" %
               (json.dumps(fields or {}),json.dumps(name),json.dumps(output)))
    # Recipient verification, unwrapping and re-wrapping each run scrypt in the actual browser.
    # This wait is for a DOM result. Server-side grant and request deadlines are unchanged.
    try:
        return until(lambda:browser.js("document.getElementById("+json.dumps(output)+").textContent"),name,90)
    except RuntimeError:
        routes=[r["url"].split("?",1)[0] for r in browser.tab.requests[-5:]]
        raise RuntimeError(f"{name} produced no receipt; last local request paths: {routes}") from None


def act(*args, **kwargs):
    return json.loads(click(*args,**kwargs))


def info(browser):
    return browser.js("""(async()=>{
        const {loadProfile,pendingDevice}=await import('./profile.js');
        const {generateDevice,publicIdentity}=await import('./identity.js');
        const {recipientKey}=await import('./pair.js');
        const sign=await publicIdentity((await loadProfile())?.device??await pendingDevice(generateDevice));
        const receive=await publicIdentity(await recipientKey());
        return {signing:sign.jkt,key:sign.jwk,recipient:receive.jkt,signExtractable:sign.extractable,
            receiveExtractable:receive.extractable,profileExists:!!(await loadProfile())};
    })()""")


def inputs(project,password):
    codes=project.admin("codes")
    return {"master":password,"connection":codes["ownerCode"],"daily-mfa":codes["mfaCode"]}


def unauthorized(browser,project,item):
    # Exercise membership at the real session and item entry points with this profile's own signing key.
    code=project.admin("codes")
    return browser.js("""(async(codes,id)=>{
        const {request}=await import('./connect.js'), {loadProfile,pendingDevice}=await import('./profile.js');
        const {publicIdentity,generateDevice}=await import('./identity.js');
        const d=(await loadProfile())?.device??await pendingDevice(generateDevice);
        const {jkt}=await publicIdentity(d), {id_token}=await request(d,'POST','/identity/login',{...codes,device:jkt});
        const outcomes={};
        for(const [k,method,path,body] of [['open','POST','/session/open',{id_token}],['read','GET','/items/'+id,null]]){
            try {await request(d,method,path,body,id_token);outcomes[k]='admitted';}
            catch(e){outcomes[k]=e.message;}
        }
        return outcomes;
    })(%s,%s)"""%(json.dumps(code),json.dumps(item)))


def denied(browser,project,item):
    result=unauthorized(browser,project,item)
    assert result=={"open":"/session/open 403","read":"/items/"+item+" 403"},result
    return {**result,"contentItems":0}


def ensure_binding(browser, approved):
    assert browser.tab.requests and all(r["url"].startswith(approved+"/") for r in browser.tab.requests)


def cleanup(folder, name):
    if (folder/"deployment.json").exists():
        p=project_at(folder)
        assert p.c["project"]==name and re.fullmatch(r"kg-sp0704-[a-f0-9]{12}-[ab]",name)
        p.compose("down","--timeout","2","-v","--remove-orphans")
        # Compose base doesn't declare the two additional recipient volumes.
        for volume in build.stack.call(p.docker+["volume","ls","-q","--filter","label=com.docker.compose.project="+name]).splitlines():
            assert volume in (name+"_sms",name+"_email")
            build.stack.call(p.docker+["volume","rm",volume])
        for args in (["ps","-aq"],["volume","ls","-q"],["network","ls","-q"]):
            assert not build.stack.call(p.docker+args+["--filter","label=com.docker.compose.project="+name])


def run(folder,binaries,binary,run_id):
    password=secrets.token_urlsafe(26)
    ev={"story":"SP07-04","run":run_id,"started":NOW(),"AC01":{},"AC02":{},"AC03":{}}
    first,pair,reopen=(ev[k] for k in ("AC01","AC02","AC03"))
    with ExitStack() as clean:
        projects={}
        def install(label,port):
            dest=folder/label
            build.stack.call([sys.executable,"-B",str(build.LOCAL/"persistent-stack/stack.py"),"install",
                              str(dest),"--project","kg-sp0704-"+run_id+"-"+label,"--port",str(port)])
            return project_at(dest)
        with ThreadPoolExecutor(2) as pool:
            jobs={}
            for label,port in zip(("a","b"),free_ports()):
                clean.callback(cleanup,folder/label,"kg-sp0704-"+run_id+"-"+label)
                jobs[label]=pool.submit(install,label,port)
            projects={label:job.result() for label,job in jobs.items()}
        a,b=projects.values()
        profile, raw=profile_file(folder/"owner.enc",password,b.c,True)
        owner=Client(b.c,profile,raw,b.c["caPem"])
        owner.enroll(b.admin("codes"))
        owner.login(b.admin("codes"))
        fields=dict(title="合成本機項目",username="account-"+run_id,password=secrets.token_urlsafe(19),site="https://example.invalid")
        item="old-"+run_id
        saved=owner.write(item,None,fields)
        assert owner.read(item)["fields"]==fields
        pair["originalSP06"]={"fingerprint":owner.device,"receipt":saved,"fieldsSha256":build.sha(encode(fields)),
                              "database":database(b)}
        with ThreadPoolExecutor(2) as pool:
            jobs={label:pool.submit(control.enable,folder/label,binaries,folder/("pkg-"+label)) for label in projects}
            ev["builds"]={label:job.result()["chromium.zip"] for label,job in jobs.items()}
        for label,p in (("a",a),("b",b),("clean",b)):
            path=folder/("profile-"+label)
            initialize_profile(binary,path)
            trust_test_roots(path,[p.c])
            enable_chain_observation(path)
        def browser(label,package=None):
            return open_page(binary,folder/("profile-"+label),(folder/("pkg-"+(package or label))/"chromium").resolve())
        def grab(br):
            clean.callback(lambda: br.__exit__() if br.proc.poll() is None else None)
            return br
        ca=grab(browser("a"))
        ev["browser"]=ca.version
        ev["engine"]=build.stack.call(a.docker+["info","--format","{{.OperatingSystem}} {{.ServerVersion}}"])
        ev["deployments"]={k:{**p.c["identity"],"project":p.c["project"],"volume":p.c["volume"]} for k,p in projects.items()}
        first["before"]=database(a)
        signer=info(ca)
        first["candidate"]=signer
        assert not signer["signExtractable"] and not signer["profileExists"]
        check_body={"owner":"owner-fixture","key":signer["key"],"fingerprint":signer["signing"],"codes":a.admin("codes")}
        for field in ("owner","fingerprint"):
            try: control.control(a,"first-authorize",{**check_body,field:"wrong"})
            except RuntimeError: pass
            else: raise AssertionError(field)
        first["installerRejected"]=["wrong-owner","wrong-fingerprint"]
        for path in ("/first-authorize","/first/authorize","/bootstrap/login"):
            status,_=Client(a.c,profile,raw,a.c["caPem"]).request("POST",path,check_body)
            assert status==403
            first.setdefault("publicRejected",{})[path]=status
        grant=control.control(a,"first-authorize",check_body)["grant"]
        ca.tab.call("Network.setBlockedURLs",{"urls":["*/first/finish"]})
        result=act(ca,"first",{"master":password,"first-code":grant})
        assert "error" in result and not database(a)["vaults"],result
        first["interruptedBeforeCommit"]={"result":result,"database":database(a)}
        ca.__exit__(); ca=grab(browser("a"))
        result=act(ca,"first",{"master":password,"first-code":grant})
        assert result.get("committed") is True and result["device"]==signer["signing"],result
        first["committed"]=result
        replay=act(ca,"first",{"master":password,"first-code":grant})
        assert replay=={"error":"/first/start 403"},replay
        first.update(replay=replay,after=database(a),ledger=a.admin("state"))
        assert first["ledger"]["counts"]==[1,1,1,1] and first["after"]["devices"]==[[signer["signing"],"active"]]
        print("AC01: one committed device after restart; used grant refused",flush=True)
        ensure_binding(ca, "https://127.0.0.1:"+str(a.c["port"]))
        ca.__exit__()
        ca=grab(browser("a"))
        reopen["firstReopen"]=act(ca,"reopen",inputs(a,password))
        assert reopen["firstReopen"]["device"]==signer["signing"]
        ca.__exit__()

        trust=control.control(b,"device-pair-trust",{})
        owner.login(b.admin("codes"))
        assert sponsor.setup(owner,password,trust,binaries)
        print("SP06 original Owner registered the pairing verifier",flush=True)
        cb=grab(browser("b"))
        candidate=info(cb)
        pair["candidate"]=candidate
        assert not candidate["signExtractable"] and not candidate["receiveExtractable"] and not candidate["profileExists"]
        wrong=act(cb,"start",{"master":password+"wrong"},output="out")
        assert wrong.get("error") in ("password-or-binding-refused","proof-or-channel-refused","device-operation-refused"),wrong
        pair["wrongPassword"]={"ui":wrong,**denied(cb,b,item)}
        def inbox(channel,request):
            return receive(b,binaries,channel,request)
        # Exercise each missing channel independently, then keep the second request for approval.
        for only in ("email","sms"):
            started=act(cb,"start",{"master":password},output="out")
            assert "request" in started,started
            req=started["request"]
            assert started["state"]=="channels"
            code=inbox(only,req)
            assert act(cb,"check-"+only,{only:code},output="out")=={"channel":only,"verified":True}
            refused=act(cb,"complete",output="out")
            assert "error" in refused
            pair["only-"+only]={"request":req,"ui":refused,**denied(cb,b,item)}
            print("Single-channel refusal verified:",only,flush=True)
            if only=="email":
                assert act(cb,"cancel",output="out")["state"]=="cancelled"
        assert act(cb,"check-email",{"email":inbox("email",req)},output="out")["verified"]
        assert act(cb,"complete",output="out")["state"]=="pending"
        details=act(cb,"candidate-details",output="out")
        assert details["binding"]["signing"]==candidate["signing"] and details["binding"]["recipient"]==candidate["recipient"]
        pending=act(cb,"receive-key",{"master":password,"delivery-approval":"0"*32},output="delivery-out")
        assert "error" in pending
        pair["awaitingApproval"]={"ui":pending,**denied(cb,b,item)}
        owner.login(b.admin("codes"))
        try: sponsor.approve(owner,password,req,owner.device,candidate["recipient"])
        except ValueError as err: assert "fingerprint" in str(err)
        else: raise AssertionError("unmatched sponsor fingerprint")
        altered={**details["binding"],"signing":owner.device}
        try: sponsor.post(owner,"decide",dict(request=req,binding=altered,decision="approve"))
        except ValueError as err: assert "403" in str(err)
        else: raise AssertionError("mismatched signed decision")
        pair["wrongFingerprint"]={"ownerLocal":"refused","backendDecision":403,**denied(cb,b,item)}
        print("Pending and mismatched-fingerprint denials verified",flush=True)
        pair["beforeApproval"]=database(b)
        decision=sponsor.approve(owner,password,req,candidate["signing"],candidate["recipient"])
        pair["approval"]=decision
        claim=act(cb,"receive-key",{"master":password,"delivery-approval":decision["approval"]},output="delivery-out")
        assert claim["state"]=="completed",claim
        pair["claim"]=claim
        pair["read"]=act(cb,"read",{**inputs(b,password),"item":item})
        expected_read={k:saved[k] for k in ("id","version","ciphertextSha256")}
        assert pair["read"]=={**expected_read,"device":candidate["signing"],"fieldsSha256":build.sha(encode(fields))},pair["read"]
        pair["after"]=database(b)
        old=pair["originalSP06"]["database"]
        for key in ("source","vaults","versions"):
            assert pair["beforeApproval"][key]==old[key]==pair["after"][key]
        assert not old["paired"] and not pair["beforeApproval"]["paired"]
        assert pair["after"]["paired"]==[[candidate["signing"],candidate["recipient"],req]]
        assert pair["after"]["events"]==[[claim["event"],owner.device,candidate["signing"]]]
        assert len(old["devices"])==1 and len(pair["after"]["devices"])==2
        print("AC02: original SP06 v1 read with the new device",flush=True)
        ensure_binding(cb, owner.origin)
        cb.__exit__()
        cb=grab(browser("b"))
        reopen["originalB"]=info(cb)
        assert reopen["originalB"]["signing"]==candidate["signing"] and reopen["originalB"]["recipient"]==candidate["recipient"]
        failed=act(cb,"read",{**inputs(b,password+"wrong"),"item":item})
        assert "error" in failed
        reopen["wrongMasterAfterRestart"]=failed
        reopen["readAfterNewLogin"]=act(cb,"read",{**inputs(b,password),"item":item})
        assert reopen["readAfterNewLogin"]==pair["read"]
        cb.__exit__()
        cc=grab(browser("clean","b"))
        reopen["cleanProfile"]=info(cc)
        assert not reopen["cleanProfile"]["profileExists"] and reopen["cleanProfile"]["signing"]!=candidate["signing"]
        reopen["sameBuildUnregistered"]=denied(cc,b,item)
        reopen["finalDatabase"]=database(b)
        assert reopen["finalDatabase"]==pair["after"]
        ev["image"]=build.stack.DIGEST
        ev["environment"]={"tls":"per-profile installation CA and SP07-02 leaf pin; native validation enabled",
                           "chromeFlag":"WebRequestSecurityInfo","dailyMode":"per-use",
                           "channels":["Rancher sms Unix socket","Rancher email Unix socket"]}
        ev["sourceSha256LF"]={path.relative_to(ROOT).as_posix():build.sha(path.read_bytes().replace(b"\r\n",b"\n"))
            for path in sorted([Path(__file__).resolve(),*(PLUGIN/"devices").glob("*"),
                                *control.HERE.glob("*.py"),control.HERE/"compose.yaml",control.HERE/"pake.cjs"])
            if path.is_file()}
    ev.update(finished=NOW(),remainingTestProjects=0)
    return ev


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("evidence",type=Path)
    p.add_argument("--binaries",type=Path,default=ROOT/".trial/sp07-04-tools")
    p.add_argument("--chrome",default=r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    args=p.parse_args()
    if args.evidence.exists() or not __debug__: p.error("choose new evidence output and enable assertions")
    ident=secrets.token_hex(6)
    dest=ROOT/".trial/sp07-04"/ident
    dest.mkdir(parents=True)
    print("Local Rancher / Chrome run",ident,flush=True)
    evidence=run(dest,args.binaries.resolve(),args.chrome,ident)
    with args.evidence.open("xb") as out: out.write(build.json_bytes(evidence))
    print("AC01, AC02, AC03 passed",ident)
