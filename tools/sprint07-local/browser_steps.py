"""Use the installed extension and original management page on the local Chrome test profiles."""
import base64
import hashlib
import json
from pathlib import Path
import sys
import sqlite3
from contextlib import closing
import uuid

ROOT = Path(__file__).resolve().parents[2]
LOCAL = ROOT/"core/infra/local"
sys.path[:0] = [str(LOCAL/"chrome-stack"),str(ROOT/"clients/chrome-plugin/tests")]
import local_stack as stack_cli
import devices
from acceptance import TracingBrowser, until
sys.path.insert(0,str(LOCAL/"management-web/acceptance"))
from management_window import newtab, Window, ObservedPipe
item = stack_cli.load("integration_item_driver", LOCAL/"chrome-items/acceptance/run.py")
sys.path.insert(0,str(LOCAL/"chrome-files/acceptance"))
files = stack_cli.load("integration_file_driver", LOCAL/"chrome-files/acceptance/run.py")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()


def initialize_profile(binary,folder):
    assert not folder.exists()
    db=folder/"Default/ServerCertificate"
    with files.Browser(binary,folder) as br:
        br.visit("chrome://certificate-manager/localcerts")
        until(lambda:db.is_file() and db.stat().st_size>=4096,"Chrome certificate store initialized",30)
    with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro",uri=True)) as cn:
        assert [r[1] for r in cn.execute("pragma table_info(certificates)")]==["sha256hash_hex","der_cert","trust_settings"]


def page(br, name):
    br.visit(br.origin+"/"+name)
    until(lambda:br.js("document.getElementById('check')?.disabled===false"),"extension page ready")
    br.js("document.getElementById('check').click()")
    if name == "devices.html":
        until(lambda:br.js("document.getElementById('actions').hidden===false"),"device page binding")
    else:
        until(lambda:br.js("document.getElementById('status').dataset.state==='verified'"),"live deployment pin")


def public_binding(br, password, directory):
    setup = newtab(br,br.origin+"/approve-management.html#setup")
    until(lambda:setup.js("document.querySelector('#approval')?.hidden===false"),"management provisioning")
    setup.js("document.querySelector('#master').value="+json.dumps(password)+";document.querySelector('#approve').click()")
    until(lambda:setup.js("document.querySelector('#download')?.hidden===false"),"signed management binding",90)
    files.download_dir(br,directory)
    setup.js("document.querySelector('#download').click()")
    public=directory/"kagishiro-management-public.json"
    until(public.is_file,"download management public key")
    return public


def document_browser(t,online):
    br=TracingBrowser(t.binary,t.profiles["A"],t.ext).__enter__()
    try:
        br.proc.stdout=ObservedPipe(br.proc.stdout)
        br.tab.call("Network.enable")
        if online:
            page(br,"documents.html")
        else:
            br.visit(br.origin+"/documents.html")
        return br
    except BaseException:
        t.finish_browser(br)
        raise


def management_login(br,url,project,password,*,positive=True):
    win=newtab(br,url)
    before=win.state()
    assert not before["rows"] and not before["scope"] and not before["passwordInputs"]
    initial={row["targetId"] for row in br.browser.call("Target.getTargets")["targetInfos"]}
    win.pipe.call("Page.bringToFront")
    win.js("document.querySelector('#start').click()")
    target=until(lambda:next((r["targetId"] for r in br.browser.call("Target.getTargets")["targetInfos"]
                      if r["targetId"] not in initial and r["url"].startswith(br.origin+"/approve-management.html#")),None),"trusted confirmation")
    view=Window(br,target)
    until(lambda:view.js("document.querySelector('#approval')?.hidden===false"),"TLS pin passed before password")
    codes=project.admin("codes")
    view.js("""((v)=>{for(const [k,d] of Object.entries(v))document.getElementById(k).value=d;
                      document.getElementById('approve').click()})(%s)"""%json.dumps({
                        "master":password,"owner-code":codes["ownerCode"],"daily-mfa":codes["mfaCode"]}))
    until(lambda:view.js("document.querySelector('#approval').hidden"),"trusted decision",90)
    if positive:
        until(lambda:win.state()["detail"],"original tab receives session",30)
        assert win.tab_proof() and not win.state()["passwordInputs"]
    else:
        until(lambda:"未能" in win.state()["status"],"incorrect password is refused",30)
        assert not win.state()["rows"] and not win.state()["scope"]
    return win


def management_api(win,path,body=None):
    return win.js("""(async ([path,body,tab])=>{
       const r=await fetch(path,{method:body===null?'GET':'POST',credentials:'same-origin',cache:'no-store',
       headers:{'Content-Type':'application/json','X-Kagishiro-Page':tab},body:body===null?undefined:JSON.stringify(body)});
       return [r.status,await r.json()];})(%s)"""%json.dumps([path,body,win.tab_proof() or 'a'*43]))


def pair(a,b,project,binaries,password):
    # Each button performs the ordinary UI operation. The Owner compares what each end displays.
    rec=devices.act(a,"register",devices.inputs(project,password),output="out")
    assert rec.get("value") is True,rec
    pending=devices.act(b,"start",{"master":password,"pair-name":"Chrome B"},output="out")
    assert "request" in pending,(pending,[r['url'].split('?')[0] for r in b.tab.requests[-5:]])
    req=pending["request"]
    for channel in ("sms","email"):
        code=devices.receive(project,binaries,channel,req)
        assert devices.act(b,"check-"+channel,{channel:code},output="out")["verified"]
    assert devices.act(b,"complete",output="out")["state"]=="pending"
    candidate=devices.act(b,"candidate-details",output="out")
    review=devices.act(a,"owner-review",{**devices.inputs(project,password),"request":req},output="out")
    assert review["binding"]==candidate["binding"] and review["code"]==candidate["code"]
    approved=devices.act(a,"owner-approve",{"observed-code":candidate["code"]},output="out")
    assert approved["state"]=="approved"
    offered=devices.act(a,"offer-key",devices.inputs(project,password),output="delivery-out")
    assert "error" not in offered,offered
    done=devices.act(b,"receive-key",{"master":password,"delivery-approval":approved["approval"]},output="delivery-out")
    assert done["state"]=="completed",done
    return {"request":req,"channels":["sms","email"],"approval":approved["approval"],
            "binding":candidate["binding"],"event":done["event"],"codeCompared":True}


def read_login(br,password,expected):
    view=item.form(br)
    assert view["masked"] and view["fields"]["password"]==""
    assert item.action(br,"show-pass",{"confirm":password})=="本次密碼已揭示"
    view=item.form(br)
    assert view["fields"]==expected["fields"] and view["custom"]==expected["custom"]
    return {k:view[k] for k in ("id","version","operationId","ciphertextSha256")}|{
            "recordSha256":digest(canonical(expected)),
            "fields":{k:digest(s.encode()) for k,s in view["fields"].items()},
            "customSha256":digest(canonical(view["custom"]))}


def save_login(br,password,expected):
    inputs={"field-"+k:v for k,v in expected["fields"].items()}
    msg=item.action(br,"save",{**inputs,"confirm":password},expected["custom"])
    assert "Gateway" in msg,msg
    return read_login(br,password,expected)


def beta_session(br,project,item_id):
    # A legitimate, still-active device session. Only public status and later denial codes leave Chrome.
    codes=project.admin("codes")
    return br.js("""(async ([codes,id])=>{
      const {request}=await import('./connect.js'),{loadProfile}=await import('./profile.js');
      const {publicIdentity}=await import('./identity.js');const d=(await loadProfile()).device;
      const {jkt}=await publicIdentity(d);
      const {id_token}=await request(d,'POST','/identity/login',{...codes,device:jkt});
      const s=await request(d,'POST','/session/open',{id_token},id_token);
      const pre=await request(d,'GET','/items/'+id+'/record',null,s.access_token);
      window.postRevocationChecks=async()=>{
        const observations={};
        for(const [k,m,p,body,t] of [
          ['read','GET','/items/'+id,null,s.access_token],
          ['write','PUT','/items/'+id,{expectedVersion:pre.version,operationId:crypto.randomUUID(),ciphertext:pre.ciphertext},s.access_token],
          ['renew','POST','/session/refresh',{refresh_token:s.refresh_token},s.refresh_token]]){
          try{await request(d,m,p,body,t);observations[k]=200;}
          catch(e){observations[k]=Number(e.message.split(' ').at(-1));}
        }
        delete window.postRevocationChecks;return observations;
      };
      return {device:jkt,version:pre.version,operationId:pre.operationId,ciphertextSha256:pre.ciphertextSha256};
    })(%s)"""%json.dumps([codes,item_id]))


def revoke(br,win,project,password,device,target,origin):
    # Use the current management tab, the current Owner login, and the real device's signed Portal intent.
    status,_=management_api(win,"/login",{**project.admin("codes"),"device":device})
    assert status==200
    op=str(uuid.uuid4())
    status,intent=management_api(win,"/prepare",dict(action="revoke",target=target,name="",op=op))
    assert status==200 and intent["action"]=="revoke" and intent["target"]==target and intent["op"]==op and intent["origin"]==origin
    trusted=newtab(br,br.origin+"/devices.html")
    signed=trusted.js("""(async ([intent,pass])=>{
      const {loadProfile}=await import('./profile.js'),{unlockVault}=await import('./keys.js');
      const {publicIdentity,signedJwt}=await import('./identity.js');
      const p=await loadProfile();await unlockVault(pass,p);const {jkt,jwk}=await publicIdentity(p.device);
      return signedJwt(p.device,{alg:'ES256',typ:'device-management+jwt',jwk},
       {iss:jkt,aud:intent.origin,iat:Math.floor(Date.now()/1000),exp:intent.expires,intent});
    })(%s)"""%json.dumps([intent,password]))
    win.pipe.call("Page.bringToFront")
    until(lambda:win.state()["detail"],"current management page")
    status,result=management_api(win,"/apply",dict(nonce=intent["nonce"],proof=signed))
    assert status==200 and result["receipt"]["target"]==target,result.get("error")
    return result["receipt"]

