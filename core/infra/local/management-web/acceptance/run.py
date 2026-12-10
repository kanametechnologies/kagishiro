"""Exercise the installed management page and trusted extension with two real, isolated Chrome profiles."""
import argparse
import base64
from contextlib import ExitStack
from datetime import datetime,timezone
import hashlib
import json
from pathlib import Path
import re
import secrets
import sys
from tempfile import TemporaryDirectory
from time import time
from uuid import uuid4

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[4]
sys.path[:0]=[str(HERE.parent),str(ROOT/"clients/chrome-plugin/tests")]
import install
import devices
from acceptance import TracingBrowser, until
from management_window import Window, newtab
control=install.control
now=lambda:datetime.now(timezone.utc).isoformat()
sha=lambda data:hashlib.sha256(data).hexdigest()


def control_exec(stack,script,*args):
    return stack.compose("exec","-T","backend","/usr/bin/python3","-Bc",script,*args)


def measure(out, shots, binaries, binary):
    run=secrets.token_hex(6)
    name="kg-sp0705-"+run
    home=ROOT/".trial/sp07-05"/run
    home.mkdir(parents=True)
    doc={"story":"SP07-05","run":run,"start":now(),"screens":[],"AC01":{},"AC02":{},"AC03":{}}
    one,two,three=[doc[k] for k in ("AC01","AC02","AC03")]
    secret=secrets.token_urlsafe(28);wrong="wrong-"+secrets.token_urlsafe(22)
    shots.mkdir(parents=True,exist_ok=True)
    def snap(win,label):
        doc["screens"].append({"state":label,**win.shot(shots/(label+".png"))})
    with TemporaryDirectory() as temp, ExitStack() as clean:
        install_dir=home/"installation"
        port=devices.free_ports()[0]
        devices.build.stack.call([sys.executable,"-B",str(install.HERE.parent/"persistent-stack/stack.py"),"install",
                                  str(install_dir),"--project",name,"--port",str(port)])
        stack=devices.project_at(install_dir)
        def cleanup():
            assert stack.c["project"]==name and re.fullmatch("kg-sp0705-[a-f0-9]{12}",name)
            stack.compose("down","--timeout","2","--volumes","--remove-orphans")
            for v in devices.build.stack.call(stack.docker+["volume","ls","-q","--filter","label=com.docker.compose.project="+name]).splitlines():
                assert v in (name+"_sms",name+"_email")
                devices.build.stack.call(stack.docker+["volume","rm",v])
            for cmd in (["ps","-aq"],["volume","ls","-q"],["network","ls","-q"]):
                assert not devices.build.stack.call(stack.docker+cmd+["--filter","label=com.docker.compose.project="+name])
        clean.callback(cleanup)
        package=home/"package"
        control.enable(install_dir,binaries,package)
        inventory=install.prepare(package)
        ext=(package/"chromium").resolve()
        for f in ("owner","other"):
            devices.initialize_profile(binary,home/f)
            devices.trust_test_roots(home/f,[stack.c])
            devices.enable_chain_observation(home/f)
        b=devices.open_page(binary,home/"owner",ext)
        clean.callback(b.__exit__)
        first=devices.info(b)
        authority=control.control(stack,"first-authorize",{"owner":"owner-fixture","key":first["key"],
             "fingerprint":first["signing"],"codes":stack.admin("codes")})
        assert devices.act(b,"first",{"master":secret,"first-code":authority["grant"]})["committed"]
        setup=newtab(b,b.origin+"/approve-management.html#setup")
        until(lambda:setup.js("document.querySelector('#approval')?.hidden===false"),"native TLS before setup")
        setup.js("document.querySelector('#master').value="+json.dumps(secret)+";document.querySelector('#approve').click()")
        until(lambda:setup.js("document.querySelector('#download')?.hidden===false"),"signed public installation material",90)
        downloads=home/"downloads";downloads.mkdir()
        b.browser.call("Browser.setDownloadBehavior",{"behavior":"allow","downloadPath":str(downloads)})
        setup.js("document.querySelector('#download').click()")
        public=downloads/"kagishiro-management-public.json"
        until(lambda:public.is_file(),"ordinary signed-public-file download")
        marker=Path(temp)/"synthetic.json";marker.write_text(json.dumps([secret,wrong]),"utf8")
        overlay=home/"measure.json"
        overlay.write_text(json.dumps({"services":{"backend":{"command":["/usr/bin/python3","-Bu","/management-ui/acceptance/server.py"],
             "volumes":[str(marker.resolve())+":/observation-markers.json:ro",
                        str((install.HERE.parent/"chrome-files/acceptance").resolve())+":/wire-probe:ro"]}}}),"utf8")
        url=install.enable(install_dir,binaries,public,(overlay,))
        origin=stack.c["identity"]
        doc["installation"]={**origin,"project":name,"url":url,"engine":devices.build.stack.call(stack.docker+
             ["info","--format","{{.OperatingSystem}} {{.ServerVersion}}"]),
             "chrome":b.version,"image":devices.build.stack.DIGEST,"zipSha256":inventory["chromium.zip"],
             "first":first["signing"],"extractable":first["signExtractable"],"publicBindingSha256":sha(public.read_bytes())}
        original=newtab(b,url)
        others=clean.enter_context(TracingBrowser(binary,home/"other",ext))
        outsider=newtab(others,url)
        def safe(win,msg=None):
            until(lambda:not win.state()["detail"] and (not msg or msg in win.state()["status"]),"public-only page",15)
            s=win.state()
            assert not s["rows"] and not s["scope"] and not s["passwordInputs"]
            return s
        one["before"]=safe(original);snap(original,"01-signed-out")
        def api(win,path,body=None,tab=None):
            return win.js("""(async ([path,body,tab])=>{const h={'Content-Type':'application/json',
                'X-Kagishiro-Page':tab||'a'.repeat(43)};
                const r=await fetch(path,{method:body===null?'GET':'POST',credentials:'same-origin',cache:'no-store',headers:h,
                    body:body===null?undefined:JSON.stringify(body)});const d=await r.json();
                return {http:r.status,devices:d.devices?.length??0,rows:d.devices,scope:d.deployment,ciphertext:!!d.ciphertext,
                    receipt:!!d.receipt,nonce:d.nonce,request:d.request,expires:d.expires,issued:d.issued};})(%s)"""%json.dumps([path,body,tab or win.tab_proof()]))
        def dialog():
            ids={t["targetId"] for t in b.browser.call("Target.getTargets")["targetInfos"]}
            original.pipe.call("Page.bringToFront")
            original.js("document.querySelector('#start').click()")
            t=until(lambda:next((t for t in b.browser.call("Target.getTargets")["targetInfos"] if t["targetId"] not in ids
                    and t["url"].startswith(b.origin+"/approve-management.html#")),None),"trusted tab opened by extension",15)
            view=Window(b,t["targetId"])
            until(lambda:view.js("document.querySelector('#approval')?.hidden===false"),"verified TLS before password",30)
            return view,t["url"].split("#")[1]
        def submit(view,pwd):
            codes=stack.admin("codes")
            view.js("""(([pwd,owner,mfa])=>{document.querySelector('#master').value=pwd;
                document.querySelector('#owner-code').value=owner;document.querySelector('#daily-mfa').value=mfa;
                document.querySelector('#approve').click()})(%s)"""%json.dumps([pwd,codes["ownerCode"],codes["mfaCode"]]))
            until(lambda:view.js("document.querySelector('#approval').hidden"),"trusted decision",90)
            return view.js("document.querySelector('#out').textContent")
        def logout():
            original.js("document.querySelector('#logout').click()")
            return safe(original,"已登出")
        def begin_login():
            view,req=dialog()
            assert submit(view,secret)=="已確認本次管理登入。"
            until(lambda:original.state()["detail"],"original tab received scope")
            return view,req
        def denied(result):
            assert result["http"]==403 and result["devices"]==0 and not result["ciphertext"] and not result["receipt"],result
            return {k:result[k] for k in ("http","devices","ciphertext","receipt")}
        view,req=dialog()
        assert view.js("location.origin")==b.origin
        snap(view,"02-trusted-confirmation")
        assert submit(view,secret)=="已確認本次管理登入。"
        until(lambda:original.state()["detail"],"successful login",15)
        one["visible"]=original.state();snap(original,"03-device-directory")
        directory=devices.database(stack)["devices"]
        assert [(d["id"],d["state"]) for d in one["visible"]["rows"]]==[tuple(r) for r in directory]
        public_rows=json.loads(control_exec(stack,"import json,sqlite3; print(json.dumps(sqlite3.connect('/data/devices.sqlite').execute('SELECT id,name,kind,state FROM devices ORDER BY rowid').fetchall()))"))
        displayed=original.js("[...document.querySelectorAll('#devices article')].map(el=>[el.dataset.id,el.querySelector('strong').textContent,el.lastChild.textContent])")
        assert displayed==[[key,name+(' · 目前設備' if key==first['signing'] else ''),kind+' · '+state]
                           for key,name,kind,state in public_rows]
        assert one["visible"]["scope"]=={k:origin[k] for k in ("deployment","vault")}|{"owner":"owner-fixture"}
        assert one["visible"]["rows"][0]["current"]=="true" and not one["visible"]["passwordInputs"]
        one.update(directory=directory,publicDirectory=public_rows,displayed=displayed,trustedOrigin=b.origin,method="per-use",requestSha256=sha(req.encode()))
        print("AC01: trusted confirmation and real directory matched",flush=True)
        # A real encrypted item exists, so a denial cannot pass just because the Vault is empty.
        codes=stack.admin("codes")
        item="mgmt-"+run
        setup.pipe.call("Page.bringToFront")
        setup.js("""void (async([pwd,id,owner,mfa])=>{const {loadProfile}=await import('./profile.js');
          const {unlockVault,encryptItem}=await import('./keys.js');const {portal,request}=await import('./connect.js');
          const p=await loadProfile(), key=await unlockVault(pwd,p);document.querySelector('#daily-mfa').value=mfa;
          const token=await (await portal(owner,p.device)).exchange(),ciphertext=await encryptItem(p,key,id,1,
              {title:'Management isolation',username:'test',password:'synthetic',site:'https://example.invalid'});
          const row=await request(p.device,'PUT','/items/'+id,{operationId:crypto.randomUUID(),expectedVersion:null,ciphertext},token);
          const fresh=await request(p.device,'GET','/items/'+id,null,token);
          return {id:row.id,version:fresh.version,sha:fresh.ciphertextSha256,matches:fresh.ciphertext===ciphertext};})(%s)
          .then(row=>window.seedResult=row).catch(e=>window.seedResult={error:e.message})"""
                 %json.dumps([secret,item,codes["ownerCode"],codes["mfaCode"]]))
        seed=until(lambda:setup.js("window.seedResult"),"existing item",90)
        assert "error" not in seed,seed
        assert seed["matches"] and seed["version"]==1
        original.pipe.call("Page.bringToFront")
        three["itemExists"]=seed
        three["itemWithManagementOnly"]=denied(api(original,"/items/"+item))
        op=str(uuid4())
        intent={"action":"revoke","target":first["signing"],"name":"","op":op}
        three["revokeWithManagementOnly"]=denied(api(original,"/prepare",intent))
        assert api(original,"/login",{**stack.admin("codes"),"device":first["signing"]})["http"]==200
        prepared=api(original,"/prepare",intent)
        assert prepared["http"]==200 and prepared["nonce"]
        # Even with a legitimate Portal challenge, a management handle cannot sign revoke.
        cookies=original.pipe.call("Network.getCookies",{"urls":[url]})["cookies"]
        handle=next(c["value"] for c in cookies if c["name"]=="__Host-kg-mgmt")
        three["revokeConfirmation"]=denied(api(original,"/apply",{"nonce":prepared["nonce"],"proof":handle}))
        assert devices.database(stack)["devices"]==directory
        three["revokeEffects"]=int(control_exec(stack,"import sqlite3; print(sqlite3.connect('/data/devices.sqlite').execute(\"SELECT count(*) FROM events WHERE kind='revoked'\").fetchone()[0])"))
        assert three["revokeEffects"]==0
        saved_tab=original.tab_proof()
        assert saved_tab and len(saved_tab)==43
        three["logout"]=logout();snap(original,"04-logged-out")
        def old_session(tab,old_handle):
            # Independent TLS client re-presents the actual prior cookie plus its correct, captured tab proof.
            import http.client,ssl
            tls=ssl.create_default_context(cadata=stack.c["caPem"])
            con=http.client.HTTPSConnection("127.0.0.1",port,context=tls)
            try:
                con.request("GET","/management/devices",headers={"X-Kagishiro-Page":tab,"Cookie":"__Host-kg-mgmt="+old_handle})
                response=con.getresponse();data=json.loads(response.read())
                return denied(dict(http=response.status,devices=len(data.get("devices",[])),ciphertext=False,receipt=False))
            finally:con.close()
        three["logoutStale"]=old_session(saved_tab,handle)
        def navigation_checks(prefix):
            original.js("history.back()")
            until(lambda:original.state()["title"]=="管理登入","back navigation")
            after_back=safe(original);snap(original,prefix+"-back")
            original.pipe.call("Page.reload",{"ignoreCache":True})
            until(lambda:original.js("document.readyState==='complete'&&!!document.querySelector('#start')"),"reload")
            after_reload=safe(original);snap(original,prefix+"-reload")
            return {"back":after_back,"reload":after_reload}
        three["logoutNavigation"]=navigation_checks("05-logout")
        view,req=dialog();assert "未能" in submit(view,wrong)
        two["wrongPassword"]=safe(original,"未能");snap(view,"06-wrong-password")
        view,req=dialog();view.js("document.querySelector('#cancel').click()")
        two["cancel"]=safe(original,"取消");snap(original,"07-cancelled")
        view,req=dialog()
        control_exec(stack,"from pathlib import Path; Path('/tmp/sp07-expire-at-confirm').touch()")
        assert "未能" in submit(view,secret)
        two["expiredChallenge"]=safe(original,"未能");snap(view,"08-expired-challenge")
        control_exec(stack,"from pathlib import Path; Path('/tmp/sp07-management-epoch').unlink()")
        view,confirmed_request=dialog()
        original.pipe.call("Network.setBlockedURLs",{"urls":["*/management/claim"]})
        assert "已確認" in submit(view,secret)
        safe(original,"未完成")
        original.pipe.call("Network.setBlockedURLs",{"urls":[]})
        foreign_tab=secrets.token_urlsafe(32)
        assert api(outsider,"/management/start",{},foreign_tab)["http"]==200
        two["foreignClaim"]=denied(api(outsider,"/management/claim",{"request":confirmed_request},foreign_tab))
        two["foreignList"]=denied(api(outsider,"/management/devices",tab=foreign_tab))
        two["foreignScreen"]=safe(outsider);snap(outsider,"09-other-profile")
        outsider.pipe.call("Page.navigate",{"url":url+"devices"})
        until(lambda:outsider.js("location.href==="+json.dumps(url)+"&&document.readyState==='complete'"),"protected deep link")
        two["directPage"]=safe(outsider);two["directAPI"]=denied(api(outsider,"/management/devices",tab=foreign_tab))
        snap(outsider,"10-protected-deep-link")
        print("AC02: wrong, cancelled, expired, foreign and deep-link paths refused",flush=True)
        # A cross-document back navigation may reuse a cached page or reload it. Both must start locked.
        begin_login()
        original.js("addEventListener('pageshow',e=>{window.cachedReturn=e.persisted})")
        original.visit(url+"style.css")
        original.js("history.back()")
        until(lambda:original.state()["title"]=="管理登入","cross-document back")
        three["crossDocumentBack"]={"screen":safe(original),"restoredFromBFCache":original.js("window.cachedReturn===true")}
        # The protected deep link canonicalizes to /manage/ on a fresh navigation.
        original.visit(url)
        begin_login()
        tab=original.tab_proof()
        assert tab and len(tab)==43
        assert api(original,"/management/devices",tab=tab)["http"]==200,"current tab receipt"
        handle=next(c["value"] for c in original.pipe.call("Network.getCookies",{"urls":[url]})["cookies"] if c["name"]=="__Host-kg-mgmt")
        until_epoch=int(control_exec(stack,"from pathlib import Path; print(Path('/tmp/sp07-session-expiry').read_text())"))
        def clock(t):
            control_exec(stack,"from pathlib import Path; import sys; Path('/tmp/sp07-management-epoch').write_text(sys.argv[1])",str(t))
        clock(until_epoch-1)
        assert api(original,"/management/devices")["http"]==200
        clock(until_epoch)
        original.js("document.querySelector('#refresh').click()")
        three["expiry"]=safe(original,"結束");snap(original,"11-session-expired")
        three["expiredStale"]=old_session(tab,handle)
        three["expiryNavigation"]=navigation_checks("12-expiry")
        three["acceptedAt899"]=True;three["refusedAt900"]=True
        raw=json.loads(control_exec(stack,"from pathlib import Path; print(Path('/tmp/sp07-wire.json').read_text())"))
        doc["wire"]=raw
        for row in raw["requests"]:
            assert not row["inHits"] and not row["outHits"],row
        logs=stack.compose("logs","--no-color","backend","gateway","receiver")
        with_logs=control.compose(stack,binaries,"logs","--no-color","sms","email")
        assert all(s not in logs+with_logs for s in (secret,wrong))
        doc["logs"]={"bytes":len((logs+with_logs).encode()),"masterHits":0,"services":["backend","gateway","receiver","sms","email"]}
        doc["timing"]=json.loads(control_exec(stack,"from pathlib import Path; print(Path('/tmp/sp07-durations').read_text())"))
        assert doc["timing"]=={"challenge":60,"session":900}
        print("AC03: revoked access after logout and at second 900; independent operations refused",flush=True)
    doc.update(end=now(),remainingProjectResources=0,verdicts=dict(AC01="pass",AC02="pass",AC03="pass"))
    out.write_text(json.dumps(doc,ensure_ascii=False,indent=2)+"\n",encoding="utf8")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("output",type=Path)
    p.add_argument("--screens",type=Path,required=True)
    p.add_argument("--binaries",type=Path,default=ROOT/".trial/sp07-04-tools")
    p.add_argument("--chrome",default=r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    a=p.parse_args()
    if a.output.exists() or not __debug__:p.error("use a new output and enable assertions")
    measure(a.output,a.screens,a.binaries.resolve(),a.chrome)
