"""Run all four SP07-INT criteria with a new local Rancher project and two real Chrome profiles."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import secrets
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import browser_steps as ui
from browser_steps import LOCAL, ROOT, canonical, devices, digest, files, item, stack_cli, until
from install import run_install


def now():
    return datetime.now(timezone.utc).isoformat()


def write(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False)+"\n",encoding="utf8",newline="\n")


def topology(project, docker):
    ids=docker("ps","-q","--filter","label=com.docker.compose.project="+project).splitlines()
    if not ids:
        return {}
    result={}
    for row in json.loads(docker("inspect",*ids)):
        host=row["HostConfig"]
        result[row["Config"]["Labels"]["com.docker.compose.service"]]={
            "container":row["Id"],"image":row["Image"],"ports":row["NetworkSettings"]["Ports"] or {},
            "volumes":{m["Destination"]:m["Name"] for m in row["Mounts"] if m["Type"]=="volume"},
            "network":host["NetworkMode"],"readOnly":host["ReadonlyRootfs"],"capDrop":host["CapDrop"]}
    return result


class Round:
    def __init__(self, args, clean):
        self.name="kg-sp07int-"+secrets.token_hex(6)
        self.work=Path(clean.enter_context(TemporaryDirectory(dir=ROOT/".trial",prefix=self.name+"-",ignore_cleanup_errors=True)))
        self.out=args.output.resolve()
        self.out.mkdir(parents=True)
        self.tools=args.binaries.resolve()
        self.binary=str(args.chrome)
        self.clean=clean
        self.secret=secrets.token_urlsafe(28)
        self.install=self.work/"install"
        self.config=self.work/"backup.json"
        self.package=self.work/"package"
        self.ext=self.package/"chromium"
        self.profiles={side:self.work/("chrome-"+side) for side in ("A","B")}
        self.e={"story":"SP07-INT","project":self.name,"started":now()}
        self.trace=[]
        self.observed={}
        self.testdata()

    def testdata(self):
        self.logins=[]
        self.docs=[]
        for rev in (1,2):
            values={k:label+"-"+secrets.token_hex(9) for k,label in [
                ("title","旅行登入"),("username","帳戶"),("password","合成密碼"),("notes","第一行\n第二行")]}
            values["site"]="https://site.invalid/"+str(rev)
            self.logins.append(dict(schema="kagishiro-item-v1",state="active",type="login",fields=values,
                                    custom={"測試欄位":"版本"+str(rev)+"-"+secrets.token_hex(4)}))
            folder=self.work/f"input-{rev}"
            folder.mkdir()
            path=folder/"旅行附件.bin"
            path.write_bytes(secrets.token_bytes(rev*1967))
            self.docs.append((path,{"name":path.name,"length":path.stat().st_size,"sha256":files.sha(path)},
                              "文件標題-"+secrets.token_hex(6)))
        oracle={"created":now(),"login":[{"recordSha256":digest(canonical(v)),
                "fields":{k:digest(s.encode()) for k,s in v["fields"].items()},
                "customSha256":digest(canonical(v["custom"]))} for v in self.logins],
                "documents":[{"file":a,"fieldsSha256":digest(canonical({"title":title}))} for _,a,title in self.docs]}
        write(self.out/"expected.json",oracle)
        self.e["oracleSha256"]=files.sha(self.out/"expected.json")

    def docker(self,*args):
        return devices.build.stack.call(["docker","--context","default",*args])

    def topology(self,project):
        return topology(project,self.docker)

    def finish_browser(self, br):
        if br.proc.poll() is None:
            for origin,count in getattr(br.proc.stdout,'origins',{}).items():
                self.observed[origin]=self.observed.get(origin,0)+count
            if hasattr(br.tab,"requests"):
                self.trace.extend(br.tab.requests)
            br.__exit__()

    def browser(self,side):
        br=devices.open_page(self.binary,self.profiles[side],self.ext)
        br.proc.stdout=ui.ObservedPipe(br.proc.stdout)
        self.clean.callback(self.finish_browser,br)
        return br

    def save(self):
        write(self.out/"acceptance.json", self.e)

    def start(self):
        before={k:self.docker(*cmd,"--filter","label=com.docker.compose.project="+n).splitlines()
                for n in (self.name,self.name+"-backup") for k,cmd in [(n+"."+k,v) for k,v in
                {"containers":["ps","-aq"],"volumes":["volume","ls","-q"],"networks":["network","ls","-q"]}.items()]}
        assert not any(before.values())
        self.e["empty"]=before
        call=devices.build.stack.call
        port=devices.free_ports()[0]
        call([sys.executable,"-B",str(LOCAL/"persistent-stack/stack.py"),"install",str(self.install),
                                 "--project",self.name,"--port",str(port)])
        self.stack=devices.project_at(self.install)
        self.clean.callback(devices.control.compose,self.stack,self.tools,"down","--volumes","--remove-orphans","--timeout","2")
        assert self.stack.admin("state")["linked"]==[]
        self.backup=stack_cli.create_backup(self.install,self.config)
        self.clean.callback(self.backup.run,"down","--timeout","2","--volumes","--remove-orphans")
        self.clean.callback(self.stack.compose,"rm","--stop","--force","backend")
        self.initial_zip=stack_cli.prepare(self.install,self.tools,self.package)["chromium.zip"]
        for profile in self.profiles.values():
            ui.initialize_profile(self.binary,profile)
            devices.trust_test_roots(profile,[self.stack.c])
            devices.enable_chain_observation(profile)
        self.pins=devices.build.prepare(self.install)
        self.e["environment"]={"os":platform.platform(),"machine":platform.machine(),"python":platform.python_version(),
          "docker":self.docker("info","--format","{{.OperatingSystem}} {{.ServerVersion}}"),"compose":self.docker("compose","version","--short"),
          "image":self.docker("image","inspect",devices.build.stack.DIGEST,"--format","{{.Id}} {{.Os}}/{{.Architecture}}"),
          "node":call(["node","--version"]),"tls":"installation CA in isolated profiles; WebRequestSecurityInfo",
          "extensionPackage":self.initial_zip}
        self.e["installation"]=dict(pins=self.pins,identity=self.stack.c["identity"],backupConfig=self.backup.c)
        self.save()

    def enroll(self):
        s=self.stack
        a,b=self.browser("A"),self.browser("B")
        self.e["environment"]["chrome"]=a.version
        assert a.origin==b.origin and a.version==b.version
        self.extension=a.origin
        A,B=devices.info(a),devices.info(b)
        assert not A["profileExists"] and not B["profileExists"] and A["signing"]!=B["signing"]
        assert not any(v[k] for v in (A,B) for k in ("signExtractable","receiveExtractable"))
        self.A,self.B=A,B
        self.e["AC01"]={"preEnrollment":devices.database(s),"deviceA":A,"deviceB":B,"extension":self.extension}
        assert self.e["AC01"]["preEnrollment"]["vaults"]==[]
        grant=devices.control.control(s,"first-authorize",dict(owner="owner-fixture",key=A["key"],fingerprint=A["signing"],codes=s.admin("codes")))
        first=devices.act(a,"first",{"master":self.secret,"first-code":grant["grant"]})
        assert first["committed"] and first["vault"]==self.pins["vault"]
        public=ui.public_binding(a,self.secret,self.work/"public")
        self.url=stack_cli.operate("enable",self.install,self.tools,self.config,self.extension,public)
        self.e["AC01"]["first"]={"request":first["request"],"device":first["device"],"vault":first["vault"]}
        mgmt=ui.management_login(a,self.url,s,self.secret)
        self.e["AC01"]["firstManagement"]=mgmt.state()
        # Re-open the extension as the same physical profile after enabling the full backend.
        self.finish_browser(a)
        a=self.browser("A")
        pair=ui.pair(a,b,s,self.tools,self.secret)
        self.e["AC01"]["pair"]=pair
        mgmt=ui.management_login(a,self.url,s,self.secret)
        state=mgmt.state()
        database=devices.database(s)
        assert sorted((r["id"],r["state"]) for r in state["rows"])==sorted(map(tuple,database["devices"]))==sorted([(A["signing"],"active"),(B["signing"],"active")])
        assert state["scope"]=={"owner":"owner-fixture","deployment":self.pins["deployment"],"vault":self.pins["vault"]}
        status,listing=ui.management_api(mgmt,"/management/devices")
        assert status==200 and all(listing[k]==self.pins[k] for k in ("deployment","source","vault"))
        self.e["AC01"].update(management=state,managementResponse=listing,source=database,screenshot=mgmt.shot(self.out/"management.png"))
        expected=json.loads(self.backup.run("exec","-T","snapshot","/usr/bin/python3","-B","/app/checkpoint.py","expected"))
        assert expected["cut"]==0 and all(expected[k]==self.pins[k] for k in ("source","vault"))
        self.e["AC01"]["backupAtEnrollment"]=expected
        self.e["AC01"]["browserPins"]={}
        for side,br in (("A",a),("B",b)):
            ui.page(br,"devices.html")
            pin=br.js("chrome.storage.local.get('binding').then(v=>v.binding)")
            assert all(pin[k]==self.pins[k] for k in ("deployment","source","vault","caSha256","leafSha256"))
            self.e["AC01"]["browserPins"][side]=pin
        self.save()
        print("AC01 verified on the single Vault",flush=True)
        return a,b

    def writes(self,a,b):
        s=self.stack
        for br in (a,b):
            ui.page(br,"items.html")
            item.login(br,s,self.secret)
        item.action(a,"new-login")
        v1=ui.save_login(a,self.secret,self.logins[0])
        self.login_id=v1["id"]
        install_receipt=run_install(self.config,45,"install")
        assert install_receipt["cut"]==1
        selector='button[data-item="'+self.login_id+'"]'
        item.action(b,"refresh");item.action(b,"select",selector=selector)
        v2=ui.save_login(b,self.secret,self.logins[1])
        item.action(a,"close")
        first_read=len(a.tab.requests)
        item.action(a,"select",selector=selector)
        assert ui.read_login(a,self.secret,self.logins[1])==v2
        self.e["AC02"]={"loginWrites":[v1,v2],"AReadBeforeRebuild":v2,"backupFirstVersion":install_receipt}
        def online_reads(br,offset):
            return [dict(method=r["method"],path=urlsplit(r["url"]).path) for r in br.tab.requests[offset:]
                    if r["method"]=="GET" and urlsplit(r["url"]).path=="/items/"+self.login_id+"/record"]
        self.e["AC02"]["onlineReadBefore"]=online_reads(a,first_read)
        assert self.e["AC02"]["onlineReadBefore"]
        ui.page(a,"documents.html")
        writes=[]
        for path,expected,title in self.docs:
            files.select(a,path)
            row=files.action(a,"save",{**devices.inputs(s,self.secret),"title":title})
            assert "error" not in row,row
            files.same(row["file"],expected);writes.append(row)
        assert v1["version"]==writes[0]["version"]==1 and v2["version"]==writes[1]["version"]==2
        self.doc_id=writes[0]["id"]
        assert self.doc_id==writes[1]["id"] and self.doc_id!=self.login_id==v2["id"]
        self.e["AC02"]["documentWrites"]=writes
        self.e["AC02"]["sourceFeedBefore"]=item.verify_source(s)
        assert len(self.e["AC02"]["sourceFeedBefore"])==4
        self.finish_browser(a);self.finish_browser(b)
        self.e["AC02"]["before"]=topology(self.name,self.docker)
        stack_cli.operate("recreate",self.install,self.tools,self.config,self.extension)
        after=topology(self.name,self.docker);before=self.e["AC02"]["before"]
        assert set(before)==set(after)=={"backend","gateway","receiver","sms","email"}
        assert all(before[k]["container"]!=v["container"] and before[k]["volumes"]==v["volumes"] for k,v in after.items())
        assert item.verify_source(s)==self.e["AC02"]["sourceFeedBefore"]
        self.e["AC02"]["after"]=after
        a=self.browser("A");b=self.browser("B")
        assert devices.info(a)["signing"]==self.A["signing"] and devices.info(b)["signing"]==self.B["signing"]
        ui.page(a,"items.html");item.login(a,s,self.secret)
        later_read=len(a.tab.requests)
        item.action(a,"select",selector=selector)
        again=ui.read_login(a,self.secret,self.logins[1]);assert again==v2
        self.e["AC02"]["onlineReadAfter"]=online_reads(a,later_read)
        assert self.e["AC02"]["onlineReadAfter"]
        ui.page(a,"documents.html")
        folder=self.work/"online-download";files.download_dir(a,folder)
        doc=files.action(a,"read",{**devices.inputs(s,self.secret),"item":self.doc_id})
        assert doc.get("version")==2 and doc["item"]==self.doc_id and doc["fieldsSha256"]==digest(canonical({"title":self.docs[1][2]})),doc
        self.e["AC02"].update(loginAfterRebuild=again,documentAfterRebuild=doc,
                               downloadedAfterRebuild=files.downloaded(folder,self.docs[1][1]),bindingAfter=devices.build.prepare(self.install))
        assert self.e["AC02"]["bindingAfter"]==self.pins
        self.save()
        print("AC02 verified after stopping Chrome and recreating five containers",flush=True)
        return a,b


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path)
    p.add_argument("--chrome",type=Path,default=Path("C:/Program Files/Google/Chrome/Application/chrome.exe"))
    p.add_argument("--binaries",type=Path,default=ROOT/".trial/sp07-04-tools")
    args=p.parse_args()
    if args.output.exists() or not __debug__:p.error("use a new evidence directory and enable assertions")
    with ExitStack() as clean:
        t=Round(args,clean)
        print("Starting fresh local deployment",t.name,flush=True)
        t.start();a,b=t.enroll();a,b=t.writes(a,b)
        from recovery_steps import recovery
        recovery(t,a,b)
        from artifacts import collect
        collect(t)
    for name in (t.name,t.name+"-backup"):
        for cmd in (["ps","-aq"],["volume","ls","-q"],["network","ls","-q"]):
            assert not t.docker(*cmd,"--filter","label=com.docker.compose.project="+name)
    t.e.update(finished=now(),cleanup="verified no labelled containers, volumes or networks for either project")
    t.save()
    print("SP07-INT four AC complete",flush=True)


if __name__=="__main__":
    main()

