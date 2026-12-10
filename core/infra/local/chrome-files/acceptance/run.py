"""Run SP07-07 on a fresh Rancher project, dedicated real Chrome profile and synthetic files."""
import argparse
import base64
from contextlib import ExitStack
import hashlib
import importlib.util
import json
from pathlib import Path
import secrets
import sys
from tempfile import TemporaryDirectory
import time

HERE=Path(__file__).resolve().parent
LOCAL=HERE.parents[1]
ROOT=LOCAL.parents[2]
sys.path[:0]=[str(ROOT/"clients/chrome-plugin/tests"),str(HERE.parent)]
import devices as cd
import documents
from browser import Browser
sys.path[:0]=[str(LOCAL/"backup-deadline/acceptance"),str(LOCAL/"versioned-files")]
import verify
from file_client import open_version
from verifier_probe import ObservedVerifier
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
privacy_scan=load("sp0606_acceptance",LOCAL/"versioned-files/acceptance.py").privacy_scan
def audit(t):
    return json.loads(t.stack.compose("exec","-T","backend",verify.PY,"-Bc",
        "import json,sqlite3;d=sqlite3.connect('/data/enrollment.sqlite');print(json.dumps(d.execute('SELECT seq,item_id,version,operation_id,ciphertext_sha256 FROM item_backup_feed ORDER BY seq').fetchall()))"))
def dump(path,data):
    path.write_text(json.dumps(data,ensure_ascii=False,indent=2)+"\n",encoding="utf8",newline="\n")
def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def vector(folder,n,name,size,marker):
    sub=folder/str(n);sub.mkdir()
    p=sub/name
    with p.open("wb") as f:
        f.write(marker.encode()+b"\n"); f.truncate(size)
    return p,{"name":name,"length":size,"sha256":sha(p)}
def select(br,file):
    node=br.tab.call("DOM.getDocument")["root"]["nodeId"]
    field=br.tab.call("DOM.querySelector",{"nodeId":node,"selector":"#selected"})["nodeId"]
    br.tab.call("DOM.setFileInputFiles",{"nodeId":field,"files":[str(file)]})
    assert br.js("document.getElementById('selected').files[0].size")==file.stat().st_size
def action(br,name,fields=None):
    br.js("""((f,btn)=>{for(const [id,v] of Object.entries(f))document.getElementById(id).value=v;
      document.getElementById('result').textContent='';document.getElementById(btn).click();})(%s,%s)"""%(json.dumps(fields or {}),json.dumps(name)))
    value=verify.until(lambda:br.js("document.getElementById('result').textContent"),name,130)
    return json.loads(value)
def doc_page(binary,profile,ext,online):
    br=Browser(binary,profile,ext).__enter__()
    try:
        br.visit(br.origin+"/documents.html")
        if online:
            verify.until(lambda:br.js("!document.getElementById('check').disabled"),"binding initialization")
            br.js("document.getElementById('check').click()")
            verify.until(lambda:br.js("document.getElementById('status').dataset.state==='verified'"),"live binding")
        return br
    except BaseException:
        br.__exit__();raise
def download_dir(br,folder):
    folder.mkdir()
    br.browser.call("Browser.setDownloadBehavior",{"behavior":"allow","downloadPath":str(folder)})
def downloaded(folder,answer):
    file=folder/answer["name"]
    verify.until(lambda:file.is_file() and file.stat().st_size==answer["length"],"native Chrome download",80)
    found={"name":file.name,"length":file.stat().st_size,"sha256":sha(file)}
    assert found==answer,(found,answer)
    return found
def same(file,answer):
    assert {k:file[k] for k in answer}==answer,(file,answer)
def run(folder,binary,bins,out):
    runid=secrets.token_hex(6); name="kg-sp0707-"+runid
    markers=["file-name-"+runid,"sample-one-"+runid,"sample-two-"+runid,"sample-limit-"+runid,"sample-over-"+runid]
    names=[markers[0]+".bin"]*2+["limit.bin","over.bin"]
    size=100*1024**2
    vectors=[vector(folder,i,n,s,m) for i,(n,s,m) in enumerate(zip(names,[1234,7901,size,size+1],markers[1:]),1)]
    e={"story":"SP07-07","run":runid,"started":verify.utc(),"answers":[v[1] for v in vectors]}
    oracle=folder/"expected-files.json"
    dump(oracle,{"run":runid,"prepared":e["started"],"answers":e["answers"]})
    e["oracleSha256"]=sha(oracle)
    print("Prepared independent file hashes",flush=True)
    with ExitStack() as clean:
        t=verify.Round(folder,"chrome",clean);t.project=name;t.study["sourceProject"]=name;t.prepare()
        project=t.stack; install=folder/"install"; target=folder/"plugin"; ext=(target/"chromium").resolve()
        e.update(engine=t.study["engine"],image=t.study["image"],source=t.study["scope"],volume=t.c["volume"],project=name)
        cd.control.enable(install,bins,target)
        clean.callback(cd.control.compose,project,bins,"down","--timeout","2","-v","--remove-orphans")
        profile=folder/"chrome"
        cd.initialize_profile(binary,profile);cd.trust_test_roots(profile,[t.c]);cd.enable_chain_observation(profile)
        trust=cd.control.control(project,"device-pair-trust",{})
        t.owner.login(project.admin("codes"));cd.sponsor.setup(t.owner,t.secret,trust,bins)
        br=cd.open_page(binary,profile,ext)
        try:
            e["chrome"]=br.version;extension=br.origin; signer=cd.info(br)
            started=cd.act(br,"start",{"master":t.secret},output="out");req=started["request"]
            for channel in ("sms","email"):
                row=cd.act(br,"check-"+channel,{channel:cd.receive(project,bins,channel,req)},output="out")
                assert row["verified"]
            assert cd.act(br,"complete",output="out")["state"]=="pending"
            t.owner.login(project.admin("codes"))
            decision=cd.sponsor.approve(t.owner,t.secret,req,signer["signing"],signer["recipient"])
            assert cd.act(br,"receive-key",{"master":t.secret,"delivery-approval":decision["approval"]},output="delivery-out")["state"]=="completed"
            e["device"]=cd.info(br);assert not e["device"]["signExtractable"] and e["device"]["profileExists"]
            der=br.js("""(async()=>{const {loadProfile}=await import('./profile.js'),p=await loadProfile();
              return btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey('spki',p.device.publicKey))));})()""")
        finally:br.__exit__()
        print("Enrolled dedicated Chrome profile",flush=True)
        e["package"]=documents.enable(install,bins,extension,target,markers=markers)["chromium.zip"]
        sys.modules["sp0707_runner"]=sys.modules[__name__]
        checks=load("sp0707_checks",HERE/"exercise.py")
        checks.verify_files(t,folder,markers,vectors,binary,profile,target,extension,der,clean,e)
    e["finished"]=verify.utc()
    e["cleanup"]={k:verify.command(verify.DOCKER+a+["--filter","label=com.docker.compose.project="+name]).splitlines() for k,a in
                    [("containers",["ps","-aq"]),("volumes",["volume","ls","-q"]),("networks",["network","ls","-q"])]}
    assert all(not v for v in e["cleanup"].values())
    if json.loads(oracle.read_bytes())["answers"]!=e["answers"] or sha(oracle)!=e["oracleSha256"]:
        raise ValueError("precommitted input answers changed")
    (out/"expected-files.json").write_bytes(oracle.read_bytes())
    dump(out/"run.json",e)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--chrome",type=Path,default=Path("C:/Program Files/Google/Chrome/Application/chrome.exe"))
    p.add_argument("--tools",type=Path,default=ROOT/".trial/sp07-04-tools")
    p.add_argument("--output",type=Path,default=ROOT/"docs/reports/sp07-07")
    args=p.parse_args();args.output.mkdir(exist_ok=True,parents=True)
    with TemporaryDirectory(dir=ROOT/".trial",prefix="chrome-files-",ignore_cleanup_errors=True) as tmp:
        run(Path(tmp),str(args.chrome),args.tools,args.output)

