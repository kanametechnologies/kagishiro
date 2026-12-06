"""Run the actual trial pages against fresh Rancher sources and the SP04-07 destination/worker."""
import argparse
import hashlib
import importlib.util
import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DEST = ROOT / "core/infra/local/backup-destination"
WORKER = DEST.parent / "backup-worker"
module_spec = importlib.util.spec_from_file_location("accepted_events", HERE.parent / "backup-events/verify.py")
events = importlib.util.module_from_spec(module_spec)
module_spec.loader.exec_module(events)
PY = events.PYTHON


def control(spec, op):
    cfg = json.loads(Path(spec).read_text(encoding="utf-8"))
    env = {**os.environ, **cfg["env"]}
    def run(*cmd):
        p = subprocess.run(list(map(str,cmd)), capture_output=True, env=env)
        if p.returncode:
            raise RuntimeError(f"Rancher command {cmd[:3]} failed: {p.stderr.decode(errors='replace')[-900:]}")
        return p.stdout.decode().strip()
    def sql(query):
        return json.loads(run("docker","exec",cfg["source"],PY,"-Bc",
            "import sys,sqlite3,json; c=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True); print(json.dumps(c.execute(sys.argv[2]).fetchall()))",
            cfg["db"],query))
    stack = ["docker","compose","-p",cfg["project"],"-f",DEST/"compose.yaml","-f",WORKER/"compose.yaml"]
    if op == "start-backup":
        env["SOURCE_ID"] = sql("SELECT source_id FROM item_backup_cut")[0][0]
        env["VAULT_ID"] = sql("SELECT " + ("result" if cfg["web"] else "vault") + " FROM vaults")[0][0]
        cfg["env"].update({k:env[k] for k in ("SOURCE_ID","VAULT_ID")})
        Path(spec).write_text(json.dumps(cfg),encoding="utf-8")
        run(*stack,"up","-d","--wait","destination","reader","worker")
        return {}
    if op in ("disconnect","reconnect"):
        run(*stack,"stop" if op=="disconnect" else "start","destination")
        return {}
    if op == "codes":
        return json.loads(run("docker","exec",cfg["source"],PY,"-B","/app/core/infra/local/rancher/runtime.py","codes"))
    if op in ("full","normal"):
        run("docker","exec",cfg["source"],PY,"-Bc",
            "from pathlib import Path;import sys;p=Path('/tmp/sp04-event-fault');p.write_text(sys.argv[1])",op)
        return {}
    if op == "source":
        return sql("SELECT item_id,version,operation_id,sha256 FROM item_versions ORDER BY rowid")
    if op == "reader":
        return json.loads(run(*stack,"exec","-T","reader",PY,"-B","reader.py"))
    if op == "end":
        run(*stack,"down","--volumes")
        return {}
    raise ValueError(op)


def sources():
    files=[*(ROOT/"clients/local-web").glob("*.js"),*(ROOT/"clients/shared/vault-editor").glob("*.js"),
           ROOT/"clients/shared/vault-editor/build.py",ROOT/"clients/shared/lifecycle/browser.mjs",
           ROOT/"clients/local-web/index.html",ROOT/"clients/shared/vault-editor/index.html",
           ROOT/"core/infra/local/web-demo/server.py",ROOT/"core/infra/local/rancher/trial.py",
           ROOT/"core/server/items/entrypoint.py",ROOT/"core/server/items/store.py",WORKER/"worker.py",DEST/"store.py",
           HERE/"verify.py",HERE/"browser.mjs",HERE/"site.py"]
    return {f.relative_to(ROOT).as_posix():hashlib.sha256(f.read_bytes().replace(b"\r\n",b"\n")).hexdigest() for f in files}


def verify(args):
    fingerprints=sources()
    evidence=args.evidence.resolve()
    screenshot=evidence.with_suffix(".png")
    if evidence.exists() or screenshot.exists(): raise ValueError("use a fresh evidence and screenshot path")
    evidence.parent.mkdir(parents=True, exist_ok=True)
    web=args.browser=="web"
    with tempfile.TemporaryDirectory(prefix=".kg-status-", dir=ROOT) as tmp:
        tmp=Path(tmp)
        p=events.Project(tmp,"web" if web else "extension",ROOT,events.random_port())
        # Retain the accepted fault fixture and mount only this run's progress in its source.
        backup_project="kg-status-backup-"+secrets.token_hex(6)
        progress=backup_project+"_progress"
        site_port=events.random_port()
        value=secrets.token_urlsafe(24)
        overlay=json.loads(p.overlay.read_text(encoding="utf-8"))
        overlay["volumes"]={"status-progress":{"name":progress,"external":True}}
        svc=overlay["services"][p.service]
        svc["volumes"].append("status-progress:/backup-progress:ro")
        overlay["services"]["synthetic-site"]={"image":events.IMAGE,"pull_policy":"never",
           "read_only":True,"cap_drop":["ALL"],"security_opt":["no-new-privileges:true"],
           "ports":[f"127.0.0.1:{site_port}:8099"],"command":[PY,"-B","/site.py"],
           "environment":{"EXPECTED_DIGEST":hashlib.sha256(value.encode()).hexdigest()},
           "volumes":[{"type":"bind","source":str(HERE/"site.py"),"target":"/site.py","read_only":True}]}
        p.overlay.write_text(json.dumps(overlay),encoding="utf-8")
        cfgfile=tmp/"stack.json"
        assert not p.run("docker","volume","ls","-q","--filter","name="+progress)
        assert "Rancher Desktop" in p.run("docker","info","--format","{{.OperatingSystem}}")
        p.run("docker","volume","create","--label","com.docker.compose.project="+backup_project,
              "--label","com.docker.compose.volume=progress",progress)
        try:
            p.start()
            p.sql("ALTER TABLE item_backup_events ADD COLUMN test_padding BLOB")
            profile=tmp/"profile";profile.mkdir()
            build=tmp/"build";pin=None
            if not web:
                subprocess.run([sys.executable,"-B",ROOT/"clients/shared/vault-editor/build.py",build,
                                "--origin",p.origin,"--integrated"],check=True)
                pin=events.leaf_pin(p.trust,p.port)
                if args.browser=="firefox":
                    subprocess.run([sys.executable,"-B",HERE.parent/"sprint04-trial/firefox_trust.py",profile,
                                    "C:/Program Files/Mozilla Firefox/firefox.exe"],input=p.trust["caPem"].encode(),check=True)
            cfg={"project":backup_project,"web":web,"source":p.cid,"db":p.db,"env":{
                "SOURCE_VOLUME":p.project+"_vault","SOURCE_DB_FILE":Path(p.db).name,"SOURCE_ID":"awaiting-enrollment",
                "VAULT_ID":"awaiting-enrollment","KAGISHIRO_LOCAL_IMAGE":events.IMAGE}}
            cfgfile.write_text(json.dumps(cfg),encoding="utf-8")
            data={"stack":str(cfgfile),"origin":p.origin,"site":f"http://127.0.0.1:{site_port}",
                  "profile":str(profile),"build":str(build),"pin":pin,"sitePassword":value,
                  "browser":args.browser,"screen":str(tmp/"status.png")}
            proc=subprocess.run(["node",HERE/"browser.mjs"],input=json.dumps(data).encode(),stdout=subprocess.PIPE)
            if proc.returncode: raise RuntimeError("browser acceptance failed")
            result=json.loads(proc.stdout)
            if sources()!=fingerprints: raise RuntimeError("acceptance inputs changed during run")
            result.update(story="SP04-09",sourceProject=p.project,backupProject=backup_project,
                          image=events.IMAGE_ID,releaseSources=fingerprints)
        finally:
            if cfgfile.exists(): control(cfgfile,"end")
            p.command("down","--volumes")
            if p.run("docker","volume","ls","-q","--filter","name="+progress):
                p.run("docker","volume","rm",progress)
        result["cleaned"]=not bool(p.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+p.project))
        assert result["cleaned"]
        with screenshot.open("xb") as out: out.write((tmp/"status.png").read_bytes())
    with evidence.open("x",encoding="utf-8") as out:
        json.dump(result,out,ensure_ascii=False,indent=2);out.write("\n")


if __name__=="__main__":
    if sys.argv[1:2]==["control"]:
        print(json.dumps(control(*sys.argv[2:])));sys.exit()
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("browser",choices=["web","chrome","firefox"])
    parser.add_argument("evidence",type=Path)
    verify(parser.parse_args())
