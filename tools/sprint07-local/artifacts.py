"""Record only public build inputs and the deployment-specific, public Chrome bundles."""
import json
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
from browser_steps import ROOT, LOCAL, digest, files
from urllib.parse import urlsplit


def collect(t):
    e=t.e["AC04"]={}
    public=t.out/"public-artifacts.zip"
    manifest=json.loads((t.ext/"manifest.json").read_bytes())
    reader=json.loads((t.ext/"reader-trust.json").read_bytes())
    assert manifest["version"] and reader["device"]==t.A["signing"]
    allowed={t.pins["origin"],reader["authority"]}
    counts=t.observed
    assert set(counts)==allowed and all(urlsplit(u).hostname=="127.0.0.1" for u in counts),counts
    endpoints=[dict(role=role,bindings=port) for role,container in t.e["AC02"]["after"].items()
               for ports in container["ports"].values() for port in ports or []]
    assert endpoints and all(r["bindings"]["HostIp"]=="127.0.0.1" for r in endpoints)
    assert all(v["network"]=="none" for v in t.e["AC03"]["backup"].values())
    members={"online/chromium.zip":t.work/"initial.zip","recovery/chromium.zip":t.package/"chromium.zip",
             "tools/linux-amd64/authority":t.tools/"authority","management-public.json":t.install/"management-public.json"}
    for version,(path,answer,_) in enumerate(t.docs,1):
        members[f"synthetic/v{version}/original.bin"]=path
        members[f"synthetic/v{version}/restored.bin"]=t.work/("restored-"+str(version+2))/answer["name"]
    with ZipFile(public,"x",compression=ZIP_DEFLATED) as z:
        for name,p in members.items():z.write(p,name)
    chrome_inventory={}
    for kind,p in (("online",t.work/"initial.zip"),("recovery",t.package/"chromium.zip")):
        with ZipFile(p) as z:
            chrome_inventory[kind]={name:digest(z.read(name)) for name in z.namelist()}
    chrome_file=t.out/"chrome-inventory.json"
    chrome_file.write_text(json.dumps(chrome_inventory,sort_keys=True,indent=2)+"\n",encoding="utf8",newline="\n")
    inputs={}
    for folder in (LOCAL,ROOT/"clients/chrome-plugin",ROOT/"clients/shared",ROOT/"clients/disaster-restore",ROOT/"clients/local-web",
                   ROOT/"core/auth",ROOT/"core/network",ROOT/"core/enrollment",ROOT/"core/server",ROOT/"core/recovery/proof-lab",ROOT/"tools/backup-restore",
                   ROOT/"tools/sprint07-local"):
        for p in folder.rglob("*"):
            if p.is_file() and p.suffix in {".py",".js",".mjs",".cjs",".html",".css",".yaml",".go",".mod",".sum"}:
                inputs[p.relative_to(ROOT).as_posix()]=digest(p.read_bytes().replace(b"\r\n",b"\n"))
    source=t.out/"source-inventory.json"
    source.write_text(json.dumps(inputs,sort_keys=True,indent=2)+"\n",encoding="utf8",newline="\n")
    e.update(archive=public.name,sha256=files.sha(public),members={name:files.sha(p) for name,p in members.items()},
             sourceInventory=files.sha(source),sourceFiles=len(inputs),chromeInventory=files.sha(chrome_file),extensionManifest=manifest,management=t.url,
             observedHttpOrigins=counts,publishedSourcePorts=endpoints,readerOrigin=reader["authority"],
             readerVerifierPublic=reader["verifierPublic"],archivePublic=reader["archivePublic"],
             readerSelection=t.e["AC03"]["archiveSelection"])
    assert e["members"]["online/chromium.zip"]==t.initial_zip and e["members"]["recovery/chromium.zip"]==t.e["AC03"]["readerPackage"]
    print("AC04 public artifact archive and loopback application origins verified",flush=True)

