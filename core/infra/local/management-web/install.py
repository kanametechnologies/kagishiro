"""Add the trusted local management UI to an SP07-04 deployment and its existing Chrome package."""
import argparse
import base64
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"chrome-devices"))
import control
from bundle import extend_package
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from sponsor import proof_public, thumbprint


def prepare(target):
    package=target/"chromium"
    pins=json.loads((package/"deployment.json").read_bytes())
    control.binding.verify_pins(pins)
    manifest=json.loads((package/"manifest.json").read_bytes())
    if manifest.get("background",{}).get("service_worker") not in ("open-devices.js","management-background.js"):
        raise ValueError("expected the original Chrome device package")
    css=(HERE/"web/style.css").read_bytes()
    sources=control.PLUGIN/"management"
    additions={name:(sources/name).read_bytes() for name in ("approve-management.html","approval.js")}
    additions.update({"management.css":css,"management-bridge.js":(sources/"bridge.js").read_bytes(),
                      "management-background.js":(sources/"background.js").read_bytes(),
                      "management-origin.js":("const KG_MANAGEMENT_ORIGIN="+json.dumps(pins["origin"])+";\n").encode()})
    section=(package/"devices.html").read_text("utf8")
    link='<p><a href="approve-management.html#setup">設定本機管理登入</a></p>'
    additions["devices.html"]=(section if link in section else section.replace('<h2>目前設備</h2>','<h2>目前設備</h2>'+link,1)).encode()
    manifest["background"]={"service_worker":"management-background.js"}
    rule={"matches":["https://127.0.0.1/manage/*"],"js":["management-origin.js","management-bridge.js"],
          "run_at":"document_start","all_frames":False}
    scripts=manifest.setdefault("content_scripts",[])
    if rule not in scripts:scripts.append(rule)
    return extend_package(target,additions,manifest=manifest)


def composition(project,binaries,pin,extra=(),environment=None):
    pair=control.ROOT/"core/enrollment/pair-request"
    paths=[*control.binding.stack.FILES,HERE.parent/"chrome-binding/compose.yaml",pair/"compose.yaml",
           HERE.parent/"chrome-devices/compose.yaml",HERE.parent/"management-login/compose.yaml",HERE/"compose.yaml",*extra]
    cmd=project.docker+["compose","-p",project.c["project"]]
    for path in paths:cmd.extend(["-f",str(path)])
    env={**project.env,"PAIR_SOURCE":str(pair),"PAIR_AUTHORITY":str((binaries/"authority").resolve()),
         "KG_MANAGEMENT_BINDING":str(pin.resolve()),**(environment or {})}
    return lambda *args:control.binding.stack.call(cmd+list(args),env=env)


def enable(installation,binaries,public,extra=(),environment=None):
    project=control.binding.stack.Stack(json.loads((installation/"deployment.json").read_bytes()))
    pins=control.binding.prepare(installation)
    data=json.loads(public.read_bytes())
    first,=project.admin("state")["linked"]
    binding=data["binding"]
    pub=proof_public(binding["deviceKey"])
    expected={"schema":"kg-management-install-v1","device":first["publicKeyJkt"],"owner":first["subject"],
              **{k:pins[k] for k in ("vault","source","deployment")}}
    if (set(data)!={"binding","deviceSignature"} or set(binding)!=set(expected)|{"deviceKey","policyKey"}
        or any(binding[k]!=v for k,v in expected.items()) or thumbprint(pub)!=expected["device"]):
        raise ValueError("different installation or first device")
    proof_public(binding["policyKey"])
    sig=base64.b64decode(data["deviceSignature"]+"==",altchars=b"-_",validate=True)
    if len(sig)!=64:raise ValueError("invalid signature")
    msg=json.dumps(binding,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
    pub.verify(encode_dss_signature(int.from_bytes(sig[:32],"big"),int.from_bytes(sig[32:],"big")),
               msg,ec.ECDSA(hashes.SHA256()))
    pin=installation/"management-public.json"
    if pin.exists() and json.loads(pin.read_bytes())["binding"]!=binding:
        raise ValueError("preserve current installation binding")
    compose=composition(project,binaries,pin,extra,environment)
    cid=project.compose("ps","-q","backend")
    current=control.binding.stack.call(project.docker+["inspect",cid,"--format",'{{index .Config.Labels "com.docker.compose.config-hash"}}'])
    if current not in {v.split()[-1] for v in (control.compose(project,binaries,"config","--hash","backend"),
                                               compose("config","--hash","backend"))}:
        raise ValueError("compose with the installation's existing backend features before activation")
    if not pin.exists():
        with NamedTemporaryFile(dir=installation,delete=False) as out:
            out.write(control.binding.json_bytes(data))
        try:
            os.link(out.name,pin)
        finally:
            Path(out.name).unlink()
    compose("up","-d","--no-deps","--wait","backend")
    if control.binding.prepare(installation)!=pins:raise ValueError("retained identity changed")
    return pins["origin"]+"/manage/"


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cmds=cli.add_subparsers(dest="cmd",required=True)
    cmds.add_parser("prepare").add_argument("package",type=Path)
    activate=cmds.add_parser("enable")
    for name in ("installation","binaries","signed_public"):activate.add_argument(name,type=Path)
    a=cli.parse_args()
    print(prepare(a.package)["chromium.zip"] if a.cmd=="prepare" else enable(a.installation,a.binaries,a.signed_public))
