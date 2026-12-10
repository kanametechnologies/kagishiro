"""Measure SP07-01 with two disposable projects through their real loopback TLS gateways."""
import argparse
import base64
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from enable import Client, Stack, bind, call, jwk, overlay, policy, material, profile_file, provision, wire
from owner_client import checked, confirm, rpc
from client import decode, packet, password_key
import jwt
from cryptography.hazmat.primitives import serialization


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def script(stack, code, *args):
    return stack.compose("exec","-T","backend","/usr/bin/python3","-Bc",code,*args)


class ObservedClient(Client):
    def __init__(self, *args, trace, **kwargs):
        super().__init__(*args, **kwargs)
        self.trace = trace

    def request(self, method, path, body=None, headers=None):
        self.trace["requests"].append(wire([method,path,body,self.cookie,headers or {}]))
        result = super().request(method,path,body,headers)
        if self.cookie:
            self.trace["handles"].add(self.cookie.partition("=")[2])
        if (headers or {}).get("X-Kagishiro-Page"):
            self.trace["handles"].add(headers["X-Kagishiro-Page"])
        if "access_token" in result[1]:
            self.trace["handles"].add(result[1]["access_token"])
        return result


class Rig:
    def __init__(self, home, label, cleanup, trace):
        self.home, self.trace = home/label, trace
        self.home.mkdir()
        self.project = "kg-sp0701-"+secrets.token_hex(6)
        with socket.socket() as s:
            s.bind(("127.0.0.1",0))
            port=s.getsockname()[1]
        print("SP07-01",label,"installing",self.project,flush=True)
        dest=self.home/"install"
        install=HERE.parents[1]/"persistent-stack/stack.py"
        call([sys.executable,"-B",str(install),"install",str(dest),"--project",self.project,"--port",str(port)])
        cfg=json.loads((dest/"deployment.json").read_bytes())
        self.cfg, self.stack=cfg,Stack(cfg)
        cleanup.callback(self.clean)
        self.secret=secrets.token_urlsafe(30)
        self.profile_path=self.home/"owner.enc"
        self.profile,self.vault=profile_file(self.profile_path,self.secret,cfg,True)
        self.device=self.new_client()
        self.device.enroll(self.stack.admin("codes"))
        self.key=self.home/"confirmation.wrapped"
        self.pin=dest/"management-public.json"
        provision(self.key,self.profile,self.device,self.secret)
        bind(self.device,self.secret,self.key,self.pin)
        self.clock=int(time.time())
        self.cmd=overlay(self.stack,self.pin,[HERE/"compose.yaml"])
        self.cmd("up","-d","--wait","--no-deps","backend")
        self.tick(self.clock)
        self.device.login(self.stack.admin("codes"))
        self.engine=call(self.stack.docker+["info","--format","{{.OperatingSystem}} {{.ServerVersion}}"])
        self.topology=self.stack.status()

    def new_client(self, profile=None, raw=None):
        return ObservedClient(self.cfg,profile or self.profile,self.vault if raw is None else raw,
                              self.cfg["caPem"],trace=self.trace)

    def clean(self):
        assert self.stack.c["project"]==self.project and self.project.startswith("kg-sp0701-")
        self.stack.compose("down","--volumes","--remove-orphans")

    def tick(self,value):
        self.clock=value
        script(self.stack,"from pathlib import Path; import sys; Path('/tmp/sp07-01-managed-clock').write_text(sys.argv[1])",str(value))

    def count(self):
        return self.stack.admin("sp07-evidence-counts")

    def flow(self):
        self.page=self.new_client()
        self.request=checked(rpc(self.page,"start",{}))["request"]
        self.challenge=checked(rpc(self.device,"challenge",{"request":self.request},authorized=True))["challenge"]

    def sign(self):
        return confirm(self.challenge,self.device,self.request,self.secret,self.key,now=self.clock)

    def send_proof(self, proof):
        return rpc(self.device,"confirm",dict(request=self.request,proof=proof),authorized=True)

    def claim(self):
        return rpc(self.page,"claim",{"request":self.request})

    def open(self):
        self.flow()
        checked(self.send_proof(self.sign()))
        return checked(self.claim())


def assert_refused(reply):
    status,body=reply
    assert status in (401,403) and "devices" not in body and "issued" not in body, (status,body.keys())
    return {"http":status,"reason":body.get("error"),"devicesDelivered":0}


def seed_paired(rig):
    profile,raw=profile_file(rig.home/"synthetic-second.enc",rig.secret,rig.cfg,True)
    second=rig.new_client(profile,raw)
    public=second.key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.CompressedPoint).hex()
    code="""
import sqlite3,sys
db=sqlite3.connect('/data/enrollment.sqlite')
db.execute("ATTACH DATABASE '/registry/devices.sqlite' AS registry")
db.execute('BEGIN IMMEDIATE')
row,=db.execute('SELECT result FROM vaults')
db.execute("INSERT INTO registry.devices VALUES(?,?,?,CURRENT_TIMESTAMP,NULL,'active')",(sys.argv[1],'Synthetic B','fixture'))
db.execute('INSERT INTO paired_devices VALUES(?,?,?,?,?,1)',(sys.argv[1],bytes.fromhex(sys.argv[2]),sys.argv[1],row[0],'synthetic-previous-pair'))
db.commit()
"""
    script(rig.stack,code,second.device,public)
    second.login(rig.stack.admin("codes"))
    return second


def case(e,rig,label,fn):
    before=rig.count()
    reply=fn()
    record=assert_refused(reply)
    after=rig.count()
    assert before==after
    e["denials"][label]={"before":before,"after":after,**record}


def scan(rigs):
    material_markers=set()
    log_markers=set()
    data=[]
    logs=[]
    bindings=[]
    for rig in rigs:
        wrapped=json.loads(rig.key.read_bytes())
        head=rig.profile["header"]
        der=packet(head,"policy-proof","device",1,decode(rig.profile["material"]),password_key(rig.secret,decode(head[-1])),
                   existing={**wrapped["wrapped"],"purpose":"policy-proof","id":"device","revision":1})
        private=serialization.load_der_private_key(der,password=None)
        assert jwk(private.public_key())==wrapped["publicKey"]
        def forms(raw):
            return {raw,base64.b64encode(raw),base64.urlsafe_b64encode(raw).rstrip(b"="),raw.hex().encode()}
        material_markers.add(rig.secret.encode())
        for raw in (der,rig.vault,private.private_numbers().private_value.to_bytes(32,"big")):
            material_markers.update(forms(raw))
        fetch="""
import base64,json
from pathlib import Path
dbs={}
for base in ('/registry','/data','/continuity'):
    for p in Path(base).rglob('*'):
        if p.is_file() and not p.is_symlink() and (p.suffix in ('.db','.sqlite') or p.name.endswith(('-wal','-shm','-journal'))):
            dbs[str(p)]=base64.b64encode(p.read_bytes()).decode()
print(json.dumps(dbs))
"""
        raw=json.loads(script(rig.stack,fetch))
        assert "/registry/devices.sqlite" in raw and "/data/enrollment.sqlite" in raw
        data.extend(base64.b64decode(x) for x in raw.values())
        logs.append(rig.stack.compose("logs","--no-color","backend","gateway","receiver").encode())
        cert=json.loads(rig.pin.read_bytes())
        assert "d" not in cert["binding"]["policyKey"] and "d" not in cert["binding"]["deviceKey"]
        bindings.append({"project":rig.project,"publicBindingSha256":sha(wire(cert["binding"])),
                         "fields":sorted(cert["binding"]),"databaseFiles":sorted(raw)})
    req=rigs[0].trace["requests"]
    log_markers={v.encode() for v in rigs[0].trace["handles"] if v}
    def summary(group,markers):
        hits=sum(1 for blob in group for mark in markers if mark in blob)
        assert not hits
        return dict(samples=len(group),bytes=sum(map(len,group)),markers=len(markers),matches=hits)
    return {"requests":summary(req,material_markers),"database":summary(data,material_markers),
            "logs":summary(logs,material_markers),"logSessionCredentials":summary(logs,log_markers),
            "bindings":bindings}


def measure(folder):
    trace={"requests":[],"handles":set()}
    e={"story":"SP07-01","started":datetime.now(timezone.utc).isoformat(),"denials":{},
       "sourcesSha256LF":{p.relative_to(HERE.parent).as_posix():sha(p.read_bytes().replace(b"\r\n",b"\n"))
                          for p in HERE.parent.rglob("*") if p.suffix in (".py",".yaml")}}
    with ExitStack() as stack:
        a=Rig(folder,"alpha",stack,trace)
        b=Rig(folder,"beta",stack,trace)
        e["environment"]=[{"project":r.project,"scope":r.cfg["identity"],"engine":r.engine,"image":r.topology["image"],
                           "gatewayPorts":next(s["ports"] for s in r.topology["topology"] if s["role"]=="gateway")}
                          for r in (a,b)]
        assert a.cfg["vault"]!=b.cfg["vault"]
        second=seed_paired(a)
        t0=a.clock
        print("SP07-01 checking authorized flow and denials",flush=True)
        a.page=a.new_client()
        a.request=checked(rpc(a.page,"start",{}))["request"]
        a.tick(t0+3)
        a.challenge=checked(rpc(a.device,"challenge",{"request":a.request},authorized=True))["challenge"]
        t0=a.clock
        before=a.count()
        a.tick(t0+59)
        proof=a.sign()
        checked(a.send_proof(proof))
        case(e,a,"challenge-replay-before-claim",lambda:a.send_proof(proof))
        outsider=a.new_client()
        case(e,a,"other-page-claim",lambda:rpc(outsider,"claim",{"request":a.request}))
        receipt=checked(a.claim())
        assert receipt["expires"]-receipt["issued"]==900
        case(e,a,"repeated-claim",a.claim)
        listing=checked(rpc(a.page,"devices"))
        assert listing["deployment"]==a.cfg["identity"]["deployment"] and listing["vault"]==a.cfg["vault"]
        assert {r["id"] for r in listing["devices"]}=={a.device.device,second.device}
        assert [r["id"] for r in listing["devices"] if r["current"]]==[a.device.device]
        assert a.count()==dict(sessions=before["sessions"]+1,listResponses=before["listResponses"]+1)
        e["positive"]={"issuedAt59":receipt,"challengePublic":a.challenge[:8],"pageDigest":a.challenge[8],
                       "oidcSessionDigest":a.challenge[9],"challengeExpires":a.challenge[10],
                       "nonceSha256":sha(a.challenge[11].encode()),"deviceList":listing,"before":before,"after":a.count()}
        outsider.cookie=a.page.cookie
        case(e,a,"cookie-without-origin-bound-tab",lambda:rpc(outsider,"devices"))
        outsider.cookie=None
        old=a.page.cookie
        e["logout"]={"response":checked(rpc(a.page,"logout",{}))}
        a.page.cookie=old
        e["logout"]["oldSession"]=assert_refused(rpc(a.page,"devices"))
        assert a.count()==e["positive"]["after"]
        e["logout"]["fresh"]=a.open()
        # The same secondary client has a valid daily identity/MFA/device session, but no installed admin key binding.
        a.flow()
        case(e,a,"authorized-unbound-device",lambda:rpc(second,"challenge",{"request":a.request},authorized=True))
        case(e,a,"daily-token-only",lambda:rpc(a.device,"devices",authorized=True))
        case(e,a,"missing-session-and-proof",lambda:rpc(outsider,"challenge",{"request":a.request}))
        case(e,a,"legacy-portal-login-only",lambda:outsider.request("POST","/login",
                {**a.stack.admin("codes"),"device":a.device.device}))
        no_mfa=a.stack.admin("codes")
        case(e,a,"missing-identity-mfa",lambda:outsider.request("POST","/identity/login",
                dict(ownerCode=no_mfa["ownerCode"],device=a.device.device)))
        try:
            confirm(a.challenge,a.device,a.request,a.secret+"!",a.key,now=a.clock)
        except ValueError as exc:
            assert str(exc)=="local-password-confirmation"
        else: raise AssertionError("wrong password signed")
        case(e,a,"wrong-password-no-proof",a.claim)
        alt=a.challenge.copy()
        alt[6]="manual-backup"
        misuse=policy("sign",a.secret,{**material(a.profile),"policyKey":json.loads(a.key.read_bytes())},alt)
        case(e,a,"other-purpose",lambda:a.send_proof(misuse))
        b.flow()
        foreign=b.sign()
        case(e,a,"foreign-deployment",lambda:a.send_proof(foreign))
        checked(a.send_proof(a.sign()))
        assert a.stack.admin("sp07-expire-confirmed-mfa") == {"expired":True}
        case(e,a,"mfa-expired-after-confirm-before-claim",a.claim)
        a.device.login(a.stack.admin("codes"))
        a.flow()
        # Reauthentication of the same device cannot finish the previous OIDC session's challenge.
        oldproof=a.sign()
        a.device.login(a.stack.admin("codes"))
        case(e,a,"different-oidc-session",lambda:a.send_proof(oldproof))
        a.flow()
        expired=a.sign()
        epoch=a.clock
        a.tick(epoch+60)
        case(e,a,"challenge-at-60",lambda:a.send_proof(expired))
        e["challengeBoundary"]={"issued":epoch,"deadline":a.challenge[10],"checked":a.clock,"seconds":60}
        assert a.clock==a.challenge[10]
        print("SP07-01 checking session boundaries and live revocation",flush=True)
        receipt=a.open()
        a.tick(receipt["issued"]+899)
        assert len(checked(rpc(a.page,"devices"))["devices"])==2
        a.tick(receipt["issued"]+900)
        e["expiry"]={"receipt":receipt,"at899":200,"at900":assert_refused(rpc(a.page,"devices")),"newReceipt":a.open()}
        # Use the existing signed revocation API through the real Gateway. The new management credential gates it too.
        active=a.page.cookie
        gate={"X-Kagishiro-Page":a.page.management_page}
        a.page.post("/login",{**a.stack.admin("codes"),"device":a.device.device},gate)
        a.page.cookie=active+"; "+a.page.cookie
        op=str(uuid4())
        intent=a.page.post("/prepare",dict(action="revoke",target=a.device.device,name="",op=op),gate)
        signed=jwt.encode({"iss":a.device.device,"aud":a.device.origin,"iat":int(time.time()),"exp":intent["expires"],
                           "intent":intent},a.device.key,algorithm="ES256",
                          headers={"typ":"device-management+jwt","jwk":jwk(a.device.key.public_key())})
        revoked=a.page.post("/apply",dict(nonce=intent["nonce"],proof=signed),gate)
        assert revoked["receipt"]["target"]==a.device.device and revoked["receipt"]["action"]=="revoke"
        a.page.cookie=active
        e["revocation"]={"receipt":revoked["receipt"],"oldSession":assert_refused(rpc(a.page,"devices"))}
        request=checked(rpc(outsider,"start",{}))["request"]
        case(e,a,"revoked-device",lambda:rpc(a.device,"challenge",{"request":request},authorized=True))
        e["scan"]=scan([a,b])
        e["counts"]=a.count()
        e["finished"]=datetime.now(timezone.utc).isoformat()
        docker=a.stack.docker
        projects=[a.project,b.project]
    e["remaining"]={project:{role:call(docker+[role,*args,"--filter","label=com.docker.compose.project="+project])
                              for role,args in (("ps",["-aq"]),("volume",["ls","-q"]),("network",["ls","-q"]))}
                    for project in projects}
    assert not any(v for roles in e["remaining"].values() for v in roles.values())
    e["verdicts"]={"AC01":"pass","AC02":"pass","AC03":"pass"}
    return e


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output",type=Path)
    args=cli.parse_args()
    if args.output.exists() or not __debug__:
        raise ValueError("use a new evidence path with assertions enabled")
    with tempfile.TemporaryDirectory() as tmp:
        e=measure(Path(tmp))
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open("x",encoding="utf8",newline="\n") as stream:
        json.dump(e,stream,indent=2,ensure_ascii=False)
        stream.write("\n")
    print(e["verdicts"],e["counts"])
