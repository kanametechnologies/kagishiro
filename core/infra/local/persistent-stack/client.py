"""Synthetic local Owner client. Vault plaintext and private keys stay on this client."""
import argparse
import base64
from getpass import getpass
import hashlib
import http.client
import json
import os
from pathlib import Path
import ssl
import sys
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from stack import ROOT
sys.path.insert(0,str(ROOT/"core/auth/device-proof-lab"))
sys.path.insert(0,str(ROOT/"clients/shared/vault-envelope-lab"))
from protocol import issue, jwk, make_proof, new_key, thumbprint
from writer import SUITE, b64, encode, hkdf

FIELDS = ("title","username","password","site")


def decode(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def password_key(password, salt):
    return hashlib.scrypt(password.encode(),salt=salt,n=32768,r=8,p=1,maxmem=67108864,dklen=32)


def packet(header, kind, ident, revision, secret, salt, data=None, existing=None):
    ctx = [*header,kind,ident,revision]
    aes = AESGCM(hkdf(secret,salt,encode(["key",*ctx])))
    aad = encode(["aad",*ctx])
    if existing is not None:
        if (existing["purpose"],existing["id"],existing["revision"]) != (kind,ident,revision):
            raise ValueError("item context mismatch")
        return aes.decrypt(decode(existing["nonce"]),decode(existing["ciphertext"])+decode(existing["tag"]),aad)
    nonce=os.urandom(12)
    sealed=aes.encrypt(nonce,data,aad)
    return {"purpose":kind,"id":ident,"revision":revision,"nonce":b64(nonce),"ciphertext":b64(sealed[:-16]),"tag":b64(sealed[-16:])}


def new_profile(config, password):
    key=new_key()
    salt=os.urandom(16)
    raw=os.urandom(32)
    owner_material=os.urandom(32)
    head=["kagishiro-envelope",1,SUITE,"A",config["identity"]["deployment"],"owner-fixture",config["vault"],
          "L",1,"scrypt",32768,8,1,b64(salt)]
    wrapped=packet(head,"daily-vault-key","owner",1,owner_material,password_key(password,salt),raw)
    objects={k:packet(head,k,"empty-"+k,1,raw,salt,encode([])) for k in ("record","attachment")}
    env=dict(format=head[0],version=1,suite=SUITE,candidate="A",deployment=head[4],owner=head[5],
             vault=head[6],snapshot="L",vaultGeneration=1,kdf={"name":"scrypt","N":32768,"r":8,"p":1,"salt":b64(salt)},
             daily={"owner":wrapped},objects=objects)
    pem=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    return {"pem":pem.decode(),"material":b64(owner_material),"header":head,"envelope":env}


def profile_file(path,password,config,create):
    aad=encode(["sp06-local-test-profile-v1",config["installation"]])
    if not path.exists() and create:
        profile=new_profile(config,password)
        salt,nonce=os.urandom(16),os.urandom(12)
        body=AESGCM(password_key(password,salt)).encrypt(nonce,encode(profile),aad)
        with path.open("x",encoding="utf8") as out:
            json.dump(dict(salt=b64(salt),nonce=b64(nonce),wrapped=b64(body)),out)
    stored=json.loads(path.read_text("utf8"))
    profile=json.loads(AESGCM(password_key(password,decode(stored["salt"]))).decrypt(
        decode(stored["nonce"]),decode(stored["wrapped"]),aad))
    head=profile["header"]
    raw=packet(head,"daily-vault-key","owner",1,decode(profile["material"]),
               password_key(password,decode(head[-1])),existing=profile["envelope"]["daily"]["owner"])
    return profile,raw


class Client:
    def __init__(self, config, profile, raw, ca):
        self.config=config
        self.origin="https://127.0.0.1:"+str(config["port"])
        self.tls=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca)).hexdigest()!=config["identity"]["caSha256"]:
            raise ValueError("unexpected CA")
        self.tls.load_verify_locations(cadata=ca)
        self.profile,self.raw=profile,raw
        self.key=serialization.load_pem_private_key(profile["pem"].encode(),None)
        self.device=thumbprint(self.key.public_key())
        self.cookie=None
        self.token=None

    def request(self, method, path, body=None, headers=None):
        conn=http.client.HTTPSConnection("127.0.0.1", self.config["port"],context=self.tls,timeout=8)
        try:
            h={"Content-Type":"application/json","Origin":self.origin,**(headers or {})}
            if self.cookie:
                h["Cookie"]=self.cookie
            conn.request(method,path,encode(body) if body is not None else None,h)
            response=conn.getresponse()
            if response.getheader("Set-Cookie"):
                self.cookie=response.getheader("Set-Cookie").split(";",1)[0]
            return response.status,json.loads(response.read())
        finally:
            conn.close()

    def post(self,path,body,headers=None):
        status,data=self.request("POST",path,body,headers)
        if status!=200:
            raise ValueError(f"{path} refused ({status} {data.get('error','')})")
        return data

    def enroll(self,codes):
        result=self.post("/bootstrap/login",{**codes,"device":self.device})
        connect={"Authorization":"Connect "+result["connectionCode"]}
        info=self.post("/bootstrap/connect/start",{"key":jwk(self.key.public_key())},connect)
        reserve=info["reservation"]
        req=reserve["request"]
        proof=issue(self.key,"enroll-device+jwt",self.device,reserve["portal"],challenge=reserve["challenge"],
                    context=req,display="local test client")
        envelope=self.profile["envelope"]
        nonce=self.post("/bootstrap/connect/approve",{"request":req["request"],"proof":proof,
                         "digest":hashlib.sha256(encode(envelope)).hexdigest()},connect)
        identity=nonce["identity"]
        message=["sp03-device-v1",identity["issuer"],identity["subject"],identity["deployment"],
                 nonce["action"],nonce["request"],nonce["challenge"],nonce["payloadDigest"]]
        r,s=decode_dss_signature(self.key.sign(encode(message),ec.ECDSA(hashes.SHA256())))
        self.post("/bootstrap/connect/finish",{"challenge":nonce["challenge"],
                  "signature":b64(r.to_bytes(32,"big")+s.to_bytes(32,"big")),"envelope":envelope},connect)

    def login(self,codes):
        result=self.post("/identity/login",{**codes,"device":self.device})
        ident=result["id_token"]
        self.token=self.post("/session/open",{"id_token":ident},
                  {"DPoP":make_proof(self.key,"POST",self.origin+"/session/open",ident)})["access_token"]

    def item(self,method,ident,*,body=None,proof=True):
        path="/items/"+ident
        h={"Authorization":"DPoP "+self.token}
        if proof:
            h["DPoP"]=make_proof(self.key,method,self.origin+path,self.token)
        return self.request(method,path,body,h)

    def write(self,ident,previous,fields):
        head=self.profile["header"]
        value=packet(head,"record",ident,(previous or 0)+1,self.raw,decode(head[-1]),
                     encode(["login",*[fields[k] for k in FIELDS]]))
        raw=encode(value)
        body={"operationId":str(uuid4()),"expectedVersion":previous,"ciphertext":base64.b64encode(raw).decode()}
        status,row=self.item("PUT",ident,body=body)
        if status!=200 or row!={"id":ident,"version":(previous or 0)+1,"operationId":body["operationId"],
                                "ciphertextSha256":hashlib.sha256(raw).hexdigest()}:
            raise ValueError("save refused or receipt mismatch: "+str(status))
        return row

    def read(self,ident):
        status,row=self.item("GET",ident)
        if status!=200 or row["id"]!=ident:
            raise ValueError(f"read refused: {status}")
        head=self.profile["header"]
        raw=base64.b64decode(row.pop("ciphertext"),validate=True)
        if hashlib.sha256(raw).hexdigest()!=row["ciphertextSha256"]:
            raise ValueError("ciphertext digest mismatch")
        kind,*fields=json.loads(packet(head,"record",ident,row["version"],self.raw,decode(head[-1]),existing=json.loads(raw)))
        if kind!="login" or len(fields)!=4:
            raise ValueError("invalid login item")
        return {**row,"fields":dict(zip(FIELDS,fields))}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["enroll","put","get"])
    p.add_argument("deployment",type=Path)
    p.add_argument("profile",type=Path)
    p.add_argument("--item")
    p.add_argument("--previous",type=int)
    p.add_argument("--input-json",action="store_true",help="read synthetic test input from stdin")
    a=p.parse_args()
    c=json.loads((a.deployment/"deployment.json").read_text(encoding="utf8"))
    opts=json.load(sys.stdin) if a.input_json else {}
    password=opts["master"] if a.input_json else getpass("Test Master Password: ")
    if not password:
        raise ValueError("empty master password")
    profile,raw=profile_file(a.profile,password,c,a.action=="enroll")
    codes=opts["codes"] if a.input_json else {"ownerCode":getpass("Local Owner code: "),"mfaCode":getpass("Local MFA code: ")}
    cli=Client(c,profile,raw,c["caPem"])
    if a.action=="enroll":
        cli.enroll(codes)
        result={"enrolled":True,"device":cli.device}
    else:
        cli.login(codes)
        if not a.item:
            raise ValueError("specify --item")
        if a.action=="put":
            fields=opts["fields"] if a.input_json else {k:(getpass(k+": ") if k=="password" else input(k+": ")) for k in FIELDS}
            result=cli.write(a.item,a.previous,fields)
        else:
            result=cli.read(a.item)
            # Evidence mode returns only independent field digests.
            if a.input_json:
                result["fieldsSha256"]={k:hashlib.sha256(v.encode()).hexdigest() for k,v in result.pop("fields").items()}
    print(json.dumps(result,ensure_ascii=False))


if __name__=="__main__":
    main()
