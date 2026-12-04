"""Controller for private, disposable local acceptance projects. JSON on stdio."""
import base64
import hashlib
import json
from pathlib import Path
import re
import ssl
import sys
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat

ROOT = Path(__file__).resolve().parents[2]
HERE = ROOT / "core/infra/local/rancher"
sys.path.insert(0,str(HERE))
from verify import Compose


def leaf_pin(trust,port):
    import socket
    cert = x509.load_pem_x509_certificate(trust["caPem"].encode())
    assert hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest() == trust["caSha256"]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=trust["caPem"])
    with socket.create_connection(("127.0.0.1",port),timeout=5) as raw:
        with ctx.wrap_socket(raw,server_hostname="127.0.0.1") as tls:
            leaf=x509.load_der_x509_certificate(tls.getpeercert(True))
    pk=leaf.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(hashlib.sha256(pk).digest()).decode()


class Stack(Compose):
    def command(self,*args,body=None):
        return self.run("docker","compose","-p",self.project,"-f",str(HERE/"compose.yaml"),
                        "-f",str(HERE/"trial.yaml"),*args,body=body)


def main():
    image, port, name, op = sys.argv[1:]
    if not re.fullmatch(r"kg-int1-[a-f0-9]{16}",name) or not port.isdigit():
        raise ValueError("invalid private project")
    p = Stack(image,int(port))
    p.project = name
    if op in ("start","rebuild"):
        if op == "start":
            assert not p.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+name)
        else:
            p.command("down")
        p.command("up","-d","--wait","--wait-timeout","45")
        t = p.admin("trust")
        return {**t,"leafSpki":leaf_pin(t,int(port)),
                "topology":p.topology(),"state":p.admin("state"),"engine":p.run("docker","version","--format","{{.Server.Version}}"),
                "compose":p.run("docker","compose","version","--short")}
    if op in ("codes","open-admission","close-admission"):
        return p.admin(op)
    if op == "evidence":
        result = p.admin("evidence")
        query = ("import sqlite3,json; db=sqlite3.connect('/data/enrollment.sqlite');"
                 "print(json.dumps(db.execute('SELECT item_id,version,operation_id,sha256 FROM item_versions ORDER BY item_id,version').fetchall()))")
        result["rows"] = json.loads(p.command("exec","-T","backend","/usr/bin/python3","-c",query))
        # Retrieve only this disposable volume's SQLite files to scan in host memory.
        extract = ("import base64,pathlib,json;print(json.dumps([base64.b64encode(p.read_bytes()).decode() "
                   "for p in pathlib.Path('/data').glob('enrollment.sqlite*')]))")
        files = [base64.b64decode(v) for v in json.loads(p.command("exec","-T","backend","/usr/bin/python3","-c",extract))]
        logs = p.command("logs","--no-color","--no-log-prefix").encode()
        markers = json.load(sys.stdin)
        def hits(values):
            return sum(any(m.encode(e) in data for e in ("utf-8","utf-16-le")) for m in markers for data in values)
        result["markerScan"]={"sqliteFiles":len(files),"sqliteHits":hits(files),"logBytes":len(logs),"logHits":hits([logs])}
        assert result["markerScan"]["sqliteHits"] == result["markerScan"]["logHits"] == 0
        return result
    if op == "end":
        p.command("down","--volumes")
        assert not p.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+name)
        return {"privateProjectRemoved":True}
    raise ValueError("unknown operation")


if __name__=="__main__":
    print(json.dumps(main()))
