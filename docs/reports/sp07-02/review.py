"""Offline review of the SP07-02 ledger; optionally check the saved local profile/build evidence."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import ssl
from urllib.parse import urlsplit
from zipfile import ZipFile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]


def check(e, local=False):
    assert e["story"]=="SP07-02" and re.fullmatch("[0-9a-f]{12}",e["run"])
    assert e["testProjectResourcesRemaining"]==0 and not e["tlsExceptions"]
    assert "Rancher Desktop" in e["engine"]
    assert e["buildOne"]==e["buildTwo"] and set(e["buildOne"])=={
        "manifest.json","deployment.json","index.html","binding.js","style.css","chromium.zip"}
    for name, digest in e["sha256LF"].items():
        path=(ROOT/name).resolve()
        assert path.is_relative_to(ROOT)
        assert sha256(path.read_bytes().replace(b"\r\n",b"\n")).hexdigest()==digest,name
    a,b=e["pins"]["a"],e["pins"]["b"]
    for k in ("origin","source","deployment","vault","caSha256","leafSha256"):
        assert a[k]!=b[k]
    assert e["observedExtensionHttpOrigins"]==[a["origin"]]
    pub={k:v for k,v in a.items() if k!="leafSha256"}
    commitment=sha256(json.dumps(pub,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    expected={"untrusted-ca":"network","default-chrome":"certificate-info-unavailable","accepted":"verified",
              "wrong-deployment":"binding-mismatch","unsupported-protocol":"protocol-unsupported",
              "other-trusted-ca-at-original-address":"certificate-pin-mismatch","restored":"verified","after-recreate":"verified"}
    seen=set()
    assert set(e["cases"])==set(expected)
    for case,result in e["cases"].items():
        seen.add(result["id"])
        got=result["observed"]
        assert (got["state"] if got["state"]=="verified" else got["reason"])==expected[case],case
        assert result["declaredPermissions"]==["storage","webRequest"] and result["hostPermissions"]==["https://127.0.0.1/*"]
        assert len(result["requests"])==1
        req=result["requests"][0]
        url=urlsplit(req["url"])
        assert url.scheme+'://'+url.netloc==a["origin"] and url.path=="/.well-known/kagishiro-binding"
        assert re.fullmatch(r"check=[a-f0-9-]{36}",url.query)
        assert req["method"]=="GET" and req["sensitiveHeaders"]==[] and req["hasBody"] is False
        if got["state"]=="verified":
            assert got["leaf"]==a["leafSha256"] and int(got["chainLength"])>=1 and got["commitment"]==commitment
        if case in ("untrusted-ca","default-chrome"):
            assert result["before"]==result["after"]==None
        elif case=="accepted":
            assert result["before"] is None and result["after"]==a
        else:
            assert result["before"]==result["after"]==a
    assert len(seen)==1
    assert "net::ERR_CERT_AUTHORITY_INVALID" in e["cases"]["untrusted-ca"]["networkFailures"]
    for key,pin in (("a",a),("b",b)):
        first=e["initial"][key]
        last=e["final"][key]
        assert first["linkedDevices"]==last["linkedDevices"]==0 and first["counts"]==last["counts"]
        assert first["volume"]==last["volume"]
        for field in ("deployment","source","vault","caSha256"):
            assert first[field]==last[field]==pin[field]
    assert all(i!=e["final"]["a"]["containers"][r] for r,i in e["preRecreate"]["containers"].items())
    if local:
        run=ROOT/".trial/sp07-02"/e["run"]
        for role,pins in e["pins"].items():
            cfg=json.loads((run/role/"deployment.json").read_bytes())
            assert sha256(ssl.PEM_cert_to_DER_cert(cfg["caPem"])).hexdigest()==pins["caSha256"]
        for folder in (run/"build",run/"repeat"):
            ledger=json.loads((folder/"checksums.json").read_bytes())
            assert ledger==e["buildOne"]
            with ZipFile(folder/"chromium.zip") as z:
                assert set(z.namelist())==set(ledger)-{"chromium.zip"} and z.testzip() is None
                for name,digest in ledger.items():
                    if name=="chromium.zip":
                        assert sha256((folder/name).read_bytes()).hexdigest()==digest
                    else:
                        assert z.read(name)==(folder/"chromium"/name).read_bytes()
                        assert sha256(z.read(name)).hexdigest()==digest
                        if name in ("index.html","binding.js","style.css"):
                            source=ROOT/"clients/chrome-plugin"/name
                            assert z.read(name)==source.read_bytes().replace(b"\r\n",b"\n")
                assert json.loads(z.read("deployment.json"))==a
                manifest=json.loads(z.read("manifest.json"))
                assert manifest["host_permissions"]==["https://127.0.0.1/*"]
                assert manifest["permissions"]==["storage","webRequest"]
                assert "content_scripts" not in manifest and "externally_connectable" not in manifest
                assert "connect-src 'self' "+a["origin"]+";" in manifest["content_security_policy"]["extension_pages"]
    print(e["run"],e["cases"]["accepted"]["browser"],"8 actual Chrome checks; 2 equivalent builds; 0 credential-bearing requests.")


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("evidence",type=Path,nargs="?",default=HERE/"acceptance.json")
    cli.add_argument("--owner-files",action="store_true")
    args=cli.parse_args()
    if not __debug__:
        cli.error("enable assertions")
    check(json.loads(args.evidence.read_bytes()),args.owner_files)
