"""Rebuild two TLS deployments per case and drive the actual approval forms with synthetic roles."""
import argparse
import hashlib
import html
import http.client
import json
import platform
import secrets
import ssl
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import cryptography
import jwt

from approval import (Deployment, Denial, ISSUER, LAB, OWNER, PROTOCOL, PURPOSE, TTL, check,
                      instant, issue, jwk, new_key, page, proof_public, thumbprint, verify_signed)

GOOD = "accepted"
DISPLAY = "旅行筆電"
SCENARIOS = ("correct", "other-deployment", "same-name-account", "same-name-device",
             "invitation-only", "without-mfa", "expired-session", "different-proof-key")


class Browser:
    """Bounded HTML/HTTP driver. The CA store and management certificate are supplied at provisioning."""
    def __init__(self, context):
        self.context = context
        self.cookies = {}
        self.peer = {}

    def visit(self, origin, method, path, body=None, form=False, want=200):
        url = urlsplit(origin)
        if url.scheme != "https" or url.hostname != "127.0.0.1":
            raise ValueError("loopback HTTPS only")
        connection = http.client.HTTPSConnection(url.hostname, url.port, context=self.context, timeout=5)
        headers = {"Origin": origin}
        if self.cookies:
            headers["Cookie"] = "; ".join(k+"="+v for k, v in self.cookies.items())
        payload = None
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
            payload = (urlencode(body) if form else json.dumps(body)).encode()
        try:
            connection.connect()
            self.peer = {"origin": origin, "tls": connection.sock.version(),
                         "leafSha256": hashlib.sha256(connection.sock.getpeercert(True)).hexdigest()}
            connection.request(method, path, payload, headers)
            response = connection.getresponse()
            wire = response.read().decode()
            if response.getheader("Set-Cookie"):
                name, value = response.getheader("Set-Cookie").split(";", 1)[0].split("=", 1)
                self.cookies[name] = value
            output = wire if response.headers.get_content_type()=="text/html" else json.loads(wire)
            if response.status != want:
                raise AssertionError((method, path, want, response.status))
            return output
        finally:
            connection.close()


class OwnerForm(HTMLParser):
    """Read the action, request identifier and confirmation fields from the management response."""
    def __init__(self, source):
        super().__init__()
        self.action = ""
        self.values = {}
        self.feed(source)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form" and a.get("method") == "post":
            self.action = a["action"]
        if tag == "input":
            self.values[a["name"]] = a.get("value", "")


def login(driver, d, issuer_key, owner=OWNER, mfa=True, expired=False):
    n = driver.visit(d.public_url, "POST", "/login/start", {})["nonce"]
    claims = dict(sub=owner, name="本機 Owner", nonce=n, auth_time=instant(), purpose=PURPOSE,
                  deployment=d.name, amr=["pwd","mfa"] if mfa else ["pwd"])
    if expired:
        claims.update(iat=instant()-30, auth_time=instant()-30, exp=instant()-1)
    token = issue(issuer_key, "JWT", ISSUER, d.public_url, **claims)
    return driver.visit(d.public_url, "POST", "/login/finish", {"identity": token, "nonce": n},
                        want=403 if expired else 200)


def verify_target(expected, actual, driver):
    nonce = secrets.token_urlsafe(24)
    response = driver.visit(actual, "POST", "/identity", {"challenge": nonce})
    observed = {**driver.peer, "protocol": None, "verifiedIdentity": None}
    try:
        key = proof_public(expected["identity"])
        proof = verify_signed(response["attestation"], key, "deployment+jwt", expected["deployment"],
                              "enrol-client", ["challenge","descriptor"])
        observed.update(protocol=proof["descriptor"]["protocol"], verifiedIdentity=thumbprint(key))
        check(proof["challenge"] == nonce and actual == expected["portal"] and
              proof["descriptor"] == {k:v for k,v in expected.items() if k!="identity"} and
              expected["protocol"] == PROTOCOL, "deployment-context-mismatch")
        return GOOD, observed
    except Denial as err:
        return str(err), observed


def bind_device(driver, d, req, key, invalid=False):
    h = driver.visit(d.public_url, "POST", "/challenge", {"request":req["request"]})
    nonce = h.pop("challenge")
    assert h == req
    finger = thumbprint(key.public_key())
    proof = issue(new_key() if invalid else key, "enroll-device+jwt", finger, d.public_url,
                  challenge=nonce, context=req, display=DISPLAY)
    return driver.visit(d.public_url, "POST", "/device", {"request": req["request"],
                        "key": jwk(key.public_key()), "proof": proof}, want=403 if invalid else 200)


def trial(candidate, case, d, other, issuer):
    manager = Browser(d.admin_context)
    public_tls = d.tls.client_context()
    # The client trusts both valid test CAs; a working TLS chain alone cannot select the deployment.
    public_tls.load_verify_locations(cadata=other.tls.ca_pem)
    client = Browser(public_tls)
    expected = manager.visit(d.admin_url, "GET", "/trust")
    trusted_admin_peer = manager.peer
    key, other_key = new_key(), new_key()
    intended = thumbprint(key.public_key())
    foreign = thumbprint(other_key.public_key())
    def counts():
        return {deployment.name: deployment.active_grants() for deployment in (d, other)}

    result = {"candidate":candidate, "case":case, "deployment":d.name, "before":counts(),
              "management":{**trusted_admin_peer,"expectedDescriptor":{k:v for k,v in expected.items() if k!="identity"},
                            "expectedIdentity":thumbprint(proof_public(expected["identity"]))},
              "device":{"display":DISPLAY,"intendedKey":intended,"otherKey":foreign}, "ownerViews":[]}
    views = result["ownerViews"]
    verdict, peer = verify_target(expected, other.public_url if case=="other-deployment" else d.public_url, client)
    result["peer"] = peer
    views.append(page("核對部署", {"管理端預期":expected["portal"], "連線端點":peer["origin"],
                                 "TLS":peer["tls"], "部署身分核對":verdict}))
    request = None
    if case=="other-deployment":
        assert verdict=="invalid-signed-token"
        decision = "deployment-identity-mismatch"
        assert len(other.events)==1 and other.events[0]["path"]=="/identity"
    else:
        assert verdict==GOOD
        login(manager,d,issuer)
        if candidate=="A":
            def propose(k):
                return manager.visit(d.admin_url,"POST","/reserve",{"intendedKey":jwk(k.public_key())})
        else:
            def propose(k):
                return client.visit(d.public_url,"POST","/propose",{})
        request = propose(key)
        assert request["candidate"]==candidate and request["expiry"]>instant()
        rid = request["request"]
        if case=="different-proof-key":
            denied = bind_device(client,d,request,key,invalid=True)
            assert denied["decision"]=="invalid-signed-token"
            decision = "device-signature-rejected"
            views.append(page("設備證明未完成", {"請求":rid,"核准端判定":denied["decision"]}))
        else:
            bind_device(client,d,request,key)
            alternate = propose(other_key)
            bind_device(client,d,alternate,other_key)
            listing = manager.visit(d.admin_url,"GET","/requests")
            assert listing.count(DISPLAY)==2 and intended in listing and foreign in listing
            views.append(listing)
            view = manager.visit(d.admin_url,"GET","/review?"+urlencode({"request":rid}))
            views.append(view)
            views.append(page("指定設備的本地畫面", {"設備名稱":DISPLAY,"請求":rid,"設備公鑰指紋":intended}))
            form = OwnerForm(view)
            assert form.action=="/approve" and form.values=={"request":rid,"observedRequest":"","observedKey":""}
            fields = {**form.values, "observedRequest":rid, "observedKey":foreign if case=="same-name-device" else intended}
            approver = manager
            if case in ("same-name-account","without-mfa","expired-session"):
                approver = Browser(d.admin_context)
                reply = login(approver,d,issuer,owner="another-owner" if case=="same-name-account" else OWNER,
                              mfa=case!="without-mfa",expired=case=="expired-session")
                if case=="expired-session":
                    assert reply["decision"]=="invalid-signed-token"
            elif case=="invitation-only":
                # Public reference and both visible identifiers grant neither a management TLS identity nor a session.
                approver = client
            view = approver.visit(d.admin_url,"POST",form.action,fields,form=True,want=200 if case=="correct" else 403)
            views.append(view)
            decision = d.events[-1]["result"]
            wanted = {"correct":GOOD,"same-name-account":"designated-owner-mismatch",
                      "same-name-device":"owner-device-comparison-failed","invitation-only":"trusted-management-required",
                      "without-mfa":"fresh-mfa-required","expired-session":"owner-session-required"}
            assert decision==wanted[case] and (decision in view if decision!=GOOD else intended in view)
            if case=="correct":
                grant = d.grants[rid]
                assert grant["request"]==rid and grant["device"]==intended and grant["purpose"]==PURPOSE
                assert grant["issuer"]==ISSUER and grant["owner"]==OWNER and grant["deployment"]==d.name
                assert grant["approvedAt"] < grant["expiry"] and grant["expiry"]==request["expiry"]
                result["approval"] = grant
    result["after"] = counts()
    assert sum(result["after"].values())-sum(result["before"].values()) == (1 if case=="correct" else 0)
    assert result["after"][other.name]==0
    probe = manager.visit(d.public_url,"GET","/vault",want=403)
    assert probe=={"decision":"vault-read-not-granted"}
    result.update(decision=decision, request=request, vaultProbe=probe, events={d.name:list(d.events),other.name:list(other.events)})
    # Calibrate this independent read probe using a separate synthetic, pre-authorized session, AFTER capturing evidence.
    control=Browser(public_tls)
    handle = secrets.token_urlsafe(32)
    control.cookies[d.cookie_name]=handle
    d.vault_sessions.add(handle)
    try:
        assert control.visit(d.public_url,"GET","/vault")=={"ciphertextVersion":1}
        result["readProbePositiveControl"]="authorized-fixture-readable"
    finally:
        d.vault_sessions.remove(handle)
    return result


def archive(rows):
    parts = ['<!doctype html><html lang="zh-Hant"><meta charset="utf-8">',
             '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; frame-src \'self\' about:; style-src \'unsafe-inline\'; form-action \'none\'">',
             '<title>SP03-01 Owner 畫面</title><style>body{font:16px system-ui;max-width:60rem;margin:auto;padding:1rem}iframe{width:99%;height:24rem}summary{padding:.4rem}</style>',
             '<h1>首機核准畫面</h1><p>展開案例可查看本輪實際回應與本地設備核對畫面。表單在封存檔中停用。</p>']
    for row in rows:
        parts.append(f'<details><summary>{row["deployment"]} / {row["candidate"]} / {row["case"]}</summary>')
        for screen in row["ownerViews"]:
            parts.append('<iframe title="核對畫面" sandbox srcdoc="'+html.escape(screen,quote=True)+'"></iframe>')
        parts.append('</details>')
    return ''.join(parts)+'</html>'


def main():
    if not __debug__:
        raise RuntimeError("exercise requires enabled Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--views",type=Path)
    args=parser.parse_args()
    if any(f and f.exists() for f in (args.output,args.views)):
        parser.error("choose new output paths")
    start = datetime.now(timezone.utc).isoformat()
    issuer = new_key()
    rows=[]
    for candidate in ("A","B"):
        for name, other in (("north","south"),("south","north")):
            for case in SCENARIOS:
                with Deployment(name,issuer.public_key()) as d, Deployment(other,issuer.public_key()) as o:
                    rows.append(trial(candidate,case,d,o,issuer))
    digests={p.name:hashlib.sha256(p.read_bytes().replace(b"\r\n",b"\n")).hexdigest()
             for p in [LAB/"approval.py",LAB/"exercise.py",LAB.parents[1]/"auth/device-proof-lab/protocol.py",
                       LAB.parents[1]/"auth/device-proof-lab/local_tls.py"]}
    evidence=dict(story="SP03-01",startedUTC=start,finishedUTC=datetime.now(timezone.utc).isoformat(),
                  python=platform.python_version(),os=platform.platform(),openssl=ssl.OPENSSL_VERSION,
                  pyjwt=jwt.__version__,cryptography=cryptography.__version__,sourceSha256LF=digests,
                  ttlSeconds=TTL,trials=rows)
    if args.output:
        with args.output.open("x",encoding="utf8",newline="\n") as file:
            json.dump(evidence,file,ensure_ascii=False,indent=2)
            file.write("\n")
    if args.views:
        with args.views.open("x",encoding="utf8",newline="\n") as file:
            file.write(archive(rows))
    print(json.dumps({"AC01":"pass","AC02":"pass","trials":len(rows),
                      "approved":sum(r["decision"]==GOOD for r in rows),
                      "unapproved":sum(r["decision"]!=GOOD for r in rows)}))


if __name__=="__main__":
    main()
