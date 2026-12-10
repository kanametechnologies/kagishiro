"""Verify the integrated evidence and published bytes without Docker, Chrome or a network connection."""
import argparse
import base64
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZipFile
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

ROOT=Path(__file__).resolve().parents[2]


def digest(data):return sha256(data).hexdigest()
def wire(data):return json.dumps(data,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()
def decode(data):return base64.b64decode(data,validate=True)


def verify(folder):
    e=json.loads((folder/"acceptance.json").read_bytes())
    oracle_bytes=(folder/"expected.json").read_bytes()
    assert digest(oracle_bytes)==e["oracleSha256"] and e["finished"] and e["cleanup"]
    oracle=json.loads(oracle_bytes)
    a,b,c,d=(e["AC0"+str(i)] for i in range(1,5))
    pins=e["installation"]["pins"]
    dev=[a["deviceA"]["signing"],a["deviceB"]["signing"]]
    for device in (a["deviceA"],a["deviceB"]):
        assert base64.urlsafe_b64encode(sha256(wire(device["key"])).digest()).decode().rstrip("=")==device["signing"]
        assert not(device["signExtractable"] or device["receiveExtractable"] or device["profileExists"])
    assert dev[0]!=dev[1] and not any(e["empty"].values()) and not a["preEnrollment"]["devices"]
    assert not a["preEnrollment"]["vaults"] and not a["preEnrollment"]["versions"]
    assert a["pair"]["codeCompared"] and a["pair"]["channels"]==["sms","email"] and a["pair"]["binding"]["signing"]==dev[1]
    for holder in [*a["browserPins"].values(),a["managementResponse"],b["bindingAfter"]]:
        assert all(holder[k]==pins[k] for k in ("source","vault","deployment"))
    assert sorted(a["source"]["devices"])==sorted([[k,"active"] for k in dev])
    assert a["backupAtEnrollment"]["cut"]==0 and a["backupAtEnrollment"]["vault"]==pins["vault"]
    assert a["screenshot"]["sha256"]==digest((folder/a["screenshot"]["file"]).read_bytes())
    assert len(b["before"])==len(b["after"])==5
    for name,x in b["before"].items():
        y=b["after"][name];assert x["container"]!=y["container"] and x["volumes"]==y["volumes"]
    assert b["loginWrites"][1]==b["AReadBeforeRebuild"]==b["loginAfterRebuild"] and b["onlineReadBefore"] and b["onlineReadAfter"]
    for row,ans in zip(b["loginWrites"],oracle["login"],strict=True):
        assert all(row[k]==ans[k] for k in ("recordSha256","fields","customSha256"))
    assert b["downloadedAfterRebuild"]==oracle["documents"][1]["file"]
    assert c["wrongManagement"]==c["anonymousManagement"]==403 and c["betaAfter"]==dict(read=403,write=403,renew=403)
    assert c["betaBefore"]["device"]==c["revocation"]["target"]==dev[1] and c["revocation"]["actor"]==dev[0]
    assert c["feedAfter"]==b["sourceFeedBefore"] and not(c["sourceRunningAfterStop"] or c["activePrimaryMountsBefore"] or c["activePrimaryMountsAfter"])
    assert c["primary"]!=c["registry"] and c["checkpoint"]["cut"]==4
    signed=c["signedReceipts"]
    verifier=ed25519.Ed25519PublicKey.from_public_bytes(decode(signed["verifierPublic"]))
    assert digest(decode(signed["verifierPublic"]))==c["readerPins"]["verifierSha256"]
    signer=ed25519.Ed25519PublicKey.from_public_bytes(decode(d["archivePublic"]))
    assert digest(decode(d["archivePublic"]))==c["readerPins"]["signerSha256"]==b["backupFirstVersion"]["signerSha256"]
    assert c["exportAfterIsolation"]["signer"]==c["readerPins"]["signerSha256"] and len(c["exportAfterIsolation"]["versions"])==4
    def receipt(row):
        signer.verify(decode(row["signature"]),wire(row["manifest"]))
        assert digest(wire(row["manifest"]))==row["sha256"]
    receipt(c["base"])
    device=serialization.load_der_public_key(decode(signed["deviceSpki"]))
    nums=device.public_numbers()
    coord=lambda n:base64.urlsafe_b64encode(n.to_bytes(32,"big")).decode().rstrip("=")
    assert isinstance(device.curve,ec.SECP256R1) and a["deviceA"]["key"]==dict(kty="EC",crv="P-256",x=coord(nums.x),y=coord(nums.y))
    seen=set()
    assert len(c["reads"])==len(c["versions"])==len(signed["completed"])==len(c["feedAfter"])==4
    for i,(out,proof,member,src) in enumerate(zip(c["reads"],signed["completed"],c["versions"],c["feedAfter"],strict=True)):
        r=out["result"];v=i%2+1
        receipt(member)
        assert r["manifest"]==member["sha256"]==c["base"]["manifest"]["versions"][i]
        write=(b["loginWrites"]+b["documentWrites"])[i]
        assert r["operationId"]==member["manifest"]["operation"]==src["operationId"]==write["operationId"]
        assert r["item"]==src["id"]==write["id"] and r["version"]==src["version"]==write["version"]==v
        assert r["seq"]==src["seq"]==i+1 and src["device"]==dev[1 if i==1 else 0]
        assert r["extractable"] is False and r["device"]==dev[0]
        for stage in ("challenge","grant","finish"):
            envelope=proof[stage];verifier.verify(decode(envelope["signature"]),wire(envelope["message"]))
            assert envelope["message"]==r[stage]
        challenge=r["challenge"]
        assert challenge["id"] not in seen and r["finish"]["action"]=="read-complete"
        seen.add(challenge["id"])
        target={k:r[k] for k in ("source","vault","item","seq","version")}
        assert target["source"]==pins["source"] and target["vault"]==pins["vault"]
        expected=dict(action="read-fixed-version",challenge=challenge["id"],nonce=challenge["nonce"],target=target,manifest=r["manifest"])
        assert challenge["target"]==target and r["grant"]["action"]=="allowed"
        assert all(r[stage][k]==expected[k] for stage in ("grant","finish") for k in ("challenge","nonce","target","manifest"))
        sig=decode(proof["deviceProof"]["signature"]);assert len(sig)==64 and proof["deviceProof"]["message"]==expected
        device.verify(encode_dss_signature(int.from_bytes(sig[:32],"big"),int.from_bytes(sig[32:],"big")),wire(expected),ec.ECDSA(hashes.SHA256()))
        if i<2:
            assert out["download"]["sha256"]==r["recordSha256"]==oracle["login"][i]["recordSha256"]
        else:
            assert r["fieldsSha256"]==oracle["documents"][i-2]["fieldsSha256"] and out["download"]==oracle["documents"][i-2]["file"]
    assert set(d["observedHttpOrigins"])=={pins["origin"],d["readerOrigin"]}
    assert digest((folder/d["archive"]).read_bytes())==d["sha256"]
    chrome_inventory=(folder/"chrome-inventory.json").read_bytes()
    assert digest(chrome_inventory)==d["chromeInventory"]
    with ZipFile(folder/d["archive"]) as z:
        assert set(z.namelist())==set(d["members"])
        for path,h in d["members"].items():
            data=z.read(path);assert digest(data)==h
            if path=="management-public.json":
                public=json.loads(data);bind=public["binding"]
                assert bind["device"]==dev[0] and bind["deviceKey"]==a["deviceA"]["key"]
                assert all(bind[k]==pins[k] for k in ("source","vault","deployment"))
                raw=base64.urlsafe_b64decode(public["deviceSignature"]+"==")
                assert len(raw)==64
                device.verify(encode_dss_signature(int.from_bytes(raw[:32],"big"),int.from_bytes(raw[32:],"big")),wire(bind),ec.ECDSA(hashes.SHA256()))
            if path.endswith(".zip"):
                with ZipFile(BytesIO(data)) as extension:
                    assert json.loads(chrome_inventory)[path.split("/")[0]]=={name:digest(extension.read(name)) for name in extension.namelist()}
                    assert json.loads(extension.read("deployment.json"))==pins
                    m=json.loads(extension.read("manifest.json"));assert m["version"]==d["extensionManifest"]["version"]
                    tr=json.loads(extension.read("reader-trust.json"))
                    if path.startswith("recovery/"):
                        assert tr["receipt"]==c["base"] and tr["verifierPublic"]==signed["verifierPublic"]
                    else:assert tr is None
        for version,answer in enumerate(oracle["documents"],1):
            raw=z.read(f"synthetic/v{version}/original.bin")
            assert raw==z.read(f"synthetic/v{version}/restored.bin")
            assert len(raw)==answer["file"]["length"] and digest(raw)==answer["file"]["sha256"]
    inventory=(folder/"source-inventory.json").read_bytes()
    assert digest(inventory)==d["sourceInventory"] and len(json.loads(inventory))==d["sourceFiles"]
    for name,v in json.loads(inventory).items():
        assert digest((ROOT/name).read_bytes().replace(b"\r\n",b"\n"))==v,name
    print("SP07-INT AC01–AC04 verified: 4 joined versions, 4 device signatures, 12 verifier signatures, 5 archive signatures; all artifact hashes match.")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("folder",type=Path,nargs="?",default=ROOT/"docs/reports/sp07-int/evidence")
    if not __debug__:parser.error("enable assertions")
    verify(parser.parse_args().folder)

