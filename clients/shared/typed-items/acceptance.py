"""SP06-05. Run against a fresh local Rancher project and publish only digests."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import http.client
import importlib.util
import io
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tarfile
import threading
from unittest.mock import patch
from uuid import uuid4

from items import Items, ItemConflict, RemovedItem, AttachmentClientRequired, ROOT, active, open_record
from client import Client, FIELDS, b64, decode, encode, packet, password_key, profile_file
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from stack import Stack, call

LOCAL = ROOT / "core/infra/local"
sys.path[:0] = [str(LOCAL / n) for n in ("volume-restore", "backup-deadline", "persistent-backup")]
from install import run_install
from ops import Backup

spec = importlib.util.spec_from_file_location("volume_cases", LOCAL / "volume-restore/acceptance.py")
volume_cases = importlib.util.module_from_spec(spec)
spec.loader.exec_module(volume_cases)
PY = "/usr/bin/python3"


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def dump(path, obj):
    with path.open("x", encoding="utf8", newline="\n") as out:
        json.dump(obj, out, ensure_ascii=False, indent=2)
        out.write("\n")


def make_b(folder, cfg, password, owner):
    # INT1's provisioned-pair fixture. Keep distinct encrypted profiles and signing keys.
    path = folder / "b.enc"
    profile, _ = profile_file(path, password, cfg, True)
    paired = {**owner.profile, "pem":profile["pem"]}
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    box = AESGCM(password_key(password, salt)).encrypt(nonce, encode(paired),
            encode(["sp06-local-test-profile-v1", cfg["installation"]]))
    path.write_text(json.dumps(dict(salt=b64(salt), nonce=b64(nonce), wrapped=b64(box))), encoding="ascii")
    return Client(cfg, *profile_file(path, password, cfg, False), cfg["caPem"])


def fixtures(marker):
    suffix = "・" + marker
    entries = [
        ("login", dict(title="銀行登入", username="岩田", password="試驗通行碼", site="https://test.invalid"), {}),
        ("password", dict(title="獨立密碼", password="隱藏值", notes="第二組"), {}),
        ("identity", dict(title="旅行證件", subtype="護照", number="P-002", holder="蘇", issuer="虛構甲", issued="2020-01-01", expires="2030-01-01"), {}),
        ("identity", dict(title="旅行證件", subtype="身分證", number="ID-777", holder="蘇", issuer="虛構乙"), {}),
        ("identity", dict(title="駕駛許可", subtype="駕照", number="D-003", holder="陳", issuer="虛構丙"), {}),
        ("contact", dict(title="聯絡方式", name="白波", email="a@example.invalid", phone="+000100", organization="端測", notes="聯絡"), {}),
        ("address", dict(title="住所", recipient="曾", street="三樓\n合成街十號", locality="京都", region="関西", postalCode="0000", country="日本"), {}),
        ("payment-card", dict(title="試験カード", holder="Zoë", number="synthetic-0001", expiry="12/30", securityCode="synthetic-cvv", issuer="合成"), {}),
        ("secure-note", dict(title="家族記事", text="第一行\n第二行"), {"自訂欄": "隱藏自訂值"}),
    ]
    return [(kind, {key:value + suffix for key, value in fields.items()},
                   {key + suffix:value + suffix for key, value in custom.items()}) for kind, fields, custom in entries]


def summary(record):
    return dict(id=record["id"], version=record["version"], type=record["type"],
                fieldsSha256={k:sha(v.encode()) for k,v in record["fields"].items()},
                customSha256=[dict(keySha256=sha(k.encode()), valueSha256=sha(v.encode())) for k,v in record["custom"].items()])


def check_read(api, receipt, kind, fields, custom):
    observed = api.get(receipt["id"])
    wanted = {"id":receipt["id"], "version":receipt["version"], **active(kind, fields, custom)}
    assert observed == wanted
    return summary(observed)


def exercise_types(a, b, fixtures):
    ledger = []
    for kind, fields, custom in fixtures:
        created = a.create(kind, fields, custom)
        first = check_read(b, created, kind, fields, custom)
        changed = {name:value + "✓" for name,value in fields.items()}
        extras = {name:value + "✓" for name,value in custom.items()}
        updated = b.modify(created["id"], 1, changed, extras)
        reread = check_read(a, updated, kind, changed, extras)
        ledger.append(dict(aCreated=created, bRead=first, bUpdated=updated, aRead=reread))
    same = [r for r in ledger if r["bRead"]["type"] == "identity"][:2]
    assert same[0]["bRead"]["fieldsSha256"]["title"] == same[1]["bRead"]["fieldsSha256"]["title"]
    assert same[0]["bRead"]["id"] != same[1]["bRead"]["id"]
    return ledger


def source_history(stack, ident):
    query = """import json,sqlite3,sys
d=sqlite3.connect('file:/data/enrollment.sqlite?mode=ro',uri=True)
def rows(sql):
 return [dict(zip([c[0] for c in cursor.description],row)) for cursor in [d.execute(sql,(sys.argv[1],))] for row in cursor]
print(json.dumps(dict(
 versions=rows('SELECT version,operation_id,sha256,device FROM item_versions WHERE item_id=? ORDER BY version'),
 feed=rows('SELECT seq,version,operation_id,ciphertext_sha256 FROM item_backup_feed WHERE item_id=? ORDER BY seq'))))"""
    return json.loads(stack.compose("exec", "-T", "backend", PY, "-Bc", query, ident))


def race(a, b, ident, previous, legacy_fields, stack):
    barrier = threading.Barrier(2)
    outcomes = {}
    start = source_history(stack, ident)
    def write(label, api):
        original = api.client.item
        def sync(method, item, **opts):
            if method == "PUT":
                barrier.wait(timeout=15)
            status, response = original(method, item, **opts)
            if method == "PUT":
                outcomes[label] = {"status":status, "operation":opts["body"]["operationId"],
                    "expectedVersion":opts["body"]["expectedVersion"], "reply":response}
            return status, response
        with patch.object(api.client, "item", sync):
            try:
                api.modify(ident, previous, {**legacy_fields, "password":legacy_fields["password"] + label})
            except ItemConflict:
                assert outcomes[label]["status"] == 409
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(write, label, api) for label, api in (("a",a),("b",b))]
        for future in futures:
            future.result()
    finish = source_history(stack, ident)
    assert sorted(x["status"] for x in outcomes.values()) == [200, 409]
    winner = next(k for k,v in outcomes.items() if v["status"] == 200)
    loser = next(k for k in outcomes if k != winner)
    assert outcomes[loser]["reply"].get("error") == "version-conflict"
    assert all(len(finish[k]) == len(start[k])+1 for k in ("versions","feed"))
    assert finish["versions"][-1]["operation_id"] == finish["feed"][-1]["operation_id"] == outcomes[winner]["operation"]
    assert finish["versions"][-1]["version"] == finish["feed"][-1]["version"] == previous+1
    assert {r["operation_id"] for r in finish["feed"]}.isdisjoint({outcomes[loser]["operation"]})
    expected = {**legacy_fields, "password":legacy_fields["password"] + winner}
    receipt = outcomes[winner]["reply"]
    assert check_read(a,receipt,"login",expected,{}) == check_read(b,receipt,"login",expected,{})
    return dict(before=start, after=finish, writes=outcomes, winner=winner, backupWorkerRunningDuringRace=False)


def capture_wire(context, marker):
    observed = {"requests":{"bytes":0,"chunks":0,"hits":0}, "responses":{"bytes":0,"chunks":0,"hits":0}}
    send, read = http.client.HTTPSConnection.send, http.client.HTTPResponse.read
    tail = threading.local()
    def scan(channel, data):
        previous = getattr(tail,channel,b"")
        summary = observed[channel]
        with lock:
            summary["chunks"] += 1
            summary["bytes"] += len(data)
            summary["hits"] += (previous+data).count(marker)
        setattr(tail,channel,(previous+data)[-(len(marker)-1):])
    lock = threading.Lock()
    def tap_send(conn, data):
        scan("requests", data)
        return send(conn, data)
    def tap_read(response, *args, **kwargs):
        data = read(response, *args, **kwargs)
        scan("responses", data)
        return data
    context.enter_context(patch.object(http.client.HTTPSConnection,"send",tap_send))
    context.enter_context(patch.object(http.client.HTTPResponse,"read",tap_read))
    return observed


def file_scan(container, folder, marker):
    raw = subprocess.check_output(["docker","--context","default","cp",f"{container}:{folder}/.","-"])
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        entries = [m for m in archive if m.isfile()]
        sizes = sum(m.size for m in entries)
        hits = sum(archive.extractfile(m).read().count(marker) for m in entries)
    return dict(files=len(entries),bytes=sizes,hits=hits)


def archive_history(backup, ident, expected_versions, owner):
    program = """import json,base64,sys
from api import checked,verify_receipt
id=sys.argv[1]; records=[]
for seq in json.loads(checked('GET','/catalog'))['versions']:
 r=verify_receipt(checked('GET',f'/versions/{seq}')); m=r['manifest']
 if m['item']!=id: continue
 obj,=[o for o in m['objects'] if o['kind']=='item']
 raw=checked('GET',f"/versions/{seq}/objects/{obj['sha256']}")
 records.append(dict(seq=seq,item=m['item'],version=m['version'],manifest=r['sha256'],previous=m['previous'],
                     sha256=obj['sha256'],size=obj['size'],ciphertext=base64.b64encode(raw).decode()))
print(json.dumps(records))"""
    rows = json.loads(backup.run("exec","-T","reader",PY,"-Bc",program,ident))
    assert len(rows) == len(expected_versions)
    prev = None
    for i, (row, expected) in enumerate(zip(rows,expected_versions,strict=True),1):
        raw = base64.b64decode(row.pop("ciphertext"), validate=True)
        assert sha(raw) == row["sha256"] and len(raw) == row["size"] and row["item"] == ident and row["version"] == i
        assert row["previous"] == prev
        prev = row["manifest"]
        opened = open_record(owner,ident,i,raw)
        if expected is None:
            assert opened == {"schema":"kagishiro-item-v1","state":"deleted"}
            row["state"] = "deleted"
        else:
            assert opened == expected
            row["opened"] = summary({"id":ident,"version":i,**opened})
    return rows


def check_file_contract(client):
    """Supplementary local model vectors. Physical file transfer belongs to the file story."""
    name, title = "試用檔案.bin", "含文件的測試庫"
    records = {}
    by_type = {}
    ref = dict(slot=secrets.token_hex(16),name=name,length=3,sha256=sha(b"123"))
    def sample(kind, payload):
        ident = str(uuid4())
        by_type[kind] = ident
        head = client.profile["header"]
        encrypted = encode(packet(head,"record",ident,1,client.raw,decode(head[-1]),encode(payload)))
        records[ident] = {"id":ident,"version":1,"ciphertext":base64.b64encode(encrypted).decode(),"ciphertextSha256":sha(encrypted)}
    sample("login",active("login",{"title":title}))
    for kind in ("document","identity"):
        sample(kind,dict(schema="kagishiro-item-v1",state="active",type=kind,fields={"title":title},custom={},attachments=[ref]))
    def provide(method, ident, **kw):
        assert method == "GET"
        return 200, records[ident]
    with patch.object(client,"item",provide), patch.object(client,"request",return_value=(200,{"items":list(records)})):
        api = Items(client)
        listed = {r["type"]:r for r in api.list()}
        assert not listed["login"].get("readOnly")
        blocked = []
        for kind in ("identity","document"):
            assert listed[kind]["attachments"] == [ref] and listed[kind]["readOnly"]
            ident = by_type[kind]
            for op in ("modify","remove"):
                try:
                    if op == "modify":
                        api.modify(ident,1,{"title":"changed"})
                    else:
                        api.remove(ident,1)
                except AttachmentClientRequired:
                    blocked.append(f"{kind}.{op}")
                else:
                    raise AssertionError("file reference could be discarded")
        sample("invalid",dict(schema="kagishiro-item-v1",state="active",type="identity",fields={"title":title},custom={},
                              attachments=[{**ref,"length":-1}]))
        try:
            api.get(by_type["invalid"])
        except ValueError as err:
            assert str(err) == "invalid private file fields"
        else:
            raise AssertionError("invalid file metadata accepted")
    return {"scope":"in-memory encrypted compatibility vectors","listed":sorted(listed),
            "blockedOperations":blocked,"badReference":"invalid private file fields"}


def run(folder):
    folder.mkdir(parents=True,exist_ok=False)
    project = "kg-sp0605-" + secrets.token_hex(5)
    setup = folder / "install"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port = sock.getsockname()[1]
    boot = json.loads(call([sys.executable,"-B",str(LOCAL/"persistent-stack/stack.py"),"install",str(setup),
                            "--port",str(port),"--project",project]))
    cfg = json.loads((setup/"deployment.json").read_bytes())
    stack = Stack(cfg)
    marker = "typed-canary-" + secrets.token_hex(12)
    master = secrets.token_urlsafe(32)
    with ExitStack() as cleanup:
        cleanup.callback(stack.compose,"down")
        evidence = dict(story="SP06-05",startedUTC=now(),engine=call(stack.docker+["info","--format","{{.OperatingSystem}} {{.ServerVersion}}"]),
                        boot=boot, wire=capture_wire(cleanup,marker.encode()))
        ca = Client(cfg,*profile_file(folder/"a.enc",master,cfg,True),cfg["caPem"])
        cb = make_b(folder,cfg,master,ca)
        ca.enroll(stack.admin("codes"))
        ca.login(stack.admin("codes"))
        old = [{f:marker+f+str(i) for f in FIELDS} for i in (1,2)]
        receipts = [ca.write(str(uuid4()),None,fields) for fields in old]
        volume_cases.seed_paired_device(stack,cb,receipts[0]["id"])
        assert ca.device != cb.device and ca.raw == cb.raw
        evidence["devices"] = {"a":ca.device,"b":cb.device,"seededPairedDevice":True}
        a, b = Items(ca), Items(cb)
        fixture = fixtures(marker)
        ledger = exercise_types(a,b,fixture)
        first, untouched = receipts
        before = [check_read(b,r,"login",fields,{}) for r,fields in zip(receipts,old,strict=True)]
        new_fields = {**old[0],"password":"新"+old[0]["password"]}
        update = b.modify(first["id"],1,new_fields)
        left = check_read(a,update,"login",new_fields,{})
        right = check_read(b,update,"login",new_fields,{})
        concurrency = race(a,b,first["id"],2,new_fields,stack)
        unchanged = ca.read(untouched["id"])
        assert unchanged["fields"] == old[1] and unchanged["version"] == 1
        evidence["AC01"] = {"ledger":ledger,"distinctIds":len({v["aCreated"]["id"] for v in ledger}),
                            "distinctTypes":len({v["aRead"]["type"] for v in ledger})}
        evidence["AC02"] = dict(legacyReceipts=receipts,legacyRead=before,updatedBoth=[left,right],update=update,
                               race=concurrency,untouchedLegacy=check_read(b,untouched,"login",old[1],{}))
        removed = ledger[2]["aCreated"]["id"]
        ids = lambda records: sorted(r["id"] for r in records)
        before_ids = ids(b.list())
        tombstone = a.remove(removed,2)
        after_ids = ids(b.list())
        assert set(before_ids)-set(after_ids) == {removed} and len(after_ids)==len(before_ids)-1
        try:
            b.get(removed)
        except RemovedItem:
            direct = "removed-item"
        else:
            raise AssertionError("deleted item selectable")
        try:
            b.modify(removed,3,{"title":marker})
        except RemovedItem:
            pass
        else:
            raise AssertionError("normal edit reopened a removed item")
        durable = source_history(stack,removed)
        assert [s["version"] for s in durable["versions"]] == [1,2,3]
        config = folder/"backup.json"
        dump(config,dict(project=project+"-backup",sourceVolume=cfg["volume"],archiveVolume=project+"-archive",
              database="enrollment.sqlite",sourceId=boot["source"],vaultId=boot["vault"],baselineSeconds=3600,retentionSeconds=86400))
        backup = Backup(config)
        cleanup.callback(backup.run,"down")
        installed = run_install(config,65,"install")
        policy = json.loads(backup.run("exec","-T","snapshot",PY,"-B","/app/checkpoint.py","policy"))
        assert policy[-1]["retain_until"] - policy[-1]["completed"] >= installed["retentionSeconds"]
        kind, fields, extras = fixture[2]
        archived = archive_history(backup,removed,[active(kind,fields,extras),active(kind,{k:v+"✓" for k,v in fields.items()},extras),None],ca)
        assert [r["sha256"] for r in archived] == [r["sha256"] for r in durable["versions"]]
        assert all(s["hits"] == 0 and s["chunks"] > 0 for s in evidence["wire"].values())
        backend = stack.compose("ps","-q","backend")
        dest = backup.run("ps","-q","destination")
        scans = {"sourceVolume":file_scan(backend,"/data",marker.encode()),"archiveVolume":file_scan(dest,"/archive",marker.encode())}
        for name, entries in (("sourceLogs", stack.compose("logs","--no-color")), ("backupLogs",backup.run("logs","--no-color"))):
            scans[name] = {"bytes":len(entries.encode()),"hits":entries.count(marker)}
        assert all(s["hits"] == 0 for s in scans.values()) and all(scans[k]["bytes"]>0 for k in ("sourceVolume","archiveVolume"))
        assert all(marker in v for _,values,custom in fixture for v in [*values.values(),*custom.values()])
        evidence["AC03"] = dict(removed=removed,listedBefore=before_ids,listedAfter=after_ids,directRead=direct,
                                editAfterDelete=direct,tombstone=tombstone,source=durable,archiveVersions=archived,
                                backupReadback=installed,retention=policy,markerSha256=sha(marker.encode()),surfaces=scans)
        evidence["supplementaryFileContract"] = check_file_contract(ca)
        evidence["finishedUTC"] = now()
        evidence["verdicts"] = dict.fromkeys(["AC01","AC02","AC03"],"pass")
    return evidence


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions for acceptance.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work",type=Path)
    parser.add_argument("evidence",type=Path)
    args = parser.parse_args()
    if args.evidence.exists():
        raise SystemExit("Choose a new evidence path.")
    record = run(args.work.resolve())
    args.evidence.parent.mkdir(parents=True,exist_ok=True)
    dump(args.evidence,record)
    print(json.dumps(record["verdicts"]))
