"""Run SP06-10 against new, randomly named local Rancher volumes and synthetic records."""
import argparse
from contextlib import ExitStack
import csv
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import queue
import secrets
import subprocess
import sys
import threading
import time
from unittest.mock import patch
from uuid import uuid4

from convert import CsvExport, Client, TARGETS, digest, profile_file, wire
from export import ROOT, LOCAL
from file_client import plan, upload, commit
from items import Items
from owner import provision
from client import jwk
from stack import call
import jwt

sys.path.insert(0, str(LOCAL / "backup-deadline/acceptance"))
from verify import Round, utc
from install import run_install


def fixtures(t):
    marker = "SYN-" + secrets.token_hex(16)
    store = Items(t.owner)
    ledger = {}

    def add(alias, kind, fields, custom=None):
        result = store.create(kind, fields, custom)
        ledger[alias] = dict(id=result["id"], fields=fields, custom=custom or {})
        return result["id"]

    fields = dict(title=marker + ' 登入,"測試"', site="https://web.example.invalid/", username=marker+"-web",
                  password=marker+' ,密"碼', notes=marker+"\r\n第二行")
    ident = add("web", "login", {**fields, "password": "old-" + marker}, {"recovery hint": marker+"私有"})
    store.modify(ident, 1, fields, ledger["web"]["custom"])
    ledger["web"]["fields"] = fields
    add("app-web", "login", dict(title=marker+" App", site="https://app.example.invalid/", username=marker+"-app",
                                  password=marker+"🔒", notes="App note "+marker), {"bundleID": "invalid.example.mock"})
    add("app-only", "login", dict(title="native "+marker, username=marker+"-native", password=marker+"!",
                                   site="app://invalid.example.only"), {"bundleID": "invalid.example.only"})
    add("card", "payment-card", dict(title=marker+" 卡", number="4111111111111111", expiry="04/34", holder=marker+" 甲",
                                     securityCode="007", issuer=marker+" 機構", notes=marker+" note"))
    add("incomplete-card", "payment-card", dict(title="incomplete "+marker, number="0000000000000000"))
    add("note", "secure-note", dict(title=marker+" 筆記", text='第一行,"'+marker+'"\n第二行'), {"folder": marker+"分組"})
    for kind in ("identity", "document"):
        selected = t.folder/(kind+".bin")
        source = marker.encode() + os.urandom(512)
        selected.write_bytes(source)
        item = str(uuid4())
        base = dict(type=kind, state="active", schema="kagishiro-item-v1", fields={"title": marker+kind}, custom={})
        staged = t.folder/(kind+".encrypted")
        mutation, typed = plan(t.owner, item, None, base, selected, staged)
        upload(t.owner, item, 1, mutation["attachment"], staged)
        assert commit(t.owner, item, 1, mutation)[0] == 200
        ledger[kind] = dict(id=item, fields=typed["fields"], custom={}, attachment=typed["attachments"][0])
        selected.unlink()
    removed = store.create("secure-note", dict(title="removed "+marker, text=marker))
    store.remove(removed["id"], 1)
    return marker, ledger


def projected_answer(target, ledger):
    # Oracle uses original fixture values independently of the shipping column mapper.
    rows = {}
    for alias in ("web", "app-web"):
        fields = ledger[alias]["fields"]
        rows[alias] = dict(Title=fields["title"], URL=fields["site"], Username=fields["username"],
                           Password=fields["password"], Notes=fields["notes"])
    if target == "1password":
        card = ledger["card"]["fields"]
        rows["card"] = {"Title": card["title"], "Card Number": card["number"], "Cardholder": card["holder"],
                        "Expiry": card["expiry"], "Verification Number": card["securityCode"], "Notes": card["notes"]}
        note = ledger["note"]["fields"]
        rows["note"] = {"Title": note["title"], "Notes": note["text"]}
    return rows


def verify_csv(job, path, ledger):
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        columns = reader.fieldnames
        rows = list(reader)
    expected = projected_answer(job.target, ledger)
    required = (["Title","URL","Username","Password","Notes","Cardholder","Card Number","Expiry","Verification Number"]
                if job.target == "1password" else ["Title","URL","Username","Password","Notes","OTPAuth"])
    assert columns == required and len(rows) == len(expected)
    evidence = []
    for alias, record in ledger.items():
        decision, = [d for d in job.preview["mapping"] if d["id"] == record["id"]]
        assert set(decision["mapped"]) | set(decision["omittedFields"]) == set(record["fields"])
        assert sorted(record["custom"]) == decision["omittedCustom"]
        assert bool(decision["omittedAttachments"]) == ("attachment" in record)
        if "attachment" in record:
            assert decision["omittedAttachments"][0]["slot"] == record["attachment"]["slot"]
        if alias in expected:
            row = rows[decision["csvRecord"]-2]
            assert row == {name: expected[alias].get(name,"") for name in columns}
            assert len(decision["mapped"]) == len(expected[alias]) and not decision["skipReason"]
            if alias == "web":
                assert decision["version"] == 2
        else:
            assert decision["csvRecord"] is None and decision["skipReason"]
        evidence.append(dict(fixture=alias, **decision, sourceValuesMatched=alias in expected))
    return evidence


def crash_child():
    # Flush a real prefix of the selected CSV then yield to the observing parent, which kills this process.
    import local_output
    config = json.loads(sys.stdin.readline())
    folder = Path(config["folder"])
    cfg = json.loads((folder/"install/deployment.json").read_bytes())
    device = Client(cfg, *profile_file(folder/"owner.enc",config["master"],cfg,False), cfg["caPem"])
    device.login(config["codes"])
    job = CsvExport(device, Path(config["output"]), config["target"])
    original = os.fdopen
    class InterruptedWriter:
        def __init__(self, *args):
            self.stream = original(*args)
        def __enter__(self):
            return self
        def __exit__(self, *args):
            self.stream.close()
        def write(self, data):
            n = self.stream.write(data[:min(len(data)-1, 300)])
            self.stream.flush()
            os.fsync(self.stream.fileno())
            print(n, flush=True)
            sys.stdin.readline()
            raise AssertionError("test parent did not kill child")
    with patch.object(local_output.os, "fdopen", InterruptedWriter):
        job.save(config["master"], folder/"policy.wrapped", job.intent[5])


def interrupted(t, path, target):
    process = subprocess.Popen([sys.executable, "-Bu", __file__, "--crash-child"], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8")
    try:
        process.stdin.write(json.dumps(dict(folder=str(t.folder), master=t.secret, codes=t.stack.admin("codes"),
                                            target=target, output=str(path)))+"\n")
        process.stdin.flush()
        ready = queue.Queue()
        threading.Thread(target=lambda: ready.put(process.stdout.readline()), daemon=True).start()
        partial = int(ready.get(timeout=45))
        assert partial > 0
        try:
            path.read_bytes()
        except PermissionError as exc:
            denied = dict(error=type(exc).__name__, errno=exc.errno, winerror=exc.winerror)
        else:
            raise AssertionError("unpublished CSV readable")
    finally:
        process.kill()
        process.wait(timeout=10)
        process.stdin.close()
        process.stdout.close()
        process.stderr.close()
    assert not path.exists()
    return dict(flushedBytes=partial, beforeKillReadDenied=denied, exitCode=process.returncode,
                readableOutputAfterKill=False)


def portal_view(t):
    d = t.owner
    d.post("/login", {**t.stack.admin("codes"), "device": d.device})
    intent = d.post("/prepare", dict(action="list", target="", name="", op=""))
    proof = jwt.encode(dict(iss=d.device, aud=d.origin, iat=int(time.time()), exp=intent["expires"], intent=intent),
                       d.key, algorithm="ES256", headers={"typ":"device-management+jwt","jwk":jwk(d.key.public_key())})
    return d.post("/apply", {"nonce": intent["nonce"], "proof": proof})


def one_target(t, selected, target, ledger):
    path = selected/(target+".csv")
    key = t.folder/"policy.wrapped"
    denied = {}
    for case in ("cancel", "unconfirmed-differences", "wrong-password", "expired"):
        job = CsvExport(t.owner, path, target, ttl=1 if case=="expired" else 180)
        if case=="expired":
            time.sleep(1.05)
        confirmation = {"cancel":None,"unconfirmed-differences":"0"*64}.get(case, job.intent[5])
        expected_reason = {"cancel":"cancelled", "unconfirmed-differences":"cancelled",
                           "wrong-password":"original-master-password-required", "expired":"expired-confirmation"}[case]
        try:
            job.save(t.secret+"!" if case=="wrong-password" else t.secret, key, confirmation)
        except ValueError as exc:
            assert str(exc)==expected_reason and not path.exists()
            denied[case] = dict(reason=str(exc), files=0)
        else:
            raise AssertionError(case)
    late = CsvExport(t.owner, path, target, ttl=6)
    check = late.current
    checks_made = 0
    def wait_until_publish_check():
        nonlocal checks_made
        checks_made += 1
        if checks_made == 2:  # Called from write_confirmed after fsync, before making the CSV readable.
            time.sleep(max(0, late.deadline-time.monotonic()) + .05)
        check()
    with patch.object(late, "current", wait_until_publish_check):
        try:
            late.save(t.secret, key, late.intent[5])
        except ValueError as exc:
            assert checks_made == 2 and str(exc)=="expired-confirmation" and not path.exists()
            denied["expired-after-flush"]=dict(reason=str(exc), files=0, authorizationChecks=checks_made)
        else:
            raise AssertionError("expired export published")
    interruption = interrupted(t, path, target)
    assert not list(selected.glob("*.partial"))
    t.owner.login(t.stack.admin("codes"))
    job = CsvExport(t.owner, path, target)
    assert Path(job.preview["output"])==path and job.preview["scope"]["deleted"]==1
    receipt = job.save(t.secret, key, job.intent[5])
    assert receipt["sha256"]==hashlib.sha256(path.read_bytes()).hexdigest()
    mapped = verify_csv(job, path, ledger)
    again = CsvExport(t.owner,path,target)
    try:
        again.save(t.secret, key, again.intent[5])
    except FileExistsError:
        assert hashlib.sha256(path.read_bytes()).hexdigest()==receipt["sha256"]
    else:
        raise AssertionError("pre-existing export overwritten")
    receipt["output"] = path.relative_to(ROOT).as_posix()
    return dict(decisions=mapped, refused=denied, interruption=interruption, retry=receipt,
                preexistingOutputPreserved=True, previewPathMatches=True)


def main():
    if sys.argv[1:]==["--crash-child"]:
        crash_child()
        return
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("evidence", type=Path)
    args = cli.parse_args()
    if not __debug__ or args.evidence.exists():
        raise ValueError("enabled assertions and a new evidence path required")
    project = "kg-sp0610-"+secrets.token_hex(5)
    folder = ROOT/".trial/sp06-10"/project
    selected = folder/"Owner Selected"
    selected.mkdir(parents=True)
    spec = importlib.util.spec_from_file_location("typed_checks", ROOT/"clients/shared/typed-items/acceptance.py")
    checks = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checks)
    with ExitStack() as cleanup:
        t = Round(folder,"csv",cleanup)
        t.project = project
        t.prepare()
        call([sys.executable,"-B",str(LOCAL/"versioned-files/files.py"),str(folder/"install"),"enable"])
        t.owner.login(t.stack.admin("codes"))
        provision(folder/"policy.wrapped",t.profile,t.owner,t.secret)
        marker, ledger = fixtures(t)
        t.owner.login(t.stack.admin("codes"))
        backup = run_install(t.backup.path,60,"install")
        assert backup["ready"] and backup["cut"]==11
        needles = {"marker": marker, "testCardNumber": ledger["card"]["fields"]["number"]}
        with ExitStack() as session:
            captures = {name:checks.capture_wire(session, value.encode()) for name,value in needles.items()}
            targets = {target:one_target(t,selected,target,ledger) for target in TARGETS}
            portal = wire(portal_view(t))
        backend = t.stack.compose("ps","-q","backend")
        destination = t.cc("ps","-q","destination")
        logs = {"sourceLogs":t.stack.compose("logs","--no-color"), "backupLogs":t.cc("logs","--no-color")}
        observations = {}
        for label, needle in needles.items():
            raw = needle.encode()
            scans = dict(https=captures[label], portalDeviceList={"bytes":len(portal),"hits":portal.count(raw)})
            for name, cid, location in [("primary",backend,"/data"), ("deviceRegistry",backend,"/registry"),
                                        ("backup",destination,"/archive")]:
                scans[name] = checks.file_scan(cid,location,raw)
            for name, log in logs.items():
                scans[name]={"bytes":len(log.encode()), "hits":log.count(needle)}
            assert all(row["bytes"]>0 and row["hits"]==0 for row in [*captures[label].values(),
                        *(v for k,v in scans.items() if k!="https")])
            positive = (selected/"1password.csv").read_bytes().count(raw)
            assert positive > 0
            observations[label] = dict(surfaces=scans, positiveControlHits=positive)
        assert sorted(p.name for p in selected.iterdir())==sorted(target+".csv" for target in TARGETS)
        results=dict(story="SP06-10", project=project, engine=t.study["engine"], image=t.study["image"],
                     source=t.study["scope"], startedUTC=t.study["startedUTC"], finishedUTC=utc(),
                     backupCut=backup["cut"], expectedActiveItems=len(ledger), targets=targets, observations=observations,
                     sourceSha256LF={p.name:digest(p.read_bytes().replace(b"\r\n",b"\n")) for p in Path(__file__).parent.glob("*.py")},
                     markerSha256=digest(marker.encode()), selectedDirectoryFiles=sorted(p.name for p in selected.iterdir()))
    args.evidence.parent.mkdir(parents=True,exist_ok=True)
    with args.evidence.open("x",encoding="utf8",newline="\n") as out:
        json.dump(results,out,indent=2,ensure_ascii=False)
        out.write("\n")
    print(project, "source-side CSV tests passed")


if __name__=="__main__":
    main()
