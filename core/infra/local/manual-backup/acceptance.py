"""Run SP06-07 on a fresh, isolated Rancher project. Write only hashes and public observations."""
import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import sys
import time
from uuid import uuid4

HERE = Path(__file__).resolve().parent
LOCAL = HERE.parent
sys.path.insert(0, str(LOCAL / "backup-deadline/acceptance"))
from verify import Round, command, until, DOCKER, PY, utc
from owner import provision, sign, message
from configure import public_config
from install import run_install


def snapshot_inventory(t):
    return json.loads(t.py("manual", """import json,sqlite3
from pathlib import Path
db=sqlite3.connect('file:/state/manual.sqlite?mode=ro',uri=True)
print(json.dumps({'jobs':db.execute('SELECT count(*) FROM jobs').fetchone()[0],
    'snapshots':sorted(p.name for p in Path('/state/snapshots').iterdir() if len(p.name)==36)}))"""))


def request(t, verb, intent, challenge=None, confirmation="", *, role="owner-channel", drop=False):
    data = message(t.owner, verb, intent, challenge, confirmation) if role == "owner-channel" else dict(verb=verb, intent=intent)
    if role == "owner-channel":
        t.needles.append(data["deviceProof"])
        t.needles.extend(data["session"].values())
    if confirmation:
        t.needles.append(confirmation)
    result = t.cc("exec", "-T", role, PY, "-B", "/manual/transport.py", *(["--drop-response"] if drop else []),
                  body=json.dumps(data))
    if not drop:
        return json.loads(result)


def run(t, evidence):
    t.needles = [t.secret]
    t.prepare()
    t.commit(1, 1)
    expected = t.rows[0]
    until(lambda: len(t.samples("archive-clock")) == 2, "first version arrives")
    t.owner.login(t.stack.admin("codes"))
    assert t.owner.read(t.item)["version"] == 1
    t.keys_path = t.folder / "policy-key.wrapped.json"
    pins = provision(t.keys_path, t.profile, t.owner, t.secret)
    trust = t.folder / "public-trust.json"
    trust.write_text(json.dumps(public_config(t.study["scope"]["source"], t.c["vault"], t.study["pinsBeforeWrites"]["signerSha256"],
                                              t.owner, pins)), encoding="utf8")
    t.backup.env.update(MANUAL_TRUST_FILE=str(trust), REGISTRY_VOLUME=t.study["directory"]["liveVolume"], SOURCE_PROJECT=t.project, CONFIRM_TTL="7")
    t.backup.compose += ["-f", str(HERE / "compose.yaml")]
    t.cc("up", "-d", "--wait", "--no-deps", "manual", "owner-channel")
    evidence.update(runtime=t.study["engine"], image=t.study["image"], scope=t.study["scope"],
                    deployment=t.study["deployment"], device=t.owner.device,
                    confirmationPublicKeySha256=hashlib.sha256(json.dumps(pins["confirmationKey"], sort_keys=True).encode()).hexdigest(),
                    expectedV1={"item":t.item, "version":1, "seq":1, **expected["expected"]})

    def intent():
        return ["kg-sensitive-intent-v1", t.study["scope"]["source"], t.c["vault"], t.owner.device,
                "manual-backup", t.c["vault"], 1, str(uuid4())]

    def issue(i):
        started = request(t, "begin", i)
        if not started["ok"]:
            raise AssertionError((started, t.cc("logs", "--no-log-prefix", "--tail", "3", "manual")))
        challenge = started["result"]["challenge"]
        t.needles.append(challenge[3])
        return challenge

    def confirm(i, ch, password):
        return sign(ch, i, password, t.profile, t.keys_path, True)

    owner_intent = intent()
    start = snapshot_inventory(t)
    assert start == {"jobs":0, "snapshots":[]}
    primary_before = json.loads(t.py("reader", "from api import checked;print(checked('GET','/catalog').decode())"))
    assert primary_before["baselines"] == [0]
    challenge = issue(owner_intent)
    proof = confirm(owner_intent, challenge, t.secret)
    request(t, "submit", owner_intent, challenge, proof, drop=True)
    accepted = snapshot_inventory(t)
    assert accepted == {"jobs":1, "snapshots":[owner_intent[7]]}
    logs = t.cc("logs", "--no-color", "--no-log-prefix", "manual")
    audit = [json.loads(line) for line in logs.splitlines() if line.startswith("{")]
    t.cc("up", "-d", "--no-deps", "--force-recreate", "--wait", "manual")
    queried = [request(t, "status", owner_intent) for _ in range(2)]
    assert queried[0] == queried[1] and queried[0]["ok"] and queried[0]["result"]["cut"] == 1
    assert snapshot_inventory(t) == accepted
    archive = t.folder / "manual-ciphertext"
    command(DOCKER + ["cp", t.cc("ps", "-q", "manual") + ":/state/snapshots/" + owner_intent[7], str(archive)])
    backup_receipt = json.loads((archive / "baselines/1.json").read_bytes())
    assert queried[0]["result"]["baselineSha256"] == backup_receipt["sha256"]
    file_bytes = sum(x.stat().st_size for x in archive.rglob("*") if x.is_file())
    evidence["AC01"] = dict(alreadyUnlockedReadVersion=1, before=start, after=accepted, droppedReply=True,
                          sameAfterProcessRecreate=queried, beforeCatalog=primary_before, snapshotBytes=file_bytes,
                          objectsByKind=[ref["kind"] for ref in json.loads((archive/"versions/1.json").read_bytes())["manifest"]["objects"]])
    print(t.project, "manual result persisted", flush=True)

    cases = []
    def reject(label, call, expected_reason):
        before = snapshot_inventory(t)
        reply = call()
        after = snapshot_inventory(t)
        assert reply == {"ok": False, "reason": expected_reason}, reply
        assert before == after == accepted
        cases.append(dict(case=label, reason=expected_reason, before=before, after=after, addedManualJobs=0))

    reject("consumed confirmation reused", lambda: request(t, "submit", owner_intent, challenge, proof), "confirmation-consumed")
    current_token, t.owner.token = t.owner.token, None
    reject("active device without live MFA session", lambda: request(t, "begin", intent()), "live-session-required")
    t.owner.token = current_token
    wrong = intent()
    wc = issue(wrong)
    def wrong_password():
        try:
            confirm(wrong, wc, t.secret + "!")
        except ValueError as err:
            return {"ok": False, "reason": str(err)}
        raise AssertionError("incorrect Master Password unlocked the policy signer")
    reject("wrong Master Password locally", wrong_password, "local-password-confirmation")
    reject("no proof after failed unlock", lambda: request(t, "submit", wrong, wc), "confirmation-signature")
    cancelled = intent()
    cc = issue(cancelled)
    cp = confirm(cancelled, cc, t.secret)
    assert request(t, "cancel", cancelled)["result"] == {"cancelled":True}
    reject("cancelled", lambda: request(t, "submit", cancelled, cc, cp), "confirmation-cancelled")
    for label, index, value in [("different action",4,"vault-export"), ("different target",5,"other-vault"), ("different version",6,2)]:
        original = intent()
        nonce = issue(original)
        signature = confirm(original, nonce, t.secret)
        substituted = list(original)
        substituted[index] = value
        reject(label, lambda: request(t, "submit", substituted, nonce, signature), "intent-mismatch")
    expired = intent()
    ec = issue(expired)
    ep = confirm(expired, ec, t.secret)
    time.sleep(max(0, ec[2] - time.time() + .15))
    reject("expired", lambda: request(t, "submit", expired, ec, ep), "confirmation-expired")
    evidence["AC02"] = dict(cases=cases, actualTtlSeconds=int(t.backup.env["CONFIRM_TTL"]), finalInventory=snapshot_inventory(t))

    t.cc("stop", "-t", "1", "worker", "snapshot")
    t.commit(2)
    expected2 = t.rows[-1]
    assert len(t.samples("archive-clock")) == 2
    t.owner = None
    t.stack.compose("stop", "-t", "1")
    t.cc("stop", "-t", "1", "owner-channel")
    assert not t.stack.compose("ps", "-q", "gateway") and not t.cc("ps", "-q", "owner-channel")
    closed = utc()
    t.backup.env["BASELINE_SECONDS"] = "2"
    t.cc("up", "-d", "--no-deps", "--wait", "worker", "snapshot")
    def scheduled():
        lines = t.cc("logs", "--no-color", "--no-log-prefix", "snapshot").splitlines()
        entries = [json.loads(line) for line in lines if line.startswith("{")]
        return next((row for row in entries if row.get("scheduledCut") == 2), None)
    published = until(scheduled, "independent scheduled baseline")
    schedule_policy = json.loads(t.cc("exec", "-T", "snapshot", PY, "-B", "/app/checkpoint.py", "policy"))
    assert any(row["cut"] == 2 and row["trigger"] == "scheduled" for row in schedule_policy)
    snapshot_id = t.cc("ps", "-q", "snapshot")
    mounts = json.loads(command(DOCKER + ["inspect", snapshot_id]))[0]["Mounts"]
    assert not any(m["Destination"] in {"/owner", "/state"} for m in mounts)
    schedule_denials = []
    for kind in ("permanent-delete", "vault-export"):
        attempt = list(owner_intent)
        attempt[4] = kind
        reply = request(t, "begin", attempt, role="snapshot")
        assert reply == {"ok":False, "reason":"scheduler-role-denied"}
        schedule_denials.append(dict(kind=kind, **reply))
    assert snapshot_inventory(t) == accepted
    catalog, scheduled_archive = t.archive("scheduled")
    assert catalog["baselines"]["2"]["sha256"] == next(row["digest"] for row in schedule_policy if row["cut"] == 2)
    t.cc("stop", "-t", "1", "worker", "snapshot", "source-clock", "archive-clock", "manual")
    assert not command(DOCKER + ["ps", "-q", "--filter", "volume=" + t.c["volume"]])
    # Open exactly the retained manual snapshot with its signed baseline pinned. Neither archive needs a primary service.
    t.pins.update(cut=1, baseline=backup_receipt["sha256"])
    manual_read = t.restore(archive, expected)
    t.pins.update(cut=2, baseline=catalog["baselines"]["2"]["sha256"])
    scheduled_read = t.restore(scheduled_archive, expected2)
    evidence["AC01"]["independentRead"] = manual_read
    evidence["AC03"] = dict(clientClosedUTC=closed, currentGatewayContainers=0, currentOwnerTransportContainers=0,
        beforeRestartDestinationHead=1, sourceHeadAtClientExit=2, scheduledEvent=published, schedulePolicy=schedule_policy,
        schedulerContainer=snapshot_id, schedulerMounts=[dict(path=m["Destination"],writable=m["RW"]) for m in mounts],
        denials=schedule_denials, sourceMountsDuringReads=0, scheduledRead=scheduled_read,
        expectedScheduledFields=expected2["expected"]["fields"], finalManualInventory=accepted)
    manual_logs = t.cc("logs", "--no-color", "--no-log-prefix", "manual")
    audit += [json.loads(line) for line in manual_logs.splitlines() if line.startswith("{")]
    assert any(x["actor"] == "owner" and x["verb"] == "submit" and x["result"] == "ok" for x in audit)
    assert sum(x["actor"] == "schedule" and x["result"] == "scheduler-role-denied" for x in audit) == 2
    server_logs = [logs, manual_logs, t.cc("logs", "--no-color"), t.stack.compose("logs", "--no-color")]
    state_db = t.folder / "manual.sqlite"
    command(DOCKER + ["cp", t.cc("ps", "-aq", "manual") + ":/state/manual.sqlite", str(state_db)])
    protected = [s.encode() for s in set(t.needles)]
    scanned = [s.encode() for s in server_logs] + [state_db.read_bytes()]
    assert all(secret not in source for source in scanned for secret in protected)
    evidence["AC02"]["secretScan"] = dict(needleCount=len(protected), logsAndLedgerBytes=sum(map(len,scanned)), matches=0,
        sources=["source Compose logs","backup Compose logs","manual service before/after recreation","manual.sqlite"],
        classes=["Master Password","raw nonces","daily signatures","confirmation signatures","OIDC access token","DPoP proofs"])
    evidence["audit"] = audit
    # Install through the same public command an Owner uses, reusing the original immutable key binding.
    t.stack.up()
    run_install(t.backup.path, 60, "install")
    call = [sys.executable, "-B", str(HERE / "configure.py"), str(t.folder / "install/deployment.json"),
            str(t.file), str(t.backup.path), str(t.folder), "--password-stdin"]
    applied = subprocess.run(call, input=t.secret + "\n", capture_output=True, encoding="utf8", timeout=120)
    if applied.returncode:
        raise RuntimeError("Owner configure entry failed: " + applied.stderr[-500:])
    applied = json.loads(applied.stdout)
    assert applied["project"] == t.project + "-backup" and applied["currentCut"] == 2 and snapshot_inventory(t) == accepted
    evidence["publicConfiguration"] = {"restoredServices":True, "currentCut":applied["currentCut"], "project":applied["project"],
                                       "retainedManualInventory":accepted, "samePolicyKey":True}
    evidence["filesSha256LF"] = {p.name:hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
                                  for p in HERE.iterdir() if p.suffix in {".py",".yaml",".mjs"}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workdir", type=Path)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    if not __debug__ or args.evidence.exists():
        raise ValueError("enable assertions and choose a fresh evidence file")
    args.workdir = args.workdir.resolve()
    args.workdir.mkdir(parents=True, exist_ok=False)
    with ExitStack() as cleanup:
        t = Round(args.workdir, "manual", cleanup)
        t.project = "kg-sp0607-" + secrets.token_hex(5)
        evidence = dict(story="SP06-07", project=t.project, startedUTC=utc())
        run(t, evidence)
    evidence.update(endedUTC=utc(), verdicts=dict.fromkeys(("AC01", "AC02", "AC03"), "pass"))
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    args.evidence.write_bytes(json.dumps(evidence, indent=2).encode() + b"\n")
    print(json.dumps(evidence["verdicts"]))


if __name__ == "__main__":
    main()
