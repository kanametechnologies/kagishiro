"""Owner controls for a fixed-cut, source-isolated Windows recovery drill."""
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import secrets
import time

import control
import maintenance
from reader_checkpoint import checkpoint, descriptor

stack = control.binding.stack
LOCAL = Path(__file__).resolve().parent.parent


def write_json(path, value):
    pending = path.with_name(path.name + ".new")
    pending.write_bytes(control.binding.json_bytes(value))
    pending.replace(path)


def check_signer(home, backup, *, initialize=False):
    public = backup.run("exec", "-T", "reader", "/usr/bin/python3", "-Bc",
                        "import hashlib;print(hashlib.sha256(open('/role/trust.pub','rb').read()).hexdigest())")
    pin = home / "archive.json.binding.json"
    scope = {k: backup.c[k] for k in ("project", "sourceVolume", "archiveVolume", "database", "sourceId", "vaultId")}
    if initialize and not pin.exists():
        write_json(pin, {"binding": scope, "signerSha256": public})
    if backup.binding()["signerSha256"] != public:
        raise ValueError("備份簽署者已變更，請核對原安裝。")
    return public


def reader_id(project):
    label = "kagishiro.reader-installation=" + project.c["installation"]
    ids = stack.call(project.docker + ["ps", "--no-trunc", "-q", "--filter", "label=" + label]).splitlines()
    if not ids:
        return None
    cid, = ids
    info, = json.loads(stack.call(project.docker + ["inspect", cid]))
    if info["Image"] != stack.DIGEST or info["Name"] != "/" + project.c["project"] + "-dr":
        raise ValueError("讀者身分與本部署不符。")
    return cid


def stop_reader(project):
    cid = reader_id(project)
    if cid:
        stack.call(project.docker + ["stop", "-t", "2", cid])


def start_reader(project, registry, config, port):
    command = project.docker + [
        "run", "-d", "--rm", "--pull=never", "--name", project.c["project"] + "-dr",
        "--label", "kagishiro.reader-installation=" + project.c["installation"],
        "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--tmpfs", "/identity", "--tmpfs", "/authorization",
        "--publish", "127.0.0.1:" + str(port) + ":8046", "-e", "KG_READER_SCOPE=" + json.dumps(config),
        "--mount", f"type=volume,source={registry},target=/freshness,readonly"]
    for path, target in ((LOCAL / "disaster-reader", "/base"), (LOCAL / "persistent-restore", "/runtime"),
                         (LOCAL / "windows-preview/reader_service.py", "/reader_service.py")):
        command.extend(["--mount", f"type=bind,source={path},target={target},readonly"])
    cid = stack.call(command + [stack.DIGEST, "/usr/bin/python3", "-B", "/reader_service.py"])
    for attempt in range(25):
        result = stack.call(project.docker + ["exec", cid, "/usr/bin/python3", "-Bc",
            "from pathlib import Path; p=Path('/identity/public.json'); print(p.read_text() if p.exists() else '')"])
        if result:
            return json.loads(result)
        time.sleep(.2)
    raise ValueError("災備讀者未就緒，請確認原設備仍有效。")


def prepare(home, project, backup, signer):
    import enrollment
    state = home / "state"
    scope = control.binding.prepare(state)
    public = json.loads((state / "management-public.json").read_bytes())
    device = enrollment.verify(project, scope, public)["device"]
    origin = enrollment.extension_origin(home)
    port = json.loads((state / "reader-port.json").read_bytes())
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("讀者埠不符。")
    topology = project.status()["topology"]
    registry = next(row["mounts"]["/registry"] for row in topology if row["role"] == "backend")
    if registry in (project.c["volume"], backup.c["archiveVolume"]):
        raise ValueError("設備目錄必須獨立於主庫與備份。")
    verified, archive_key, receipt = checkpoint(backup)
    if verified["signerSha256"] != signer:
        raise ValueError("備份簽署者不符。")
    # The enrolled JWK has already passed P-256, thumbprint and binding-signature checks.
    key = public["binding"]["deviceKey"]
    point = b"".join(base64.urlsafe_b64decode(key[k] + "==") for k in ("x", "y"))
    if len(point) != 64:
        raise ValueError("設備公鑰格式錯誤。")
    p256_spki = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004") + point
    config = dict(directoryDevice=device, ownerSpki=base64.b64encode(p256_spki).decode(),
                  source=scope["source"], vault=scope["vault"], origin=origin)
    stop_reader(project)
    info = start_reader(project, registry, config, port)
    pins = dict(authority="http://127.0.0.1:" + str(port), origin=origin, verifierPublic=info["verifierPublic"])
    trust = descriptor(pins, scope, device, verified, archive_key, receipt)
    ledger = home / "Chrome/chrome-files.json"
    files = json.loads(ledger.read_bytes())
    dest = home / "Chrome/extension/reader-trust.json"
    if dest.resolve() != dest or ledger.resolve() != ledger:
        raise ValueError("插件路徑包含重新導向。")
    write_json(state / "reader-trust.json", trust)
    write_json(dest, trust)
    files["files"][dest.name] = hashlib.sha256(dest.read_bytes()).hexdigest()
    write_json(ledger, files)
    write_json(state / "reader-session.json", dict(container=reader_id(project), expires=info["expires"]))
    return dict(project=project.c["project"], vault=scope["vault"], device=device,
                readerExpires=datetime.fromtimestamp(info["expires"], timezone.utc).astimezone().isoformat(),
                **verified)


def active_primary(project):
    return stack.call(project.docker + ["ps", "-q", "--filter", "volume=" + project.c["volume"]]).splitlines()


def isolate(home, project, backup, signer):
    session = json.loads((home / "state/reader-session.json").read_bytes())
    if not session["container"] or session["container"] != reader_id(project) or time.time() >= session["expires"]:
        raise ValueError("請先準備災備並重新核對讀者。")
    trust = json.loads((home / "state/reader-trust.json").read_bytes())
    source = maintenance.source_command(home, project, control.ROOT / "payload")
    maintenance.check_graph(project, project.c["project"], maintenance.SOURCE, source)
    maintenance.check_graph(project, backup.c["project"], maintenance.BACKUP, backup.run)
    source("stop", "-t", "2", *maintenance.SOURCE)
    backup.run("stop", "-t", "2", "worker", "snapshot")
    if active_primary(project):
        raise ValueError("主庫仍被掛載，已停止匯出。請核對本機使用狀態。")
    folder = home / "recovery" / secrets.token_hex(6)
    folder.mkdir(parents=True)
    result = json.loads(backup.run("run", "--rm", "--no-deps", "-T", "-v", str(folder) + ":/exports",
                                   "reader", "/usr/bin/python3", "-B", "/destination/reader.py",
                                   "--export", "/exports/portable"))
    cut = str(trust["cut"])
    if (active_primary(project) or result["signer"] != signer or
            result["baselines"][cut]["sha256"] != trust["baseline"]):
        raise ValueError("備份與災前核對的簽署者、檢查點或隔離條件不符。")
    return dict(project=project.c["project"], portable=str(folder / "portable"), activePrimaryMounts=0,
                cut=trust["cut"], baselineSha256=trust["baseline"], signerSha256=signer)
