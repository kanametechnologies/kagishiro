"""Local Windows first-device enrollment. The UI passes transient data through anonymous pipes."""
import hashlib
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import owner

control = owner.control
LOCAL = HERE.parent


def extension_origin(home):
    # Chrome derives the unpacked extension ID from the absolute Windows path's UTF-16 bytes.
    path = str((home / "Chrome/extension").resolve())
    path = path[0].upper() + path[1:] if path[1:2] == ":" else path
    digest = hashlib.sha256(path.encode("utf-16le")).hexdigest()[:32]
    return "chrome-extension://" + "".join(chr(97 + int(n, 16)) for n in digest)


def write_public(file, data):
    if file.exists():
        if json.loads(file.read_bytes()) != data:
            raise ValueError("現有公開綁定不同，請核對這次安裝及原設備。")
        return
    with NamedTemporaryFile(dir=file.parent, delete=False) as stream:
        stream.write(control.binding.json_bytes(data))
        stream.flush()
        os.fsync(stream.fileno())
    try:
        os.link(stream.name, file)
    finally:
        Path(stream.name).unlink()


def compose(home, project, release):
    state = home / "state"
    if json.loads((state / "wrel-extension.json").read_bytes()) != {"origin": extension_origin(home)}:
        raise ValueError("專用插件位置與目前安裝不符。")
    backup = owner.backup_for(home, project.c)
    volume = backup.c["project"] + "_progress"
    labels = json.loads(owner.docker("volume", "inspect", volume))[0].get("Labels") or {}
    if (labels.get("com.docker.compose.project"), labels.get("com.docker.compose.volume")) != (backup.c["project"], "progress"):
        raise ValueError("備份進度卷與本部署不符。")
    pair = control.ROOT / "core/enrollment/pair-request"
    files = [*owner.stack.FILES, LOCAL / "chrome-binding/compose.yaml", pair / "compose.yaml"]
    files.extend(LOCAL / role / "compose.yaml" for role in (
        "chrome-devices", "management-login", "management-web", "chrome-items", "chrome-files", "chrome-stack"))
    command = project.docker + ["compose", "-p", project.c["project"]]
    for file in files:
        command.extend(["-f", str(file)])
    env = {**project.env, "PAIR_SOURCE": str(pair), "PAIR_AUTHORITY": str(release / "payload/authority"),
           "KG_MANAGEMENT_BINDING": str(state / "management-public.json"), "KG_ITEM_PROGRESS": volume,
           "KG_FILE_EXTENSION": extension_origin(home)}
    return lambda *args: owner.stack.call(command + list(args), env=env)


def resume(home, release):
    if not (home / "state/management-public.json").is_file():
        raise ValueError("請從原插件重新選擇公開管理綁定檔。")
    project = owner.stack.Stack(owner.read_state(home))
    compose(home, project, release)("up", "-d", "--wait", "--wait-timeout", "90", *owner.ROLES)
    return {"manage": control.binding.prepare(home / "state")["origin"] + "/manage/"}


def verify(project, pins, public):
    linked = project.admin("state")["linked"]
    if not linked:
        raise ValueError("請先在可信插件完成首台設備註冊。")
    first = linked[0]
    expected = {key: pins[key] for key in ("vault", "deployment", "source")}
    expected.update(schema="kg-management-install-v1", owner=first["subject"], device=first["publicKeyJkt"])
    command = project.docker + ["exec", "-i", project.compose("ps", "-q", "backend"), "/usr/bin/python3", "-Bc",
                                 (HERE / "verify_binding.py").read_text(encoding="utf8")]
    if owner.stack.call(command, body=json.dumps(dict(expected=expected, data=public))) != "verified":
        raise ValueError("簽署的公開綁定無效。")
    return expected


def operate(home, action, data, release=control.ROOT):
    state = home / "state"
    owner.check_engine()
    with owner.stack.locked(home):
        project = owner.stack.Stack(owner.read_state(home))
        if action == "resume":
            return resume(home, release)
        pins = control.binding.prepare(state)
        prepared = json.loads((home / "Chrome/extension/deployment.json").read_bytes())
        if pins != prepared:
            raise ValueError("請先從本次安裝準備及核對專用 Chrome 插件。")
        if action == "status":
            return {**pins, "linked": len(project.admin("state")["linked"]), "extension": extension_origin(home),
                    "active": (state / "management-public.json").is_file()}
        if action == "codes":
            values = project.admin("codes")
            return {k: values[k] for k in ("ownerCode", "mfaCode")}
        if action == "authorize":
            key = data["key"]
            if set(key) != {"kty", "crv", "x", "y"}:
                raise ValueError("請貼上插件顯示的公開 JWK。")
            trust = control.control(project, "device-pair-trust", {})["scope"]
            if any(trust[k] != pins[k] for k in ("deployment", "vault")):
                raise ValueError("此設備申請與本機部署不符。")
            return control.control(project, "first-authorize", dict(key=key, owner=trust["owner"],
                                   fingerprint=data["fingerprint"], codes={k:data[k] for k in ("ownerCode", "mfaCode")}))
        if action == "activate":
            if data["extension"] != extension_origin(home):
                raise ValueError("插件識別與本安裝的專用目錄不符。")
            file = Path(data["publicFile"])
            if not file.is_file() or file.stat().st_size > 8192:
                raise ValueError("請選擇可信插件匯出的公開綁定 JSON。")
            public = json.loads(file.read_bytes())
            expected = verify(project, pins, public)
            # A retry can finish the last Compose transition using these two immutable public pins.
            pin = state / "management-public.json"
            if pin.exists() and json.loads(pin.read_bytes())["binding"] != public["binding"]:
                raise ValueError("目前部署已有不同的首機管理綁定。")
            write_public(state / "wrel-extension.json", {"origin": data["extension"]})
            composition = compose(home, project, release)
            cid = project.compose("ps", "-q", "backend")
            previous = owner.docker("inspect", cid, "--format", '{{index .Config.Labels "com.docker.compose.config-hash"}}')
            hashes = (control.compose(project, release / "payload", "config", "--hash", "backend"),
                      composition("config", "--hash", "backend"))
            if previous not in [v.split()[-1] for v in hashes]:
                raise ValueError("目前後端配置不同，已停止啟用。")
            if not pin.exists():
                write_public(pin, public)
            composition("up", "-d", "--no-deps", "--wait", "--wait-timeout", "90", "backend")
            if control.binding.prepare(state) != pins:
                raise ValueError("部署識別在啟用期間改變。")
            return {**expected, "manage": pins["origin"] + "/manage/"}
        raise ValueError("不支援的操作。")


if __name__ == "__main__":
    try:
        home, action = sys.argv[1:]
        print(json.dumps(operate(Path(home).resolve(), action, json.load(sys.stdin))))
    except Exception as error:
        print("本機首機引導無法完成，請核對公開資料、首機狀態與 Rancher。", file=sys.stderr)
        sys.exit(1)
