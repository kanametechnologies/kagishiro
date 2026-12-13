"""Lifecycle entry point embedded with the Windows preview installer."""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys

HERE = Path(__file__).resolve().parent
LOCAL = HERE.parent
ROOT = LOCAL.parents[2]
sys.path[:0] = [str(HERE), str(LOCAL / "chrome-devices"), str(LOCAL / "backup-deadline")]
import control
from ops import Backup
import maintenance
import recovery

stack = control.binding.stack
DOCKER = ["docker", "--context", "default"]
PIPE = "npipe:////./pipe/docker_engine"
ROLES = ("backend", "gateway", "receiver", "sms", "email")
BACKUP_ROLES = ("destination", "reader", "worker", "snapshot")
MIN_SPACE = 256 * 1024**2


class Prerequisite(ValueError):
    pass


def run(args):
    return subprocess.run(args, capture_output=True, encoding="utf-8", errors="replace", timeout=40)


def check_engine():
    if not shutil.which("docker"):
        raise Prerequisite("找不到 Docker CLI。請完成 Rancher Desktop 初始化，再按重試。")
    if os.environ.get("DOCKER_HOST", PIPE).lower() != PIPE:
        raise Prerequisite("Docker 指向其他端點。請選用這台電腦的 Rancher Desktop，再按重試。")
    selected = run(["docker", "context", "show"])
    if selected.returncode or selected.stdout.strip() not in ("default", "rancher-desktop"):
        raise Prerequisite("Docker context 未指向本機 Rancher。請核對目前 context，再按重試。")
    for context in {selected.stdout.strip(), "default"}:
        desc = run(["docker", "context", "inspect", context])
        if desc.returncode or json.loads(desc.stdout)[0]["Endpoints"]["docker"]["Host"].lower() != PIPE:
            raise Prerequisite("Docker context 並非核准的本機 named pipe。請核對端點，再按重試。")
    result = run(DOCKER + ["info", "--format", "{{.OperatingSystem}}|{{.OSType}}|{{.Architecture}}"])
    if result.returncode:
        if shutil.which("rdctl"):
            settings = run(["rdctl", "list-settings"])
            if not settings.returncode and json.loads(settings.stdout).get("containerEngine", {}).get("name") == "containerd":
                raise Prerequisite("Rancher 使用 containerd。請自行確認現有工作負載，再選擇 Moby 引擎並重試。")
        raise Prerequisite("本機 Rancher 的 Docker API 未就緒。請啟動 Rancher Desktop，確認 Moby 引擎就緒，再按重試。")
    system, platform, arch = result.stdout.strip().split("|")
    if "Rancher Desktop" not in system or platform != "linux" or arch not in ("x86_64", "amd64"):
        raise Prerequisite("需要本機 Rancher Desktop 的 Linux x64 Moby 引擎。請檢查引擎設定，再按重試。")
    if run(DOCKER + ["compose", "version"]).returncode:
        raise Prerequisite("本機缺少 Docker Compose。請修復 Rancher Desktop，再按重試。")
    return system


def check_space(path, free=None):
    available = shutil.disk_usage(path).free if free is None else free
    if available < MIN_SPACE:
        raise Prerequisite("可用空間不足 256 MiB。請釋放本機空間，再按重試。")


def check_port(port):
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            listener.bind(("127.0.0.1", port))
        except OSError as err:
            raise Prerequisite("預定回環連接埠無法使用。請釋放連接埠或在首次安裝選另一個埠，再按重試。") from err


def docker(*args):
    return stack.call(DOCKER + list(args))


def import_image():
    previous = docker("image", "ls", "--no-trunc", "-q", stack.IMAGE)
    if previous and previous != stack.DIGEST:
        raise Prerequisite("本機同名映像的摘要不同。請核對既有安裝，再按重試。")
    docker("image", "load", "-i", str(ROOT / "payload/image.tar"))
    if docker("image", "inspect", stack.IMAGE, "--format", "{{.Id}}") != stack.DIGEST:
        raise ValueError("包內映像摘要不符。")


def backup_for(home, config, create=False):
    path = home / "archive.json"
    identity = config["identity"]
    expected = dict(project=config["project"] + "-backup", sourceVolume=config["volume"],
                    archiveVolume=config["project"] + "-archive", sourceId=identity["source"],
                    vaultId=identity["vault"], database="enrollment.sqlite",
                    baselineSeconds=3600, retentionSeconds=86400)
    if create and not path.exists():
        project_filter = "label=com.docker.compose.project=" + expected["project"]
        if (docker("volume", "ls", "-q", "--filter", "name=^" + expected["archiveVolume"] + "$")
                or docker("ps", "-aq", "--filter", project_filter)
                or docker("volume", "ls", "-q", "--filter", project_filter)
                or docker("network", "ls", "-q", "--filter", project_filter)):
            raise ValueError("備份卷已存在，請使用當初的安裝資料。")
        with path.open("x", encoding="utf8") as out:
            json.dump(expected, out)
    if json.loads(path.read_bytes()) != expected:
        raise ValueError("來源與備份專案的綁定不符。")
    return Backup(path)


def read_state(home):
    config = json.loads((home / "state/deployment.json").read_bytes())
    # Each installer owns exactly one random project even if a copied file is selected.
    reservation = json.loads((home / "preview.json").read_bytes())
    if (config["project"], config["port"], config["volume"], config["context"]) != (
            reservation["project"], reservation["port"], reservation["project"] + "_vault", "default"):
        raise ValueError("部署與本安裝的專案資訊不符。")
    return config


def install_source(home, port):
    reservation = home / "preview.json"
    if not reservation.exists():
        check_port(port)
        temporary = home / "preview.tmp"
        temporary.write_text(json.dumps(dict(project="kg-win-" + secrets.token_hex(6), port=port)), encoding="utf8")
        temporary.replace(reservation)
    requested = json.loads(reservation.read_bytes())
    state = home / "state/deployment.json"
    if state.exists() and "identity" in read_state(home):
        return
    if not state.exists():
        check_port(requested["port"])
    import_image()
    receipt = home / "image-loaded.tmp"
    receipt.write_text(json.dumps(dict(project=requested["project"], image=stack.DIGEST)), encoding="utf8")
    receipt.replace(home / "image-loaded.json")
    stack.call([sys.executable, "-B", str(LOCAL / "persistent-stack/stack.py"),
                "install", str(home / "state"), "--project", requested["project"],
                "--port", str(requested["port"])])


def topology(project, roles):
    ids = docker("ps", "-q", "--filter", "label=com.docker.compose.project=" + project).splitlines()
    if not ids:
        raise ValueError("服務未就緒：" + project)
    result = {}
    for info in json.loads(docker("inspect", *ids)):
        role = info["Config"]["Labels"]["com.docker.compose.service"]
        health = info["State"].get("Health", {}).get("Status", info["State"]["Status"])
        if info["Image"] != stack.DIGEST or health not in ("healthy", "running"):
            raise ValueError(project + " 服務未就緒：" + role)
        result[role] = dict(id=info["Id"], health=health, ports=info["NetworkSettings"]["Ports"] or {},
                            volumes=sorted(m["Name"] for m in info["Mounts"] if m["Type"] == "volume"))
    if set(result) != set(roles):
        raise ValueError(project + " 服務清冊不符。")
    return result


def report(config, scheme, backup):
    source = topology(config["project"], ROLES)
    destination = topology(backup.c["project"], BACKUP_ROLES)
    expected = {"8443/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(config["port"])}]}
    for name, role in (*source.items(), *destination.items()):
        if role["ports"] != (expected if name == "gateway" else {}):
            raise ValueError("服務監聽範圍不符：" + name)
    if config["volume"] not in source["backend"]["volumes"] or backup.c["archiveVolume"] not in destination["destination"]["volumes"]:
        raise ValueError("卷與已登記的來源或目的地不符。")
    return dict(project=config["project"], deployment=config["identity"]["deployment"], vault=config["vault"],
                manage=scheme + "/manage/", backupVolume=backup.c["archiveVolume"],
                sourceVolume=config["volume"], source=source, backup=destination, image=stack.DIGEST)


def operate(action, home, port):
    check_engine()
    config_path = home / "state/deployment.json"
    home.mkdir(parents=True, exist_ok=True)
    with stack.locked(home):
        if action == "install":
            check_space(home)
            install_source(home, port)
        if not config_path.exists():
            raise Prerequisite("尚未建立本機部署。請先選安裝。")
        config = read_state(home)
        project = stack.Stack(config)
        binaries = ROOT / "payload"
        backup = backup_for(home, config, create=action == "install")
        if action in ("prepare-reader", "isolate"):
            maintenance.check_volume_pin(home, project, backup, require=True)
            signer = recovery.check_signer(home, backup)
            if action == "prepare-reader":
                return recovery.prepare(home, project, backup, signer)
            return recovery.isolate(home, project, backup, signer)
        if action in ("stop", "uninstall", "rebuild"):
            recovery.stop_reader(project)
        if action == "stop":
            backup.run("stop")
            control.compose(project, binaries, "stop", *ROLES)
            return dict(project=config["project"], stopped=True, backupVolume=backup.c["archiveVolume"],
                        manage="https://127.0.0.1:" + str(config["port"]) + "/manage/")
        if action == "uninstall":
            return maintenance.uninstall(home, project, binaries, backup)
        if action in ("start", "install", "rebuild"):
            if not docker("ps", "-q", "--filter", "label=com.docker.compose.project=" + config["project"],
                          "--filter", "label=com.docker.compose.service=gateway"):
                check_port(config["port"])
            if action == "rebuild":
                maintenance.rebuild(home, project, binaries, backup)
            else:
                maintenance.start(home, project, binaries, backup)
            recovery.check_signer(home, backup, initialize=action == "install")
        pins = control.binding.prepare(home / "state")
        return report(config, pins["origin"], backup)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=("install", "start", "stop", "status", "rebuild", "uninstall",
                                     "prepare-reader", "isolate"))
    p.add_argument("home", type=Path)
    p.add_argument("port", type=int)
    a = p.parse_args()
    try:
        print(json.dumps(operate(a.action, a.home.resolve(), a.port), ensure_ascii=False))
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
