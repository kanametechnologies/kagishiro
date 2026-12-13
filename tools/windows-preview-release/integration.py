"""Exercise a signed Windows pair in a fresh, disposable local installation."""
import argparse
from contextlib import closing
import ctypes
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import secrets
import socket
import subprocess
import sys
from urllib.parse import urlsplit
from zipfile import ZipFile

from PIL import ImageGrab

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "core/infra/local/windows-preview"))
import check_maintenance as maintenance
from check_maintenance import gui, ui, Window, docker, read, resources, sha, write, wait_for
from check_enrollment import Wizard, main_window


def now():
    return datetime.now(timezone.utc).isoformat()


def click(hwnd):
    gui.USER.PostMessageW(hwnd, 0x00F5, 0, 0)


def fill(hwnd, value):
    text = ctypes.create_unicode_buffer(str(value))
    gui.USER.SendMessageW(hwnd, 0x000C, 0, ctypes.addressof(text))


def dialog_action(args, label, action):
    """Use only the native dialogs owned by this freshly started installer."""
    proc = subprocess.Popen([args.exe, "--home", args.home])
    pid = proc.pid
    window = None

    def named(parent, name):
        return next((h for h in gui.windows(pid, parent) if gui.caption(h) == name), None)

    def edit(parent):
        for h in gui.windows(pid, parent):
            cls = ctypes.create_unicode_buffer(120)
            gui.USER.GetClassNameW(h, cls, 120)
            if "EDIT" in cls.value.upper() and gui.USER.IsWindowVisible(h):
                return h

    def completed():
        data = read(args.home / "last-operation.json")
        if data["action"] != action:
            return None
        if not data["ok"]:
            raise RuntimeError(data["reason"])
        return data

    try:
        window = wait_for(lambda: main_window(pid, "Kagishiro Windows Preview"), 20)
        click(wait_for(lambda: named(window, label), 15))
        if action == "prepare-plugin":
            picker = wait_for(lambda: main_window(pid, "選取已核准的 Chrome 離線 ZIP"), 20)
            field = wait_for(lambda: edit(picker), 10)
            fill(field, args.plugin)
            click(gui.USER.GetDlgItem(picker, 1))
            prompt = wait_for(lambda: main_window(pid, "驗證發布者"), 20)
            fill(wait_for(lambda: edit(prompt), 10), args.pin.read_text().strip())
            ok = wait_for(lambda: named(prompt, "確定") or named(prompt, "OK") or gui.USER.GetDlgItem(prompt, 1), 10)
            click(ok)
        else:
            dialog = wait_for(lambda: main_window(pid, "隔離主庫"), 15)
            assert gui.USER.SendMessageW(dialog, 0x0400, 0, 0) & 0xffff == 7
            click(gui.USER.GetDlgItem(dialog, 6))
        return wait_for(completed, 200)
    finally:
        if window:
            gui.USER.PostMessageW(window, 0x10, 0, 0)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.terminate()


def answer(record):
    return dict(recordSha256=ui.digest(ui.canonical(record)),
                fields={k: ui.digest(v.encode()) for k, v in record["fields"].items()},
                customSha256=ui.digest(ui.canonical(record["custom"])))


def integrity(args):
    with ZipFile(args.plugin) as z:
        files = [name for name in z.namelist() if name.startswith("chromium/")]
        folder = args.home / "Chrome/extension"
        for name in files:
            assert z.read(name) == (folder / name.removeprefix("chromium/")).read_bytes()
        ledger = read(args.home / "Chrome/chrome-files.json")["files"]
        assert ledger == {p.relative_to(folder).as_posix(): sha(p) for p in folder.rglob("*") if p.is_file()}
        assert len(ledger) == len(files) + 4
        return dict(immutable=len(files), installed=len(ledger), matching=True)


def launch(args):
    stage = args.stage
    manifest = read(stage / "release-manifest.json")
    args.exe = stage / manifest["setup"]["name"]
    args.plugin = stage / manifest["plugin"]["name"]
    subprocess.run([args.verifier, "gui", stage, args.pin, args.out / "01-verify.png"], check=True)
    assert sha(args.exe) == manifest["setup"]["sha256"] and sha(args.plugin) == manifest["plugin"]["sha256"]
    assert sha(stage / "source-lock.json") == manifest["sourceTree"]
    volumes = set(docker("volume", "ls", "-q").splitlines())
    old_projects = set(docker("ps", "-a", "--format", '{{.Label "com.docker.compose.project"}}').splitlines())
    assert not args.home.exists()
    env = dict(started=now(), version=manifest["version"], exe=sha(args.exe), plugin=sha(args.plugin),
               os=platform.platform(), machine=platform.machine(), descriptor=sha(stage / "release-manifest.json"),
               engine=docker("info", "--format", "{{.OperatingSystem}} {{.ServerVersion}}"),
               compose=docker("compose", "version", "--short"), newHome=True, newProfile=True,
               previousKagishiroVolumeCount=sum(v.startswith("kg-") for v in volumes),
               cachedImage=bool(docker("image", "ls", "-q", "kagishiro-sp04-local:ef40a320eef61e95")),
               hostOffline=False, verifier="independent WinForms", automatedProfileTrust=True)
    write(args.out / "environment.json", env)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    setup = gui.window_action(args.exe, args.home, "安裝 / 重試", "install", port=port)["result"]
    args.project = setup["project"]
    assert args.project not in old_projects and args.project + "-backup" not in old_projects
    topology = owned(args)
    assert all(volumes.isdisjoint(scope["volumes"]) for scope in topology.values())
    assert setup["ok"] and len(setup["source"]) == 5 and len(setup["backup"]) == 4
    ids = [cid for scope in topology.values() for cid in scope["containers"].values()]
    inspected = json.loads(docker("inspect", *ids))
    assert len(ids) == 9 and all(v["Image"] == setup["image"] for v in inspected)
    env["runtimeNetworks"] = {v["Config"]["Labels"]["com.docker.compose.service"]:
                             v["HostConfig"]["NetworkMode"] for v in inspected}
    write(args.out / "environment.json", env)
    write(args.out / "installation.json", dict(setup=setup, resources=topology, previousVolumesReused=0))
    print("Fresh retained installation", args.project, flush=True)
    project = ui.devices.project_at(args.home / "state")
    assert not maintenance.public_state(project)["devices"]
    profile = args.home / "Chrome/profile"
    ui.initialize_profile(args.chrome, profile)
    ui.devices.trust_test_roots(profile, [project.c])
    ui.devices.enable_chain_observation(profile)
    instance = Window(args.chrome, profile, args.home / "Chrome/extension")
    instance.native = True
    with instance as br:
        assert not br.installed()
        prepared = dialog_action(args, "準備 Chrome 插件", "prepare-plugin")
        assert prepared["archiveSha256"] == env["plugin"]
        assert prepared["vault"] == setup["vault"] and prepared["deployment"] == setup["deployment"]
        wait_for(lambda: any(row["url"].endswith("chrome-guide.html")
                             for row in br.browser.call("Target.getTargets")["targetInfos"]), 15)
    return setup, project


def owned(args):
    return {name: resources(name) for name in (args.project, args.project + "-backup")}


def register(args, setup, project, master):
    empty = maintenance.public_state(project)
    assert not any(empty[k] for k in ("devices", "vaults", "versions"))
    with maintenance.browser(args, first=True) as br, closing(Wizard(args.exe, args.home)) as wiz:
        ImageGrab.grab(window=wiz.window).save(args.out / "02-authorization.png")
        assert br.origin == gui.caption(wiz.fields[7])
        key = br.js("JSON.parse(document.querySelector('#public-key').textContent)")
        device = br.js("document.querySelector('#identity').textContent")
        assert device == ui.devices.info(br)["signing"]
        assert setup["vault"] in gui.caption(wiz.fields[0]) and setup["deployment"] in gui.caption(wiz.fields[0])
        grant = wiz.authorize(key, device)
        first = ui.devices.act(br, "first", {"master": master, "first-code": grant})
        assert first["committed"] and first["device"] == device and first["vault"] == setup["vault"]
        public = ui.public_binding(br, master, args.work / "public")
        wiz.activate(public)
        assert read(public) == read(args.home / "state/management-public.json")
        post = maintenance.public_state(project)
        assert post["devices"] == [[device, "active"]] and post["vaults"] == [setup["vault"]]
        args.origin = br.origin
        write(args.out / "enrollment.json", dict(blank=empty, registered=post, device=device, chrome=br.version,
              origin=br.origin, signedPublicBinding=sha(public), files=integrity(args), nativePicker=True))
    print("Registered one device via the installed extension and WinForms", flush=True)
    return device


def manage(args, setup, device, master, label):
    with maintenance.browser(args) as br, closing(Wizard(args.exe, args.home)) as wiz:
        assert br.origin == args.origin and ui.devices.info(br)["signing"] == device
        win = ui.management_login(br, setup["manage"], wiz, master)
        state = win.state()
        assert state["passwordInputs"] == 0 and len(state["rows"]) == 1 and state["rows"][0]["id"] == device
        assert all(state["scope"][k] == setup[k] for k in ("deployment", "vault"))
        win.shot(args.out / (label + ".png"))
        write(args.out / (label + ".json"), dict(page=state, urls=dict(br.proc.stdout.origins), at=now()))


def edit(args, project, master, docs):
    with maintenance.browser(args) as br, closing(Wizard(args.exe, args.home)) as wiz:
        ui.page(br, "items.html")
        ui.item.login(br, wiz, master)
        ui.item.action(br, "new-login")
        saved = [ui.save_login(br, master, doc) for doc in docs]
        first, last = saved
        assert first["id"] == last["id"] and [v["version"] for v in saved] == [1, 2]
        assert first["operationId"] != last["operationId"]
        ui.item.action(br, "close")
        assert br.js("document.querySelector('#document').hidden")
        ui.item.action(br, "refresh")
        ids = br.js("Array.from(document.querySelectorAll('#list button'), el=>el.dataset.item)")
        assert ids == [last["id"]]
        start = len(br.tab.requests)
        ui.item.action(br, "select", selector='button[data-item="' + ids[0] + '"]')
        observed = ui.read_login(br, master, docs[1])
        assert observed == last
        path = "/items/" + ids[0] + "/record"
        gets = [urlsplit(r["url"]).path for r in br.tab.requests[start:]
                if r["method"] == "GET" and urlsplit(r["url"]).path == path]
        assert gets
        assert all(urlsplit(r["url"]).hostname == "127.0.0.1" for r in br.tab.requests)
        state = maintenance.public_state(project)
        assert state["versions"] == [[row["id"], row["version"], row["operationId"]] for row in saved]
        write(args.out / "writes.json", dict(committed=saved, closed=True, list=ids, freshGets=gets,
              reopened=observed, at=now(), database=state, gatewayRequests=len(br.tab.requests)))
    print("Saved v1/v2, closed, relisted and reopened one item", flush=True)
    return saved


def rebuild(args, setup, project, master, docs, device, last):
    before = owned(args)
    rebuilt = gui.window_action(args.exe, args.home, "保留資料重建", "rebuild")["result"]
    after = owned(args)
    for scope in before:
        a, b = before[scope], after[scope]
        assert a["volumes"] == b["volumes"] and a["containers"].keys() == b["containers"].keys()
        assert all(v != b["containers"][k] for k,v in a["containers"].items())
    assert all(setup[k] == rebuilt[k] for k in ("manage", "deployment", "vault", "project", "sourceVolume", "backupVolume"))
    manage(args, rebuilt, device, master, "04-management-rebuilt")
    with closing(Wizard(args.exe, args.home)) as wiz:
        readback = maintenance.read_item(args, wiz, device, master, docs[1], last, headed=True)
    assert maintenance.public_state(project) == read(args.out / "writes.json")["database"]
    write(args.out / "rebuild.json", dict(before=before, after=after, read=readback, vault=rebuilt["vault"],
          deployment=rebuilt["deployment"], at=now()))
    print("New containers, same identity and full v2 in headed Chrome", flush=True)


def unmounted(setup):
    ids = docker("ps", "-q", "--filter", "volume=" + setup["sourceVolume"]).splitlines()
    source = docker("ps", "-q", "--filter", "label=com.docker.compose.project=" + setup["project"]).splitlines()
    assert not ids and not source
    return dict(at=now(), runningSource=source, primaryMounts=ids)


def recover(args, setup, master, docs, device, saved):
    ready = gui.window_action(args.exe, args.home, "準備災備讀取", "prepare-reader")["result"]
    assert ready["cut"] == 2 and ready["device"] == device
    with maintenance.browser(args) as br, closing(Wizard(args.exe, args.home)) as wiz:
        ui.page(br, "documents.html")
        pin = ui.files.action(br, "pin", {**ui.devices.inputs(wiz, master), "item": saved[0]["id"]})
        assert pin.get("baseline") == ready["baselineSha256"] and pin["device"] == device, pin.get("error")
    trust = read(args.home / "state/reader-trust.json")
    evidence = dict(ready=ready, pin=pin, checkpoint=trust["receipt"], files=integrity(args), versions=[])
    write(args.out / "checkpoint.json", evidence)
    print("Verified two backup versions and pinned reader in Chrome", flush=True)
    isolated = dialog_action(args, "隔離主庫並匯出備份", "isolate")
    evidence["before"] = unmounted(setup)
    evidence["archiveVolume"] = setup["backupVolume"]
    evidence["primaryVolume"] = setup["sourceVolume"]
    assert isolated["activePrimaryMounts"] == 0 and isolated["baselineSha256"] == pin["baseline"]
    archive = Path(isolated["portable"])
    assert archive.resolve().is_relative_to(args.home / "recovery")
    reader = read(args.home / "state/reader-session.json")["container"]
    def mounts(cid):
        info, = json.loads(docker("inspect", cid))
        result = {m["Destination"]: m["Name"] for m in info["Mounts"] if m["Type"] == "volume"}
        assert setup["sourceVolume"] not in result.values()
        return result
    evidence["verifierMounts"] = mounts(reader)
    backup = resources(args.project + "-backup")
    evidence["backupMounts"] = {role:mounts(backup["containers"][role]) for role in ("destination","reader")}
    assert evidence["backupMounts"]["destination"]["/archive"] == setup["backupVolume"]
    with Window(args.chrome, args.home / "Chrome/profile", args.home / "Chrome/extension") as br:
        installed, = br.installed()
        assert "chrome-extension://" + installed["id"] == args.origin
        br.tab.call("Network.enable")
        br.visit(args.origin + "/documents.html")
        evidence["selection"] = br.attach_dir(archive)
        for seq, (row, doc) in enumerate(zip(saved, docs), 1):
            directory = args.work / ("recovered-" + str(seq))
            ui.files.download_dir(br, directory)
            result = ui.files.action(br, "restore", dict(master=master, item=row["id"], version=seq, seq=seq))
            assert result.get("operationId") == row["operationId"], result.get("error")
            assert result["device"] == device and not result["extractable"]
            assert result["manifest"] == trust["receipt"]["manifest"]["versions"][seq-1]
            assert result["finish"]["action"] == "read-complete"
            filename = row["id"] + "-v" + str(seq) + ".json"
            downloaded = ui.files.downloaded(directory, dict(name=filename, length=len(ui.canonical(doc)),
                                                              sha256=row["recordSha256"]))
            assert read(directory / filename) == doc and result["recordSha256"] == downloaded["sha256"]
            evidence["versions"].append(dict(download=downloaded, operation=row["operationId"], version=seq,
                device=device, privateKeyExtractable=result["extractable"], complete=result["finish"]["action"],
                manifest=result["manifest"], comparison=answer(read(directory / filename)), isolation=unmounted(setup)))
            (directory / filename).unlink()
        evidence["routes"] = [urlsplit(r["url"]).path for r in br.tab.requests]
        assert all(r["url"].startswith(trust["authority"] + "/") for r in br.tab.requests)
        assert evidence["routes"].count("/finish") >= 2
    evidence["after"] = unmounted(setup)
    write(args.out / "restore.json", evidence)
    print("Restored both exact revisions without live primary mounts", flush=True)


def run(args):
    args.work = args.work.resolve()
    assert args.work.parent == ROOT / ".trial" and args.work.name.startswith("wrel-int-")
    args.work.mkdir()
    args.out = args.work / "evidence"
    args.out.mkdir()
    args.home = args.work / "owner"
    args.stage = args.stage.resolve()
    docs = maintenance.oracle()
    master = secrets.token_urlsafe(32)
    write(args.out / "oracle.json", dict(created=now(), versions=[answer(doc) for doc in docs]))
    try:
        setup, project = launch(args)
        device = register(args, setup, project, master)
        manage(args, setup, device, master, "03-management")
        saved = edit(args, project, master, docs)
        rebuild(args, setup, project, master, docs, device, saved[-1])
        recover(args, setup, master, docs, device, saved)
        result = gui.window_action(args.exe, args.home, "啟動", "start")["result"]
        assert result["vault"] == setup["vault"] and maintenance.public_state(project) == read(args.out / "writes.json")["database"]
        write(args.out / "resumed.json", dict(project=args.project, source=len(result["source"]),
              backup=len(result["backup"]), vault=result["vault"], at=now()))
    finally:
        if hasattr(args, "project"):
            stopped = maintenance.run_setup(args.exe, args.home, "stop")
            assert stopped["project"] == args.project
            write(args.out / "stopped.json", dict(at=now(), project=args.project,
                  running={p:docker("ps", "-q", "--filter", "label=com.docker.compose.project=" + p).splitlines()
                           for p in (args.project, args.project + "-backup")}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("stage", "verifier", "pin", "work"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--chrome", default=r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    run(parser.parse_args())
