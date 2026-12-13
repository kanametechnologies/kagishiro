"""Exercise only the dedicated preview window and record Win32 control observations."""
import argparse
import ctypes
from ctypes import wintypes
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.request
import ssl
from urllib.error import HTTPError

USER = ctypes.windll.user32
HANDLE = wintypes.HWND
WINDOW_CALLBACK = ctypes.WINFUNCTYPE(wintypes.BOOL, HANDLE, wintypes.LPARAM)
USER.SendMessageW.argtypes = [HANDLE, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
USER.SendMessageW.restype = wintypes.LPARAM


def windows(pid, parent=None):
    result = []
    def collect(hwnd, _):
        owner = wintypes.DWORD()
        USER.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid:
            result.append(hwnd)
        return True
    callback = WINDOW_CALLBACK(collect)
    if parent is None:
        USER.EnumWindows(callback, 0)
    else:
        USER.EnumChildWindows(parent, callback, 0)
    return result


def caption(hwnd):
    # Read the text of our own test process's control (not the desktop).
    buf = ctypes.create_unicode_buffer(12000)
    USER.SendMessageW(hwnd, 0x000D, len(buf), ctypes.addressof(buf))
    return buf.value


def docker(*args):
    return subprocess.check_output(["docker", "--context", "default", *args], text=True, encoding="utf8").strip()


def window_action(executable, home, button, action, expected=True, env=None, port=18443):
    cfg = subprocess.STARTUPINFO()
    cfg.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    cfg.wShowWindow = 0
    process = subprocess.Popen([executable, "--home", str(home)], startupinfo=cfg, env=env)
    window = None
    try:
        limit = time.monotonic() + 30
        while time.monotonic() < limit:
            window = next((h for h in windows(process.pid) if caption(h) == "Kagishiro Windows Preview"), None)
            if window:
                controls = {caption(h):h for h in windows(process.pid, window)}
                if button in controls:
                    break
            if process.poll() is not None:
                raise RuntimeError("preview window exited")
            time.sleep(0.20)
        else:
            raise RuntimeError("preview controls not available")
        previous = home / "last-operation.json"
        prior = previous.stat().st_mtime_ns if previous.is_file() else 0
        if button == "安裝 / 重試" and port != 18443:
            field = controls["18443"]
            data = ctypes.create_unicode_buffer(str(port))
            USER.SendMessageW(field, 0x000C, 0, ctypes.addressof(data))
            USER.SendMessageW(field, 0x0100, 0x0D, 0)
        # BM_CLICK invokes the actual WinForms button event and every production check.
        USER.SendMessageW(controls[button], 0x00F5, 0, 0)
        limit = time.monotonic() + 200
        while time.monotonic() < limit:
            if previous.is_file() and previous.stat().st_mtime_ns != prior:
                record = json.loads(previous.read_bytes())
                text = [caption(h) for h in windows(process.pid, window)]
                displayed = next((s for s in text if s.startswith(("完成：", "無法完成："))), None)
                if displayed and record["action"] == action and record["ok"] == expected:
                    observed=dict(button=button, window=caption(window), displayed=displayed, result=record)
                    if action == "install" and record["ok"] and "管理後臺" in controls:
                        USER.SendMessageW(controls["管理後臺"], 0x00F5, 0, 0)
                        observed["managementButton"] = next((caption(h) for h in windows(process.pid,window)
                            if caption(h).startswith("管理入口：")),None)
                    return observed
                if displayed and record["ok"] != expected:
                    raise RuntimeError(displayed)
            time.sleep(0.40)
        raise RuntimeError("window did not display the expected result")
    finally:
        if window:
            USER.PostMessageW(window, 0x10, 0, 0)
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.terminate()


def main():
    import os
    p = argparse.ArgumentParser()
    p.add_argument("setup", type=Path)
    p.add_argument("home", type=Path)
    p.add_argument("evidence", type=Path)
    p.add_argument("--control-project", required=True, help="A separate already-running trial project with a healthy gateway")
    p.add_argument("--port", default=18443, type=int)
    a = p.parse_args()
    exe = a.setup.resolve()
    home = a.home.resolve()
    if home.exists():
        raise ValueError("use a new dedicated installation directory")
    a.evidence.mkdir(parents=True, exist_ok=True)
    def save(name, record):
        (a.evidence / (name+".json")).write_text(json.dumps(record, ensure_ascii=False, indent=2)+"\n", encoding="utf8")
    image = "kagishiro-sp04-local:ef40a320eef61e95"
    engine = docker("info", "--format", "{{.OperatingSystem}} {{.ServerVersion}}")
    cache = docker("image", "ls", "-q", "--no-trunc", image)
    started = str(int(time.time()))
    witness = docker("ps", "-q", "--filter", "label=com.docker.compose.project=" + a.control_project,
                     "--filter", "label=com.docker.compose.service=gateway")
    if not witness or "\n" in witness:
        raise ValueError("expected exactly one control gateway")
    def control():
        return docker("inspect", witness, "--format", "{{.Id}} {{.State.Status}} {{.State.Health.Status}} {{.State.StartedAt}}")
    save("environment", dict(engine=engine, exeSha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
         sourcePC=sys.getwindowsversion().build, installationExisted=False, cachedImage=cache,
         externalNetworkDisconnected=False, witness=witness))
    negatives = {}
    negatives["remote"] = window_action(exe, home, "安裝 / 重試", "install", False,
                                        {**os.environ, "DOCKER_HOST":"tcp://192.0.2.1:2375"}, a.port)
    assert "其他端點" in negatives["remote"]["displayed"]
    with socket.socket() as bound:
        bound.bind(("127.0.0.1",a.port))
        bound.listen()
        negatives["port"] = window_action(exe, home, "安裝 / 重試", "install", False, port=a.port)
        assert "連接埠" in negatives["port"]["displayed"]
    save("negative-live", dict(cases=negatives, projectReserved=(home / "preview.json").exists(), control=control()))
    installed = window_action(exe, home, "安裝 / 重試", "install", port=a.port)
    save("install", installed)
    target = home / exe.name
    if not (home / "Kagishiro Windows Preview.lnk").is_file() or not target.is_file():
        raise RuntimeError("installed entry missing")
    initial = installed["result"]
    cfg = json.loads((home / "state/deployment.json").read_bytes())
    sslctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    sslctx.load_verify_locations(cadata=cfg["caPem"])
    try:
        with urllib.request.urlopen(initial["manage"],context=sslctx,timeout=8) as req:
            manage_code = req.status
    except HTTPError as err:
        manage_code = err.code
    check = control()
    stop = window_action(target, home, "停止", "stop")
    source_active = docker("ps", "-q", "--filter", "label=com.docker.compose.project="+initial["project"])
    archive_active = docker("ps", "-q", "--filter", "label=com.docker.compose.project="+initial["project"]+"-backup")
    with socket.socket() as s:
        closed = s.connect_ex(("127.0.0.1",a.port)) != 0
    through_stop = control()
    restart = window_action(target, home, "啟動", "start")
    final = restart["result"]
    keys = ["project","sourceVolume","backupVolume","manage","deployment","vault"]
    assert all(initial[k]==final[k] for k in keys) and not (source_active or archive_active)
    assert closed and check == through_stop == control() and " healthy " in check
    with socket.create_connection(("127.0.0.1",a.port),timeout=5) as connection:
        with sslctx.wrap_socket(connection,server_hostname="127.0.0.1") as tls:
            tls_digest = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
    save("lifecycle", dict(stop=stop, restart=restart, stableFields=keys, controlBefore=check,
         controlDuringStop=through_stop, controlAfter=control(), sourceWhileStopped=source_active.splitlines(),
         archiveWhileStopped=archive_active.splitlines(), tcpClosedWhileStopped=closed,
         resumedLeaf=tls_digest, initialManagementStatus=manage_code, installedEntry=target.name))
    events = docker("events","--since",started,"--until",str(int(time.time())+1),
                    "--filter","type=image","--format","{{.Action}} {{.Actor.ID}}").splitlines()
    save("image-events", dict(observedEngineImageEvents=events, imagePullCount=sum(r.startswith("pull ") for r in events),
                              composePullPolicy="never", intervalStarted=started))


if __name__ == "__main__":
    main()
