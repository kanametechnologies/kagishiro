"""Exercise the standalone web page with a real browser and a fresh, local Compose project."""
import argparse
import base64
import json
import hashlib
import os
import secrets
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import websocket

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "core/infra/local/web-demo/compose.yaml"


def wait(fn, description):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            result = fn()
            if result:
                return result
        except (OSError, ValueError):
            pass
        time.sleep(.08)
    raise AssertionError(description)


class Tab:
    def __init__(self, devtools, url):
        with urlopen(Request(devtools + "/json/new?about:blank", method="PUT"), timeout=5) as r:
            target = json.load(r)
        self.ws = websocket.create_connection(target["webSocketDebuggerUrl"], suppress_origin=True, timeout=10)
        self.n = 0
        navigation = self.command("Page.navigate", {"url": url})
        if navigation.get("errorText"):
            raise RuntimeError(navigation["errorText"])
        self.until("document.readyState === 'complete' && !!document.getElementById('auth')")

    def command(self, method, params):
        self.n += 1
        self.ws.send(json.dumps({"id": self.n, "method": method, "params": params}))
        while True:
            result = json.loads(self.ws.recv())
            if result.get("id") == self.n:
                if "error" in result:
                    raise RuntimeError(method)
                return result["result"]

    def js(self, expression):
        result = self.command("Runtime.evaluate", {"expression": expression, "returnByValue": True})
        if "exceptionDetails" in result:
            raise RuntimeError("browser evaluation failed")
        return result["result"].get("value")

    def until(self, expression):
        wait(lambda: self.js(expression), expression)

    def field(self, element, value):
        self.js(f"document.getElementById('{element}').value = {json.dumps(value)}")

    def click(self, element):
        self.command("Page.bringToFront", {})
        self.js(f"document.getElementById('{element}').click()")

    def login(self, password, create=False):
        self.until("!document.getElementById('enter').disabled")
        self.field("master", password)
        if create:
            self.field("confirm", password)
        self.click("enter")
        self.until("!document.getElementById('desk').hidden")

    def screenshot(self, name):
        Path(name).write_bytes(base64.b64decode(self.command("Page.captureScreenshot", {})["data"]))


def verify(image, chrome, screenshot_dir, evidence=None):
    project = "kg-web-check-" + secrets.token_hex(6)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = {**os.environ, "KAGISHIRO_LOCAL_IMAGE": image, "KAGISHIRO_WEB_PORT": str(port)}
    origin = f"http://127.0.0.1:{port}"
    def compose(*args, **kwargs):
        return subprocess.run(["docker", "compose", "-p", project, "-f", str(COMPOSE), *args], env=env,
                              check=True, capture_output=True, **kwargs)
    def ready():
        with urlopen(origin + "/api/vault", timeout=3) as r:
            return r.status == 200

    master, one, two = [secrets.token_urlsafe(20) for _ in range(3)]
    title = "本機測試 " + secrets.token_hex(4)
    def persisted():
        query = ("import sqlite3,json; db=sqlite3.connect('/data/web.sqlite');"
                 "print(json.dumps(db.execute('SELECT item_id,version,sha256,operation_id FROM item_versions ORDER BY version').fetchall()))")
        cid = compose("ps","-q","web").stdout.decode().strip()
        info, = json.loads(subprocess.check_output(["docker","inspect",cid]))
        volume, = [m["Name"] for m in info["Mounts"] if m["Destination"] == "/data"]
        return {"container":cid, "volume":volume, "rows":json.loads(compose("exec","-T","web","/usr/bin/python3","-c",query).stdout)}
    record = {"project":project, "image":image, "extensionsDisabled":True, "startedUTC":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime())}
    try:
        compose("up", "-d")
        wait(ready, "web ready")
        try:
            urlopen(origin + "/api/items", timeout=3)
            raise AssertionError("unauthenticated item list allowed")
        except HTTPError as error:
            assert error.code == 401
        with tempfile.TemporaryDirectory() as directory:
            proc = subprocess.Popen([chrome, "--headless=new", "--no-first-run", "--disable-extensions",
                "--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-proxy-server",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1", "--remote-debugging-port=0",
                "--disable-background-timer-throttling", "--disable-renderer-backgrounding",
                "--window-size=1300,900", "--user-data-dir=" + directory, "about:blank"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            tabs = []
            try:
                port_file = Path(directory) / "DevToolsActivePort"
                debug = "http://127.0.0.1:" + wait(lambda: port_file.read_text().splitlines()[0], "DevTools ready")
                tab = Tab(debug, origin); tabs.append(tab)
                tab.until("document.getElementById('authTitle').textContent === '建立測試密碼庫'")
                if screenshot_dir: tab.screenshot(screenshot_dir / "entry.png")
                tab.login(master, create=True)
                tab.click("add")
                for name, val in {"title":title, "site":"https://example.invalid", "username":"測試使用者", "password":one}.items():
                    tab.field(name, val)
                tab.click("save")
                tab.until("document.getElementById('notice').textContent.includes('v1')")
                tab.click("reload")
                tab.until("document.getElementById('notice').textContent.includes('拉取')")
                assert tab.js("document.getElementById('password').value") == one
                for key,expected in (("title",title),("site","https://example.invalid"),("username","測試使用者")):
                    assert tab.js(f"document.getElementById('{key}').value") == expected
                record["browser"] = tab.js("navigator.userAgent")
                record["v1DetailMatches"] = True
                if screenshot_dir: tab.screenshot(screenshot_dir / "detail.png")
                other = Tab(debug, origin); tabs.append(other); other.login(master); other.click("edit")
                tab.click("edit"); tab.field("password", two); tab.click("save")
                tab.until("document.getElementById('notice').textContent.includes('v2')")
                other.field("password", one + "stale"); other.click("save")
                other.until("document.getElementById('notice').textContent.includes('主庫已有新版')")
                print("Verified v1, v2 and stale-edit rejection", flush=True)
                tab.click("lock")
                other.until("document.getElementById('desk').hidden")
                assert other.js("document.getElementById('password').value") == ""
                tab.field("master", master + "wrong"); tab.click("enter")
                tab.until("document.getElementById('authStatus').textContent.includes('不正確')")
                print("Verified lock propagation and wrong password", flush=True)
                record["before"] = persisted()
                compose("down"); compose("up", "-d"); wait(ready, "web recreated")
                record["after"] = persisted()
                assert record["before"]["rows"] == record["after"]["rows"] and record["before"]["volume"] == record["after"]["volume"]
                assert record["before"]["container"] != record["after"]["container"]
                tab.js("location.reload()")
                tab.until("document.getElementById('authTitle')?.textContent === '解鎖密碼庫'")
                tab.login(master)
                tab.until("document.getElementById('revision').textContent.includes('v2')")
                assert tab.js("document.getElementById('password').value") == two
                tab.click("reveal")
                assert tab.js("document.getElementById('password').type") == "text"
                assert tab.js("document.getElementById('title').value") == title
                for key,expected in (("site","https://example.invalid"),("username","測試使用者")):
                    assert tab.js(f"document.getElementById('{key}').value") == expected
                assert len({row[0] for row in record["after"]["rows"]}) == 1
                record["detailFieldsComparedAtV1AndRecreatedV2"] = ["title","site","username","password"]
                record.update(v2DetailMatches=True, v2PasswordSha256=hashlib.sha256(two.encode()).hexdigest(),
                              staleWriteRejected=True, wrongPasswordRejected=True, unauthenticatedStatus=401, crossTabLocked=True)
                # Check the actual persisted file inside the isolated volume, without logging test secrets.
                compare = ("import json,sys,sqlite3,pathlib; d=pathlib.Path('/data/web.sqlite');"
                           "markers=json.load(sys.stdin); assert all(m.encode() not in d.read_bytes() for m in markers);"
                           "db=sqlite3.connect(d);assert db.execute('SELECT version FROM item_versions ORDER BY version').fetchall()==[(1,),(2,)]")
                compose("exec", "-T", "web", "/usr/bin/python3", "-c", compare, input=json.dumps([master, one, two, title]).encode())
                print("PASS: create, unauthenticated denial, v1 read, v2 edit, stale conflict, lock across tabs, "
                      "wrong password, reload and re-login after container recreation, detail reveal, ciphertext-only markers")
            finally:
                if tabs:
                    try: tabs[0].ws.send(json.dumps({"id": 99999, "method": "Browser.close"}))
                    except OSError: pass
                for tab in tabs: tab.ws.close()
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.terminate(); proc.wait(timeout=5)
    finally:
        compose("down", "--volumes")
    if evidence:
        record.update(sqlitePlaintextMarkerHits=0, isolatedProjectRemoved=True)
        evidence.write_text(json.dumps(record,indent=2)+"\n",encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", required=True)
    parser.add_argument("--chrome", default="C:/Program Files/Google/Chrome/Application/chrome.exe")
    parser.add_argument("--screenshots", type=Path)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    verify(args.image, args.chrome, args.screenshots, args.evidence)
