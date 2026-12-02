"""Provision the declared loopback ingress against SP02-05 and SP02-06."""
import hashlib
import http.client
import ipaddress
import json
import re
import secrets
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
AWS_LAB = ROOT / "core/infra/aws/ingress-lab"
DEVICE_LAB = ROOT / "core/auth/device-proof-lab"
sys.path[:0] = [str(DEVICE_LAB), str(AWS_LAB)]
from device_stack import DeviceStack, FixtureHandler
from plan import build
from protocol import Denial, check


def sha(data):
    return hashlib.sha256(data).hexdigest()


def configuration(profile, mode):
    data = (HERE / "stack.json").read_bytes().replace(b"\r\n", b"\n")
    config = json.loads(data)
    plan_data = build()
    candidate = json.loads(plan_data["results.json"])["candidates"][profile]
    if (config["schema"] != "sp02-local-ingress/1" or config["host"] != "127.0.0.1"
            or config["port"] != 0 or config["ownerCidr"] != "127.0.0.1/32"
            or config["profile"] != profile or mode not in config["proofModes"]
            or sha(plan_data["plans.json"]) != config["upstreamPlanSha256"]
            or not all(candidate["baseline"]["checks"].values())):
        raise ValueError("local ingress profile or upstream plan not approved")
    if config["routes"] != {"gateway": ["POST /token", "GET /item"], "backend": ["POST /deliver"],
                             "recovery": "POST /recovery"}:
        raise ValueError("unexpected route in local ingress declaration")
    return {**config, "mode": mode, "configurationSha256": sha(data),
            "planSha256": sha(plan_data["plans.json"])}


class IngressHandler(FixtureHandler):
    def dispatch(self):
        operation = self.headers.get("X-Lab-Run", "")
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", operation):
            operation = secrets.token_hex(10)
        route = self.command + " " + self.path
        status = 403
        try:
            if self.role == "gateway":
                check(self.stack.admit(self.client_address[0]), "network-admission")
            check(route in self.stack.routes[self.role], "route-not-approved")
            if self.role == "gateway" and route in self.stack.application_routes:
                status, result = self.stack.gateway_application(operation, route, self.headers, self.body())
            elif self.role == "gateway" and route == self.stack.config["routes"]["recovery"]:
                body = self.body()
                self.stack.log(operation, "gateway", "recovery-dispatched")
                status, result = self.stack.recovery(operation, body)
            else:
                return super().dispatch()
        except http.client.RemoteDisconnected:
            self.stack.log(operation, self.role, "upstream-reply-lost")
            self.close_connection = True
            return
        except (Denial, ValueError, TypeError, UnicodeError) as error:
            reason = str(error) if isinstance(error, Denial) else "request-format"
            self.stack.log(operation, self.role, reason, peer=self.client_address[0])
            result = {"denied": reason}
        wire = json.dumps(result, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(wire)))
        self.end_headers()
        self.wfile.write(wire)


class LocalIngress(DeviceStack):
    application_routes = ()

    def gateway_application(self, operation, route, headers, body):
        raise Denial("route-not-approved")

    def __init__(self, envelope, *, mode="A", workdir=None, profile="rest-waf", recovery=None, admit=None):
        self.config = configuration(profile, mode)
        self.workdir = Path(workdir) if workdir is not None else None
        self.recovery = recovery
        self.routes = {role: tuple(self.config["routes"][role]) for role in ("gateway", "backend")}
        if recovery is not None:
            self.routes["gateway"] += (self.config["routes"]["recovery"],)
        if set(self.application_routes).intersection(self.routes["gateway"]):
            raise ValueError("application overlay overlaps the declared ingress routes")
        self.routes["gateway"] += tuple(self.application_routes)
        self.listeners = {}
        self.network_open = True
        network = ipaddress.ip_network(self.config["ownerCidr"])
        super().__init__(envelope, admit=lambda addr: self.network_open and ipaddress.ip_address(addr) in network
                         and (admit is None or admit(addr)))

    def __enter__(self):
        if self.workdir is None:
            self.workdir = Path(self.cleanup.enter_context(tempfile.TemporaryDirectory(prefix="sp02-local-")))
        try:
            self.workdir.mkdir(exist_ok=True, parents=True)
            if any(self.workdir.iterdir()):
                raise ValueError("supply a fresh local stack directory")
            super().__enter__()
            with (self.workdir / "resolved-plan.json").open("x", encoding="utf8", newline="\n") as target:
                json.dump(self.readback(), target, indent=2)
                target.write("\n")
            return self
        except BaseException:
            self.cleanup.close()
            raise

    def listen(self, role):
        class Handler(IngressHandler):
            pass
        Handler.stack, Handler.role = self, role
        server = ThreadingHTTPServer((self.config["host"], self.config["port"]), Handler)
        self.cleanup.callback(server.server_close)
        server.socket = self.tls.server.wrap_socket(server.socket, server_side=True)
        self.listeners[role] = server
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
        worker.start()
        self.cleanup.callback(worker.join)
        self.cleanup.callback(server.shutdown)
        host, port = server.socket.getsockname()[:2]
        return f"https://{host}:{port}"

    def grant(self, mode, thumb):
        check(mode == self.config["mode"], "proof-mode-not-approved")
        return super().grant(mode, thumb)

    def set_admission(self, allowed):
        if not isinstance(allowed, bool):
            raise ValueError("admission must be boolean")
        with self.lock:
            self.network_open = allowed

    def readback(self):
        endpoints = {}
        for role, server in self.listeners.items():
            host, port = server.socket.getsockname()[:2]
            endpoints[role] = {"host": host, "port": port, "minimumTls": server.socket.context.minimum_version.name,
                               "verifyMode": server.socket.context.verify_mode.name}
        return {key: self.config[key] for key in ("profile", "mode", "ownerCidr", "configurationSha256", "planSha256")} | {
            "deviceVerifier": self.config["proofModes"][self.config["mode"]], "networkOpen": self.network_open,
            "routes": {role: list(routes) for role, routes in self.routes.items()}, "listeners": endpoints}
