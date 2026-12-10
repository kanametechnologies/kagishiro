"""The Owner's management tab and the existing SP07-01 and SP07-04 authorities."""
import hmac
import importlib.util
from pathlib import Path
import sys


def entry(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


devices = entry("chrome_devices", "/devices/service.py")
management = entry("management_login", "/mgmt/service.py")
# The two legacy services use identically named server modules. Bind the SP07-01
# mixin to the retained Vault entry point already loaded by SP07-04.
management.persistent = devices.retained
rt = devices.rt


class Application(management.ManagementMixin, devices.Application):
    pass


class Handler(management.ManagementHandlerMixin, devices.Handler):
    def dispatch(self):
        if self.server.control:
            return super().dispatch()
        if self.path == "/management/cancel" and self.command == "POST":
            app = self.server.app
            try:
                with app.tx_lock:
                    management.check(app.gateway.admit("127.0.0.1") and self.headers.get("Origin") == rt.ORIGIN
                                     and self.headers.get_content_type() == "application/json"
                                     and 0 < int(self.headers.get("Content-Length","0")) <= 512,"invalid-request")
                    body = self.payload()
                    pending = app.open_request(body["request"])
                    management.check(hmac.compare_digest(pending.page,management.hashed(self.cookie(management.PAGE)))
                                     and hmac.compare_digest(pending.tab,management.hashed(self.tab_proof())), "wrong-tab")
                    del app.pending[body["request"]]
                return self.send(200, {"cancelled":True})
            except (management.Denial,KeyError,ValueError,TypeError):
                return self.send(403, {"error":"management-refused"})
        if self.command == "GET" and self.path == "/manage/devices":
            self.send_response(303)
            self.send_header("Location", "/manage/")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        assets = {"/manage/":("index.html","text/html"),
                  "/manage/page.js":("page.js","text/javascript"), "/manage/style.css":("style.css","text/css")}
        if self.command == "GET" and self.path in assets:
            if not self.server.app.gateway.admit("127.0.0.1"):
                return self.send(403, {"error":"management-refused"})
            name, mime = assets[self.path]
            payload = (Path(__file__).parent/"web"/name).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mime+"; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self';"
                             " connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(payload)
            return
        return super().dispatch()

    do_GET = do_POST = do_PUT = dispatch


if __name__ == "__main__":
    management.serve(Application, Handler)
