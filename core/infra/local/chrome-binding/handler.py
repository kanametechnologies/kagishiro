"""Public, read-only deployment commitment served through the persistent HTTPS Gateway."""
import hashlib
import json
import re
import sys

sys.path.insert(0, "/persistent")
import server


class BindingRoute:
    def dispatch(self):
        if (not self.server.control and self.command == "GET"
                and re.fullmatch(r"/\.well-known/kagishiro-binding\?check=[a-f0-9-]{36}", self.path)):
            app = self.server.app
            with app.tx_lock:
                if not app.gateway.admit("127.0.0.1"):
                    return self.send(403, {"error": "not-admitted"})
                binding = app.admin("binding", {})
                public = {"protocol": binding["format"], "origin": binding["url"],
                          "deployment": binding["deployment"], "source": binding["source"],
                          "vault": binding["vault"], "caSha256": binding["caSha256"]}
                data = json.dumps(public, sort_keys=True, separators=(",", ":")).encode("ascii")
                return self.send(200, {"protocol": public["protocol"],
                                       "commitment": hashlib.sha256(data).hexdigest()})
        return super().dispatch()

    def do_GET(self):
        return self.dispatch()


class Handler(BindingRoute, server.Handler):
    pass


if __name__ == "__main__":
    with server.fence.lease():
        server.fence.check_source()
        server.rt.serve(server.Application, Handler)
