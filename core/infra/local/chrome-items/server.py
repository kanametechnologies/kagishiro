"""Expose the current item's commit and the worker's verified backup state on the retained Vault."""
from contextlib import closing
import importlib.util
import sys
import re
import sqlite3
import time

devices = sys.modules.get("chrome_devices")
if devices is None:
    spec = importlib.util.spec_from_file_location("chrome_devices", "/devices/service.py")
    devices = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(devices)
from session import Directory, Denial, Refused, check, jwt, rt
from core.server.items.store import ApiError

DETAIL = re.compile(r"/items/([A-Za-z0-9_-]{1,128})/(record|backup|operations/([A-Za-z0-9_-]{1,128}))")


class ItemMetadata:
    def dispatch(self):
        match = DETAIL.fullmatch(self.path)
        if not match or self.server.control:
            return super().dispatch()
        app = self.server.app
        try:
            with app.tx_lock:
                check(self.command == "GET" and app.gateway.admit("127.0.0.1"), "admission")
                origin = self.headers.get("Origin")
                check(origin in (None, rt.ORIGIN) or re.fullmatch(r"chrome-extension://[a-p]{32}", origin), "origin")
                validate = app.authority.authorize("GET", rt.ORIGIN+self.path, self.headers)
                with closing(app.items.connect()) as db, db:
                    db.execute("BEGIN IMMEDIATE")
                    caller = validate()
                    Directory.check_live(db, caller.thumb, "registry")
                    token = self.headers["Authorization"].split()[1]
                    sid = jwt.decode(token, options={"verify_signature":False})["sid"]
                    check(app.policy.decide(sid,caller.thumb,"per-use",int(time.time()),None,None)=="allow",
                          "daily-session-expired")
                    backup = match[2] == "backup"
                    row = app.items.apply_in(db,match[1],None,caller,backup=backup,operation=match[3])
                    if match[2] == "record":
                        vault = app.items.vault_for(db, caller)
                        row["operationId"], = db.execute("SELECT operation_id FROM item_versions "
                            "WHERE vault_result=? AND item_id=? AND version=?", (vault,match[1],row["version"])).fetchone()
                    self.connection.settimeout(5)
                    self.send(200,row)
                    self.wfile.flush()
        except (ApiError, Denial, Refused) as err:
            return self.send(err.status if isinstance(err,ApiError) else 403, {"error":str(err)})
        except sqlite3.Error:
            return self.send(503, {"error":"authority-unavailable"})


class Handler(ItemMetadata, devices.Handler):
    do_GET = do_POST = do_PUT = ItemMetadata.dispatch


if __name__ == "__main__":
    with devices.retained.fence.lease():
        devices.retained.fence.check_source()
        rt.serve(devices.Application,Handler)
