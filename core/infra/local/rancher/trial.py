"""Loopback trial. Only the Unix management socket can issue artificial factors or change admission."""
import html
import json
import re
import secrets
import sqlite3
import sys
from urllib.parse import parse_qs

import runtime as rt
from protocol import Denial, check, proof_public, thumbprint
from enrollment import Refusal
sys.path.insert(0, str(rt.HERE.parents[3]))
from core.server.items.entrypoint import BACKUP_PATH, ITEM_PATH, RECEIPT_PATH, ItemAuthority, ItemHandler
from core.server.items.store import ApiError, ItemStore, Mutation

FORM = rt.PORTAL_FORM.replace("<button>", '<label>擴充頁顯示的設備指紋 <input name="device" required></label><button>')


class Trial(rt.PersistentStack):
    def __enter__(self):
        super().__enter__()
        self.items = ItemStore(self.db)
        self.authority = ItemAuthority(self.gateway, rt.stack.VAULT)
        self.connection_code = self.intended = None
        self.receipts = []
        return self

    def admin(self, op, body):
        if op in ("close-admission", "open-admission"):
            self.gateway.set_admission(op == "open-admission")
            return {"admitted": self.gateway.network_open}
        if op == "evidence":
            return {"receipts":self.receipts, "events":self.events, "portal":self.portal_observations,
                    "identity":self.portal.events, "state":self.state()}
        return super().admin(op, body)

    def login_code(self, body):
        intended = body.get("device")
        check(isinstance(intended, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", intended), "invalid-device")
        result = self.login(body)
        claims = self.portal.owner(self.manager.cookies[self.portal.cookie_name])
        self.observe(self.operation,"local-idp","verified signed Owner claims",claims)
        rows = self.state()["linked"]
        check(not rows or self.login_device_allowed(rows[0], intended), "device-not-enrolled")
        self.intended = intended
        self.connection_code = secrets.token_urlsafe(32)
        return {**result, "device":intended, "connectionCode":self.connection_code}

    def login_device_allowed(self, first, intended):
        return first["publicKeyJkt"] == intended

    def connect(self, route, code, body):
        self.assert_owner(self.ticket)
        check(self.connection_code and secrets.compare_digest(code,self.connection_code), "invalid-connection-code")
        if route == "/connect/start":
            key = body["key"]
            check(thumbprint(proof_public(key)) == self.intended, "wrong-device")
            self.connection_key = key
            return {"deployment":rt.stack.DEPLOYMENT, "owner":self.identity.subject,"vault":rt.stack.VAULT,
                    "reservation":None if self.state()["linked"] else self.admin("reserve",{"key":key})}
        if route == "/connect/approve":
            self.admin("approve",{"key":self.connection_key,"observedKey":self.intended,
                                  "observedRequest":body["request"],"proof":body["proof"]})
            return self.dispatch({"op":"challenge","action":"first-device","digest":body["digest"]})
        if route == "/connect/finish":
            result = self.dispatch({"op":"commit", "challenge":body["challenge"], "signature":body["signature"],
                                    "envelope":body["envelope"]})
            check(result["status"] == 200, "enrollment-refused")
            return {"committed":True}
        check(route == "/connect/grant", "invalid-route")
        grant = self.grant()
        self.connection_code = None
        return grant


class Handler(rt.Handler):
    payload = ItemHandler.payload

    def dispatch(self):
        if self.server.control or self.path == "/health":
            return super().dispatch()
        app = self.server.app
        marker = secrets.token_hex(12)
        try:
            with app.tx_lock:
                if self.command == "GET" and self.path == "/":
                    return self.send(200,FORM.format(deployment=rt.stack.DEPLOYMENT),html=True)
                check(app.gateway.admit("127.0.0.1"), "network-admission")
                origin = self.headers.get("Origin")
                if self.path == "/login" and self.command == "POST":
                    check(origin in (None,rt.ORIGIN),"portal-origin")
                    if self.headers.get_content_type() == "application/x-www-form-urlencoded":
                        n = int(self.headers["Content-Length"])
                        check(0 < n <= 2048,"login-size")
                        body = {k:v[0] for k,v in parse_qs(self.rfile.read(n).decode()).items()}
                    else:
                        body = self.payload()
                    app.observe(marker,"portal","POST /login",body)
                    if self.headers.get_content_type() == "application/x-www-form-urlencoded":
                        try:
                            status,value=200,app.login_code(body)
                        except Denial:
                            status,value=403,{"error":"owner-or-device-refused"}
                        heading = "登入成功，請把連線碼貼回擴充頁" if status==200 else "本次登入遭拒"
                        return self.send(status,'<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><h1>'+
                                         heading+'</h1><pre id="portal-result">'+html.escape(json.dumps(value))+'</pre></html>',html=True)
                    return self.send(200,app.login_code(body))
                check(origin is None or re.fullmatch(r"(chrome|moz)-extension://[a-z0-9-]+",origin),"extension-origin")
                if self.command == "POST" and self.path.startswith("/connect/"):
                    body = self.payload()
                    app.observe(marker,"gateway",self.path,body)
                    return self.send(200,app.connect(self.path,self.headers.get("Authorization","").removeprefix("Connect "),body))
                if self.command == "POST" and self.path == "/token":
                    body = self.payload()
                    app.observe(marker,"issuer",self.path,body,self.headers.keys())
                    return self.send(200,app.authority.exchange(rt.ORIGIN,body["grant"],self.headers.get("DPoP")))
                lookup = RECEIPT_PATH.fullmatch(self.path) if self.command == "GET" else None
                backup = BACKUP_PATH.fullmatch(self.path) if self.command == "GET" else None
                match = lookup or backup or ITEM_PATH.fullmatch(self.path)
                check(match and self.command in ("GET","PUT"),"unknown-route")
                marker = self.headers.get("X-Lab-Run","")
                check(re.fullmatch(r"[a-zA-Z0-9_-]{1,80}",marker),"operation-id")
                check_auth = app.authority.authorize(self.command,rt.ORIGIN+self.path,self.headers)
                body = self.payload() if self.command=="PUT" else {}
                app.observe(marker,"gateway",self.command+" "+self.path,body,self.headers.keys())
                mutation = Mutation.parse(body) if self.command=="PUT" else None
                app.observe(marker,"item-store",self.command+" "+self.path,body)
                result = app.items.apply(match[1],mutation,check_auth,operation=lookup[2] if lookup else None,
                                         backup=bool(backup))
                app.receipts.append({"op":marker,"method":self.command,"status":200,
                                     **{k:v for k,v in result.items() if k!="ciphertext"}})
                self.send(200,result)
        except (ApiError,Denial,Refusal,ValueError,TypeError,KeyError,AssertionError) as err:
            status = err.status if isinstance(err,ApiError) else 403
            reason = str(err) if isinstance(err,(ApiError,Denial)) else "refused"
            op = self.headers.get("X-Lab-Run","")
            app.receipts.append({"op":op if re.fullmatch(r"[a-zA-Z0-9_-]{1,80}",op) else marker,
                                 "method":self.command,"status":status,"reason":reason})
            self.send(status,{"error":reason})
        except sqlite3.OperationalError:
            self.send(503,{"error":"storage-unavailable"})

    do_GET = do_PUT = do_POST = dispatch


if __name__ == "__main__":
    rt.serve(Trial,Handler)
