"""Offline format fixture: actual SP06 Python codec and SP04 CAS storage, synthetic identity."""
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sqlite3
import sys

from vectors import (HERE, ROOT, VERSION, KEY, ENV, SCOPE, HEADER, FIXTURES, ROUTES, PROVIDER, seed,
                     fields_summary, fixture_revision, hash_bytes, item_id, negative_cases, reference_denial,
                     reference_read, b64, base64, json, encode)
sys.path.insert(0,str(ROOT/"core/server/items"))
from store import ApiError, ItemStore, Mutation, SCHEMA

DB=Path("/tmp/sp07-03.sqlite")
ASSETS={
    "/": ("text/html", b'<!doctype html><meta charset="utf-8"><title>SP07-03</title><script type="module" src="/test.js"></script>'),
    "/test.js": ("application/javascript", (HERE/"test.js").read_bytes()),
    "/chrome-item-format/item.js": ("application/javascript",(HERE.parent/"item.js").read_bytes()),
    "/first-enrollment-lab/vault.js": ("application/javascript",(ROOT/"clients/shared/first-enrollment-lab/vault.js").read_bytes()),
}


def latest(ident):
    with closing(sqlite3.connect(DB)) as db:
        version, data, digest=db.execute("select version,ciphertext,sha256 from item_versions where item_id=? order by version desc limit 1",(ident,)).fetchone()
    return dict(id=ident,version=version,ciphertext=base64.b64encode(data).decode(),ciphertextSha256=digest)


class FixtureClient:
    raw=KEY
    profile={"header":HEADER}

    def __init__(self):
        self.puts=[]

    def item(self,method,ident,*,body):
        assert method=="PUT"
        with closing(sqlite3.connect(DB)) as db, db:
            self.puts.append(ident)
            return 200,ItemStore.write(db,ENV["vault"],"format-fixture",ident,Mutation.parse(body))


def initialize():
    with closing(sqlite3.connect(DB)) as db:
        db.executescript("create table vaults(result text primary key);"+SCHEMA)
    client=FixtureClient()
    seed(client)
    client.puts.clear()
    return client


def case_data():
    rows=[dict(name=name,target={"id":item_id(i),"version":1},row=latest(item_id(i)),change=change)
          for i,(name,_,change) in enumerate(FIXTURES)]
    assert all(case["row"]["version"]==1 for case in rows)
    bad=[dict(name=n,target=t,row=r,vault=v) for n,t,r,v in negative_cases(rows[0]["row"])]
    return dict(key=b64(KEY),envelope=ENV,scope=SCOPE,positive=rows,negative=bad)


def verify_browser(data,before,received):
    checks=[]
    for i,(name,record,change) in enumerate(FIXTURES):
        ident=item_id(i)
        observed=data["positives"][i]
        assert (observed["name"],observed["id"],observed["version"],observed["route"])==(name,ident,1,ROUTES[name])
        row=latest(ident)
        prior=before["positive"][i]["row"]
        history=[]
        with closing(sqlite3.connect(DB)) as db:
            history=[dict(version=v,operation=op,ciphertextSha256=s) for v,op,s in db.execute(
                "select version,operation_id,sha256 from item_versions where item_id=? order by version",(ident,))]
        result=dict(name=name,id=ident,route=ROUTES[name],chrome=observed,serverPutRequests=received.count(ident),versions=history)
        if change:
            wanted=fixture_revision(i,2)
            expected=fields_summary(record)
            expected_new=fields_summary(wanted)
            python_record=reference_read(row,{"id":ident,"version":2},ENV["vault"])
            assert len(history)==2 and received.count(ident)==1
            assert observed["fieldsRead"]==expected and observed["fieldsReread"]==expected_new and python_record==wanted
            assert history[0]["ciphertextSha256"]==prior["ciphertextSha256"]
            assert observed["receipt"]==dict(id=ident,version=2,operationId=history[1]["operation"],
                                            ciphertextSha256=row["ciphertextSha256"])
            result.update(expectedV1=expected,expectedV2=expected_new,pythonReadV2=fields_summary(python_record))
            if name!="long-note":
                result["syntheticPackets"]=[prior["ciphertext"],row["ciphertext"]]
        else:
            assert observed["refusal"]=="edit-refused-"+ROUTES[name]
            assert received.count(ident)==0 and len(history)==1 and row==prior
        checks.append(result)
    bad=[]
    for expected,actual in zip(before["negative"],data["negatives"],strict=True):
        case=expected["name"]
        assert actual["name"]==case and actual["delivered"]==actual["returnedMutation"]==actual["sent"]==0
        denial=reference_denial(expected["row"],expected["target"],expected["vault"])
        assert actual["reason"]==actual["writeReason"]=={
            "other-vault":"OperationError","wrong-id":"record-context","wrong-version":"record-context",
            "tag-changed":"OperationError","digest-changed":"ciphertext-digest"}[case]
        bad.append({**actual,"pythonReason":denial,"packetSha256":hash_bytes(base64.b64decode(expected["row"]["ciphertext"]))})
    assert len(received)==sum(bool(c) for _,_,c in FIXTURES)
    return dict(vectorVersion=VERSION,scope=SCOPE,browser=data["browser"],positive=checks,negative=bad,
                totals=dict(fixtures=len(checks),overwrites=len(received),negative=len(bad)),
                completedUTC=datetime.now(timezone.utc).isoformat(timespec="seconds"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def reply(self,code,data,mime="application/json"):
        payload=data if isinstance(data,bytes) else encode(data)
        self.send_response(code)
        for k,v in {"Content-Type":mime,"Content-Length":str(len(payload)),"Cache-Control":"no-store",
                    "Content-Security-Policy":"default-src 'none'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'",
                    "X-Content-Type-Options":"nosniff"}.items():
            self.send_header(k,v)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path in ASSETS:
            mime,data=ASSETS[self.path]
            return self.reply(200,data,mime)
        if self.path=="/vectors":
            return self.reply(200,self.server.inputs)
        if self.path=="/result":
            return self.reply(200,self.server.result)
        if self.path.startswith("/item/") and self.path[6:] in self.server.ids:
            return self.reply(200,latest(self.path[6:]))
        self.reply(404,{})

    def body(self):
        length=int(self.headers.get("Content-Length","0"))
        if not (0<length<=1024*1024):
            raise ValueError("body size")
        return json.loads(self.rfile.read(length))

    def do_PUT(self):
        ident=self.path.removeprefix("/item/")
        if self.path!="/item/"+ident or ident not in self.server.ids:
            return self.reply(404,{})
        try:
            code,receipt=self.server.client.item("PUT",ident,body=self.body())
        except ApiError as exc:
            return self.reply(exc.status,{"error":exc.code})
        self.reply(code,receipt)

    def do_POST(self):
        if self.path!="/complete":
            return self.reply(404,{})
        data=self.body()
        if "error" in data:
            self.server.result={"error":data["error"]}
        else:
            try:
                self.server.result=verify_browser(data,self.server.inputs,self.server.client.puts)
            except Exception as exc:
                import traceback
                traceback.print_exc()
                self.server.result={"error":"server verification "+type(exc).__name__}
        self.reply(200,{"complete":True})


if __name__=="__main__":
    server=ThreadingHTTPServer(("0.0.0.0",8080),Handler)
    server.result=None
    server.client=initialize()
    server.inputs=case_data()
    server.ids={case["target"]["id"] for case in server.inputs["positive"]}
    server.serve_forever()
