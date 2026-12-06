"""Local disaster read-only authority. It has neither source storage nor a destination credential."""
import base64
import json
import re
import secrets
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

CONFIG = Path('/identity')
POLICY = Path('/authorization/current.json')
TTL = 60000


def wire(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


class Refused(Exception):
    pass


def check(ok, why):
    if not ok:
        raise Refused(why)


class Authority:
    def __init__(self):
        self.config = json.loads((CONFIG/'scope.json').read_bytes())
        self.signer = ed25519.Ed25519PrivateKey.from_private_bytes((CONFIG/'signer').read_bytes())
        self.owner = serialization.load_der_public_key(base64.b64decode(self.config['ownerSpki']))
        self.pending = {}

    def current(self):
        try:
            policy = json.loads(POLICY.read_bytes())
            check(policy['key'] == self.config['ownerSpki'] and policy['validUntil'] > time.time()*1000,
                  'authorization-unknown')
            if 'directoryDevice' in self.config:
                # Independent authority, never reconstructed from the portable archive or its roster.
                db = sqlite3.connect('file:/freshness/devices.sqlite?mode=ro',uri=True,timeout=1)
                try:
                    db.execute('BEGIN')
                    online=db.execute('SELECT live FROM authority_availability WHERE singleton=1').fetchone()
                    check(online==(1,), 'authorization-unknown')
                    head,=db.execute('SELECT COALESCE(MAX(seq),0) FROM events').fetchone()
                    check(policy['source']==self.config['source'] and policy['vault']==self.config['vault'],
                          'authorization-unknown')
                    check(type(policy['revision']) is int and policy['revision']==head, 'stale-authorization')
                    state=db.execute('SELECT state FROM devices WHERE id=?',(self.config['directoryDevice'],)).fetchone()
                    check(state is not None,'authorization-unknown')
                    check(state[0]=='active','device-revoked' if state[0]=='revoked' else 'authorization-unknown')
                finally:
                    db.close()
            check(policy['status'] == 'active','device-revoked' if policy['status']=='revoked' else 'authorization-unknown')
        except (OSError, KeyError, ValueError,sqlite3.Error):
            raise Refused('authorization-unknown') from None

    def put(self, value):
        key = secrets.token_hex(24)
        self.pending[key] = value
        return key

    def use(self, key, action):
        record = self.pending.pop(key, None)
        check(record and record['action']==action and record['expires']>time.time()*1000, 'unknown-or-expired')
        return record

    def dispatch(self, path, body):
        now = int(time.time()*1000)
        self.pending = {k:v for k,v in self.pending.items() if v['expires']>now}
        self.current()
        if path == '/challenge':
            target = body['target']
            check(set(target)=={'source','vault','seq','item','version'} and
                  target['source']==self.config['source'] and target['vault']==self.config['vault'] and
                  re.fullmatch(r'[A-Za-z0-9_-]{1,128}',target['item']) and
                  all(type(target[k]) is int and 0<target[k]<2**53 for k in ('version','seq')) and
                  re.fullmatch(r'[0-9a-f-]{36}',body['nonce']), 'invalid-target')
            check(len(self.pending)<256,'busy')
            reply = {'action':'restore-challenge','target':target,'nonce':body['nonce'],'expires':now+TTL}
            reply['id'] = self.put(reply)
        elif path == '/approve':
            req = body['request']
            previous = self.use(req['challenge'],'restore-challenge')
            check(req['action']=='read-fixed-version' and req['target']==previous['target'] and
                  req['nonce']==previous['nonce'] and re.fullmatch(r'[a-f0-9]{64}',req['manifest']), 'challenge-binding')
            raw = base64.b64decode(body['signature'],validate=True)
            check(len(raw)==64,'proof-invalid')
            sig = encode_dss_signature(int.from_bytes(raw[:32],'big'),int.from_bytes(raw[32:],'big'))
            try:
                self.owner.verify(sig,wire(req),ec.ECDSA(hashes.SHA256()))
            except InvalidSignature:
                raise Refused('proof-invalid') from None
            reply = {'action':'allowed','manifest':req['manifest'],'target':req['target'],'challenge':req['challenge'],
                     'nonce':req['nonce'],'expires':min(previous['expires'],now+TTL)}
            reply['confirmation'] = self.put(reply)
        elif path == '/finish':
            previous = self.use(body['id'],'allowed')
            check(previous['nonce']==body['nonce'],'challenge-binding')
            reply = {k:previous[k] for k in ('manifest','challenge','nonce','expires','target')}
            reply['action']='read-complete'
        else:
            raise Refused('unknown-operation')
        return {'message':reply,'signature':base64.b64encode(self.signer.sign(wire(reply))).decode()}


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def reply(self,status,data):
        value=wire(data)
        self.send_response(status)
        self.send_header('Cache-Control','no-store')
        self.send_header('Access-Control-Allow-Origin',self.server.authority.config['origin'])
        self.send_header('Access-Control-Allow-Headers','Content-Type')
        self.send_header('Access-Control-Allow-Methods','POST')
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(value)))
        self.end_headers()
        self.wfile.write(value)

    def do_OPTIONS(self):
        self.reply(200,{})

    def do_POST(self):
        try:
            check(self.headers.get('Origin')==self.server.authority.config['origin'],'wrong-origin')
            check(self.headers.get_content_type()=='application/json','invalid-request')
            length=int(self.headers['Content-Length'])
            check(0<length<8192,'invalid-request')
            result=self.server.authority.dispatch(self.path,json.loads(self.rfile.read(length)))
            self.reply(200,result)
        except (ValueError, KeyError, TypeError, Refused) as exc:
            self.reply(403,{'error':str(exc) if isinstance(exc,Refused) else 'invalid-request'})


if __name__=='__main__':
    server=HTTPServer(('0.0.0.0',8046),Handler)
    server.authority=Authority()
    server.serve_forever()
