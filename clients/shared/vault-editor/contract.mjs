// Local SP04-03 test double. Its synthetic session is bound to the first signing key.
import http from 'node:http';
import {createHash, createPublicKey, randomBytes, verify} from 'node:crypto';
import {once} from 'node:events';
import {readFileSync, writeFileSync, renameSync} from 'node:fs';
import path from 'node:path';

const digest = (bytes, encoding = 'hex') => createHash('sha256').update(bytes).digest(encoding);
export async function contract(directory, port = 0) {
  const filename = path.join(directory, 'contract-store.json');
  writeFileSync(filename, '{}', {flag: 'wx'});
  const sessions = new Map(), events = [];
  let drop = false, disconnected = false, origin;
  function session() {
    const token = randomBytes(32).toString('base64url');
    sessions.set(token, {key: null, exp: Date.now() + 1800000, nonces: new Set()});
    return token;
  }
  function authorize(req) {
    const [kind, token] = (req.headers.authorization || '').split(' ');
    const account = sessions.get(token);
    if (kind !== 'DPoP' || !account || Date.now() > account.exp) throw Error('session');
    const parts = (req.headers.dpop || '').split('.');
    if (parts.length !== 3) throw Error('proof');
    const [header, claims] = parts.slice(0, 2).map(v => JSON.parse(Buffer.from(v, 'base64url')));
    const {crv,kty,x,y} = header.jwk;
    const key = {crv,kty,x,y};
    if (header.alg !== 'ES256' || header.typ !== 'dpop+jwt' || crv !== 'P-256' || kty !== 'EC' ||
        claims.htm !== req.method || claims.htu !== origin + req.url || !Number.isSafeInteger(claims.iat) ||
        Math.abs(Date.now() / 1000 - claims.iat) > 60 || claims.ath !== digest(token, 'base64url') ||
        !claims.jti || account.nonces.has(claims.jti) ||
        !verify('sha256', Buffer.from(parts.slice(0, 2).join('.')), {
          key: createPublicKey({key, format: 'jwk'}), dsaEncoding: 'ieee-p1363'}, Buffer.from(parts[2], 'base64url'))) {
      throw Error('proof');
    }
    const thumb = digest(JSON.stringify(key), 'base64url');
    account.key ??= thumb;
    if (account.key !== thumb) throw Error('device');
    account.nonces.add(claims.jti);
    return thumb;
  }
  const server = http.createServer(async (req, res) => {
    const source = req.headers.origin;
    if (req.headers.host !== new URL(origin).host ||
        (source && !/^(chrome-extension|moz-extension):\/\/[a-z0-9-]+$/.test(source))) {
      res.writeHead(403).end(); return;
    }
    const cors = {'Cache-Control': 'no-store', 'Content-Type': 'application/json', Vary: 'Origin'};
    if (source) cors['Access-Control-Allow-Origin'] = source;
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {...cors, 'Access-Control-Allow-Headers': 'Authorization, DPoP, Content-Type',
        'Access-Control-Allow-Methods': 'GET, PUT, OPTIONS'}).end(); return;
    }
    const match = req.url.match(/^\/items\/([A-Za-z0-9_-]{1,128})$/);
    if (!match || !['PUT','GET'].includes(req.method)) { res.writeHead(404).end(); return; }
    const id = match[1];
    const event = {method: req.method, id};
    if (disconnected) {
      events.push({...event, status:null, result:'disconnected-before-receipt'});
      res.destroy(); return;
    }
    const send = (status, data) => {
      events.push({...event, status, result: data.error || 'ok'});
      res.writeHead(status, cors).end(JSON.stringify(data));
    };
    try { event.device = authorize(req); }
    catch { send(403, {error:'test-session-or-device'}); return; }
    try {
      const chunks = []; let length = 0;
      for await (const data of req) {
        length += data.length;
        if (length > 131072) throw Error('body size');
        chunks.push(data);
      }
      const state = JSON.parse(readFileSync(filename));
      const account = state[event.device] ??= {};
      const existing = account[id];
      if (req.method === 'GET') {
        if (!existing) return send(404, {error:'item-not-found'});
        const {version,ciphertext,ciphertextSha256} = existing;
        Object.assign(event, {version,ciphertextSha256});
        return send(200, {id,version,ciphertext,ciphertextSha256});
      }
      const b = JSON.parse(Buffer.concat(chunks));
      const ciphertextSha256 = digest(Buffer.from(b.ciphertext, 'base64'));
      if (Buffer.from(b.ciphertext, 'base64').toString('base64') !== b.ciphertext ||
          !/^[A-Za-z0-9_-]{1,128}$/.test(b.operationId)) throw Error('bad write');
      Object.assign(event, {operationId:b.operationId, expectedVersion:b.expectedVersion,
        ciphertextSha256, fields:Object.keys(b).sort()});
      const previous = existing?.receipts[b.operationId];
      if (previous) {
        if (previous.expectedVersion !== b.expectedVersion || previous.receipt.ciphertextSha256 !== ciphertextSha256) {
          return send(409, {error:'operation-id-reused'});
        }
        event.replay = true; event.version = previous.receipt.version;
        return send(200, previous.receipt);
      }
      if ((existing?.version ?? null) !== b.expectedVersion) return send(409, {error:'version-conflict'});
      const version = (b.expectedVersion ?? 0) + 1;
      const receipt = {id,version,operationId:b.operationId,ciphertextSha256};
      const receipts = existing?.receipts ?? {};
      receipts[b.operationId] = {expectedVersion:b.expectedVersion,receipt};
      account[id] = {version,ciphertext:b.ciphertext,ciphertextSha256,receipts};
      writeFileSync(filename + '.next', JSON.stringify(state), {flush:true});
      renameSync(filename + '.next', filename);
      event.version = version;
      if (drop) {
        drop = false; disconnected = true;
        events.push({...event, status:null, result:'connection-closed-after-write'});
        res.destroy(); return;
      }
      send(200, receipt);
    } catch { send(400, {error:'invalid'}); }
  });
  server.listen(port, '127.0.0.1');
  await once(server, 'listening');
  origin = 'http://127.0.0.1:' + server.address().port;
  return {origin,session,events,dropNextReply:() => { drop = true; }, reconnect:() => { disconnected = false; },
    snapshot:() => JSON.parse(readFileSync(filename)),
    close:() => new Promise(resolve => {server.close(resolve); server.closeAllConnections();})};
}
