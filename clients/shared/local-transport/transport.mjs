// Test-only transport for temporary origins signed by a per-deployment CA.
import http from 'node:http';
import https from 'node:https';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';

const routes = new Set(['POST /token','GET /item','POST /device']);
const headersAllowed = new Set(['authorization','dpop','x-lab-run','x-vault-nonce','x-vault-proof','content-type']);
const max = 256*1024;

async function read(stream) {
  const bytes = []; let size = 0;
  for await (const chunk of stream) {
    size += chunk.length;
    if (size > max) throw Error('oversize-test-packet');
    bytes.push(chunk);
  }
  return Buffer.concat(bytes);
}
function httpsURL(text) {
  const u = new URL(text);
  if (u.protocol !== 'https:' || u.hostname !== '127.0.0.1' || u.username || u.password ||
      u.search || u.hash) throw Error('invalid-destination');
  return u;
}
async function forward(request,trust) {
  const url = httpsURL(request.url);
  const ca = trust.get(url.origin);
  if (!ca || !routes.has(request.method+' '+url.pathname)) throw Error('unprovisioned-destination');
  const headers = {};
  for (const [field,value] of Object.entries(request.headers)) {
    if (!headersAllowed.has(field.toLowerCase()) || typeof value !== 'string') throw Error('unexpected-header');
    headers[field.toLowerCase()] = value;
  }
  const body = request.body === undefined ? undefined : JSON.stringify(request.body);
  if (body !== undefined) headers['content-type'] = 'application/json';
  const upstream = https.request(url,{method:request.method,headers,ca,rejectUnauthorized:true,agent:false,
    minVersion:'TLSv1.2',timeout:6000});
  upstream.on('timeout',() => upstream.destroy(Error('upstream-timeout')));
  const reply = once(upstream,'response');
  upstream.end(body);
  const [res] = await reply;
  const socket = res.socket, peer = socket.getPeerCertificate();
  const tls = {authorized:socket.authorized,protocol:socket.getProtocol(),leafSha256:peer.fingerprint256};
  if (!tls.authorized || !tls.leafSha256) throw Error('unverified-peer');
  const status = res.statusCode;
  const data = await read(res);
  return {status,body:JSON.parse(data.toString('utf8')),tls,
    transport:{method:request.method,target:url.origin+url.pathname,requestFields:Object.keys(request.body ?? {}).sort(),
      headerNames:Object.keys(headers).sort(),responseBytes:data.length}};
}
export async function openTransport(extensionOrigin) {
  const proof=randomBytes(32).toString('base64url'), trust=new Map();
  const server = http.createServer(async (req,res) => {
    try {
      if (req.url !== '/relay' || req.socket.remoteAddress !== '127.0.0.1' ||
          (req.headers.origin && req.headers.origin !== extensionOrigin)) {
        res.writeHead(403).end(); return;
      }
      const cors={'Access-Control-Allow-Origin':extensionOrigin,'Vary':'Origin',
        'Access-Control-Allow-Headers':'content-type,x-lab-bridge','Access-Control-Allow-Methods':'POST,OPTIONS',
        'Cache-Control':'no-store'};
      if (req.method === 'OPTIONS') { res.writeHead(204,cors).end(); return; }
      if (req.method !== 'POST' || req.headers['x-lab-bridge'] !== proof) { res.writeHead(403,cors).end(); return; }
      const result = await forward(JSON.parse((await read(req)).toString('utf8')),trust);
      res.writeHead(200,{...cors,'Content-Type':'application/json'}).end(JSON.stringify(result));
    } catch { res.writeHead(502,{'Cache-Control':'no-store'}).end(); }
  });
  server.requestTimeout = 10000;
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  return {url:'http://127.0.0.1:'+server.address().port+'/relay',proof,
    trust(origin,ca) {
      const u=httpsURL(origin);
      if (u.pathname !== '/' || typeof ca !== 'string' || !ca.includes('BEGIN CERTIFICATE') ||
          (trust.has(u.origin) && trust.get(u.origin)!==ca)) throw Error('invalid-trust-anchor');
      trust.set(u.origin,ca);
    },
    close:() => new Promise(resolve => {server.close(resolve); server.closeAllConnections();})};
}
