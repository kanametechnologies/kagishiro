import {origin,integrated} from './endpoint.js';
import {publicIdentity, signedJwt} from './identity.js';
import {b64, sha} from './base.js';

export async function requestItem(device, token, id, body, signal, suffix = '') {
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(id)) throw Error('invalid item ID');
  if (suffix && !/^(?:backup|membership|segments\/[1-9][0-9]{0,12}\/(?:0|[1-9][0-9]{0,8})|operations\/[A-Za-z0-9_-]{1,128})$/.test(suffix)) throw Error('invalid item route');
  const url = origin + '/items/' + id + (suffix ? '/' + suffix : '');
  const method = body ? 'PUT' : 'GET';
  const {jwk} = await publicIdentity(device);
  const proof = await signedJwt(device, {alg: 'ES256', typ: 'dpop+jwt', jwk},
    {htm: method, htu: url, jti: crypto.randomUUID(), iat: Math.floor(Date.now() / 1000),
      ath: b64(await sha(new TextEncoder().encode(token)))});
  const headers = {Authorization: 'DPoP ' + token, DPoP: proof};
  if (integrated) headers['X-Lab-Run'] = body?.operationId ?? crypto.randomUUID();
  if (body) headers['Content-Type'] = 'application/json';
  const reply = await fetch(url, {method, headers, body: body ? JSON.stringify(body) : undefined,
    cache: 'no-store', credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer', signal});
  return {status: reply.status, data: await reply.json()};
}
