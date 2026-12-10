// Adapter for SP05 approval and delivery on the retained SP06 identity/session endpoints.
import {origin} from './endpoint.js';
import {publicIdentity,signedJwt} from './identity.js';
import {b64,sha,wire} from './base.js';

const utf8 = new TextEncoder();
export async function request(device, method, path, body, token, connect) {
  const url = origin + path, headers = {'Content-Type':'application/json'};
  if (connect) headers.Authorization = 'Connect ' + connect;
  if (token) {
    const {jwk} = await publicIdentity(device);
    const claims = {htm:method,htu:url,iat:Math.floor(Date.now()/1000),jti:crypto.randomUUID(),
      ath:b64(await sha(utf8.encode(token)))};
    if (body) claims.payload = b64(await sha(wire(body)));
    headers.Authorization = 'DPoP '+token;
    headers.DPoP = await signedJwt(device,{alg:'ES256',typ:'dpop+jwt',jwk},claims);
  }
  const reply = await fetch(url,{method,headers,body:body ? JSON.stringify(body) : undefined,
    credentials:'omit',cache:'no-store',redirect:'error',referrerPolicy:'no-referrer'});
  const data = await reply.json();
  if (!reply.ok) throw Error(path+' '+reply.status);
  return data;
}

export async function portal(ownerCode,device) {
  const box = document.querySelector('#daily-mfa'), mfaCode = box.value;
  box.value = '';
  const {jkt} = await publicIdentity(device);
  const {id_token} = await request(device,'POST','/identity/login',{ownerCode,mfaCode,device:jkt});
  return {async exchange() {
    const session = await request(device,'POST','/session/open',{id_token},id_token);
    return session.access_token;
  }};
}
