// Shared by local acceptance extensions. Device signing happens in WebCrypto.
const utf8 = new TextEncoder();
const wire = value => utf8.encode(JSON.stringify(value));
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_');
const hash64 = async bytes => b64(await crypto.subtle.digest('SHA-256',bytes));

export function generateDevice() {
  return crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
}
export async function publicIdentity(device) {
  const {crv,kty,x,y} = await crypto.subtle.exportKey('jwk',device.publicKey);
  const jwk = {crv,kty,x,y};
  return {jwk,jkt:await hash64(wire(jwk)),extractable:device.privateKey.extractable};
}
export async function deviceSignature(device, bytes) {
  return b64(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},device.privateKey,bytes));
}
export async function signedJwt(device, header, claims) {
  const unsigned = b64(wire(header))+'.'+b64(wire(claims));
  return unsigned+'.'+await deviceSignature(device,utf8.encode(unsigned));
}
export function localHttps(url) {
  const u = new URL(url);
  if (u.protocol !== 'https:' || u.hostname !== '127.0.0.1' || u.username || u.password ||
      u.hash || u.search) throw Error('expected-pinned-loopback-https');
  return u;
}
export async function dpopProof(device,method,uri,token=null) {
  const u=localHttps(uri);
  if (!((method === 'POST' && u.pathname === '/token') || (method === 'GET' && u.pathname === '/item'))) {
    throw Error('unsupported-device-operation');
  }
  const {jwk}=await publicIdentity(device);
  const claims={htm:method,htu:u.href,jti:crypto.randomUUID(),iat:Math.floor(Date.now()/1000)};
  if (token!==null) claims.ath=await hash64(utf8.encode(token));
  return signedJwt(device,{alg:'ES256',typ:'dpop+jwt',jwk},claims);
}
export function createLocalTransport() {
  let bridge;
  function connectBridge(url,proof) {
    const u = new URL(url);
    if (u.protocol !== 'http:' || u.hostname !== '127.0.0.1' || u.pathname !== '/relay' || bridge) {
      throw Error('invalid-bridge-configuration');
    }
    bridge = {url,proof};
  }
  async function request(url, options={}) {
    localHttps(url);
    const response=await fetch(bridge.url,{method:'POST',credentials:'omit',cache:'no-store',redirect:'error',
      headers:{'Content-Type':'application/json','X-Lab-Bridge':bridge.proof},
      body:JSON.stringify({url,method:options.method ?? 'GET',headers:options.headers ?? {},body:options.body})});
    if (!response.ok) throw Error('local-transport-failure-'+response.status);
    const message=await response.json();
    return {...message,ciphertextReceived:message.body?.format === 'kagishiro-envelope' ? 1 : 0};
  }
  return {connectBridge,request};
}
