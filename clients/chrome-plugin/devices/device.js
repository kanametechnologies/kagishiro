import {loadProfile,addProfile,pendingDevice} from './profile.js';
import {generateDevice,publicIdentity,deviceSignature,signedJwt} from './identity.js';
import {initializeProfile,unlockVault,enrollmentEnvelope,decryptItem,ciphertextHash} from './keys.js';
import {request,portal} from './connect.js';
import {sha,wire,hex} from './base.js';

const field = id => document.getElementById(id);
const take = id => {const input=field(id), value=input.value; input.value=''; return value;};
const trust = (await (await fetch('pair-trust.json')).json()).scope;
const pins = (await chrome.storage.local.get('binding')).binding;
if (!pins || trust.deployment!==pins.deployment || trust.vault!==pins.vault) throw Error('deployment mismatch');
const device = (await loadProfile())?.device ?? await pendingDevice(generateDevice);
const identity = await publicIdentity(device);
field('public-key').textContent = JSON.stringify(identity.jwk);
function bound(p) {
  if (!p || ['owner','deployment','vault'].some(k=>p[k]!==trust[k])) throw Error('此設定檔尚未連到本 Vault');
  return p;
}
async function first() {
  const password = take('master'), grant = take('first-code');
  if (!password || !grant) throw Error('需要密碼及首機授權');
  const post = (op, body) => request(device,'POST','/first/'+op,body,null,grant);
  const start = await post('start',{key:identity.jwk}), r = start.reservation;
  bound(start);
  if (r.key!==identity.jkt || r.request.owner!==trust.owner || r.request.deployment!==pins.deployment)
    throw Error('首機請求不符');
  let p = await loadProfile();
  if (!p) {
    p = await initializeProfile(password,{owner:trust.owner,vault:pins.vault,deployment:pins.deployment},device);
    await addProfile(p); // Save the local wrapper before a possibly lost commit acknowledgement.
  }
  const key = await unlockVault(password,bound(p));
  let pending = (await chrome.storage.local.get('firstAttempt')).firstAttempt;
  if (!pending || pending.request!==r.request.request || pending.nonce!==r.challenge) {
    const envelope = await enrollmentEnvelope(p,key), now = Math.floor(Date.now()/1000);
    const proof = await signedJwt(device,{alg:'ES256',typ:'enroll-device+jwt'},
      {iss:identity.jkt,aud:r.portal,iat:now,exp:now+90,challenge:r.challenge,context:r.request,display:'本機 Chrome'});
    // Chrome storage can reorder dictionary keys. The first-device signature
    // covers the exact serialized envelope bytes, including their field order.
    pending = {request:r.request.request,nonce:r.challenge,envelopeText:JSON.stringify(envelope),proof,
      digest:hex(await sha(wire(envelope)))};
    await chrome.storage.local.set({firstAttempt:pending});
  }
  const c = await post('approve',{request:pending.request,digest:pending.digest,proof:pending.proof});
  if (c.action!=='first-device' || c.request!==pending.request || c.identity.deployment!==trust.deployment ||
      c.identity.subject!==trust.owner || c.payloadDigest!==pending.digest) throw Error('首機確認不符');
  const signature = await deviceSignature(device,wire(['sp03-device-v1',c.identity.issuer,c.identity.subject,
    trust.deployment,c.action,c.request,c.challenge,c.payloadDigest]));
  const envelope = JSON.parse(pending.envelopeText);
  if (hex(await sha(wire(envelope)))!==c.payloadDigest) throw Error('續辦封套摘要不符');
  const result = await post('finish',{challenge:c.challenge,signature,envelope});
  await chrome.storage.local.remove('firstAttempt');
  return {...result,request:c.request,device:identity.jkt,vault:pins.vault};
}
async function authenticated(read) {
  const password=take('master'), code=take('connection'), p=bound(await loadProfile());
  const key = await unlockVault(password,p);
  const token = await (await portal(code,device)).exchange();
  const ids = (await request(device,'GET','/items',null,token)).items;
  await chrome.storage.local.remove('firstAttempt');
  if (!read) return {device:identity.jkt,vault:pins.vault,items:ids.length};
  const id = field('item').value;
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(id) || !ids.includes(id)) throw Error('item 不在目前 Vault');
  const row = await request(device,'GET','/items/'+id,null,token);
  if (row.id!==id || await ciphertextHash(row.ciphertext)!==row.ciphertextSha256) throw Error('item 摘要不符');
  const fields = await decryptItem(p,key,id,row.version,row.ciphertext);
  return {device:identity.jkt,id,version:row.version,ciphertextSha256:row.ciphertextSha256,
    fieldsSha256:hex(await sha(wire(fields)))};
}
for (const [id, action] of [['first',first],['reopen',()=>authenticated(false)],['read',()=>authenticated(true)]]) {
  field(id).onclick = async () => {
    const button=field(id), output=field('device-result');
    button.disabled=true; output.textContent='';
    try { output.textContent=JSON.stringify(await action()); }
    catch (e) { output.textContent=JSON.stringify({error:e.message}); }
    finally { button.disabled=false; }
  };
}
