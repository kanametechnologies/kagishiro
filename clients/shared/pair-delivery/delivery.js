import {wire, b64, sha, hex} from './base.js';
import {publicIdentity, deviceSignature, generateDevice} from './identity.js';
import {ownerSession, post, recipientKey, verifiedLocalApproval} from './pair.js';
import {loadProfile, pendingDevice, addProfile, itemIds, rememberId} from './profile.js';
import {protectForPairing, pairedProfile, unlockVault} from './keys.js';

const random = n => crypto.getRandomValues(new Uint8Array(n));
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
const ec = algo => ({name:algo, namedCurve:'P-256'});
const publicJwk = (jwk, algo, uses) => crypto.subtle.importKey('jwk', jwk, ec(algo), false, uses);
const coords = k => [k.kty, k.crv, k.x, k.y];
const thumbprint = async ({crv,kty,x,y}) => b64(await sha(wire({crv,kty,x,y})));
const signedBytes = p => wire([p.context, coords(p.ephemeral), p.salt, p.iv, p.sealed, p.commitment]);

async function wrappingKey(password, salt, privateKey, peer, context, op) {
  const pub = await publicJwk(peer, 'ECDH', []);
  const secret = new Uint8Array(await crypto.subtle.deriveBits({name:'ECDH', public:pub}, privateKey, 256));
  const bytes = new TextEncoder().encode(password);
  let derived;
  try {
    derived = await globalThis.scrypt.scrypt(bytes, unb64(salt), 32768, 8, 1, 32);
    const base = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
    return await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:derived,info:wire(context)},
      base, {name:'AES-GCM',length:256}, false, [op]);
  } finally { bytes.fill(0); secret.fill(0); derived?.fill(0); }
}

const binding = ctx => ({request:ctx[6],approval:ctx[7],signing:ctx[8],recipient:ctx[9]});

export async function assertReviewedTarget(review, context, recipient, request, profile, signer) {
  const compared = {owner:context[2],deployment:context[3],vault:context[4],purpose:context[5],
    request:context[6],signing:context[8],recipient:context[9]};
  if (review?.state !== 'approved' || review.approval !== context[7] || !review.binding ||
      Object.entries(compared).some(([k,v])=>review.binding[k]!==v) ||
      context[0] !== 'kagishiro-device-delivery' || context[1] !== 1 || context[6] !== request ||
      context[2] !== profile.owner || context[3] !== profile.deployment || context[4] !== profile.vault ||
      context[5] !== 'add-device' || context[10] !== signer || context[9] !== await thumbprint(recipient))
    throw Error('wrong-approved-context');
}

export async function offer(request, password, connection) {
  const profile = await loadProfile();
  const token = await ownerSession(password, connection);
  const review = await verifiedLocalApproval(request,token);
  const {context,recipient} = await post('delivery-details',{request},true,token);
  const signer = await publicIdentity(profile.device);
  await assertReviewedTarget(review,context,recipient,request,profile,signer.jkt);
  const ephemeral = await crypto.subtle.generateKey(ec('ECDH'),false,['deriveBits']);
  const packet = {context, ephemeral:(await publicIdentity(ephemeral)).jwk, salt:profile.salt, iv:b64(random(12)), signer:signer.jwk};
  const key = await wrappingKey(password,packet.salt,ephemeral.privateKey,recipient,context,'encrypt');
  const receipt = random(32);
  try {
    packet.commitment = hex(await sha(receipt));
    const ids = await itemIds();
    packet.sealed = await protectForPairing(password,profile,async raw => {
      const idsBytes = wire(ids);
      const message = new Uint8Array(64 + idsBytes.length);
      message.set(raw); message.set(receipt,32); message.set(idsBytes,64);
      try {
        return b64(await crypto.subtle.encrypt({name:'AES-GCM',iv:unb64(packet.iv),additionalData:wire(context)}, key, message));
      } finally { message.fill(0); }
    });
    packet.signature = await deviceSignature(profile.device, signedBytes(packet));
    const body = {...binding(context),packet};
    if(document.getElementById('receive-key').dataset.staged==='true'){
      const scope = ['kagishiro-receipt-only-v1',...context], iv=random(12);
      const proofKey=await wrappingKey(password,packet.salt,ephemeral.privateKey,recipient,scope,'encrypt');
      body.probe={iv:b64(iv),sealed:b64(await crypto.subtle.encrypt(
        {name:'AES-GCM',iv,additionalData:wire(scope)},proofKey,receipt))};
    }
    return await post('delivery-offer',body,true,token);
  } finally { receipt.fill(0); }
}

// This primitive verifies the old device signature, then actually attempts AEAD opening.
export async function openPacket(packet, context, password, receiver, accept) {
  if (JSON.stringify(packet.context) !== JSON.stringify(context)) throw Error('changed-delivery-context');
  const signer = await publicJwk(packet.signer, 'ECDSA', ['verify']);
  if (await thumbprint(packet.signer) !== context[10] || !await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},signer,
      unb64(packet.signature),signedBytes(packet))) throw Error('invalid-offer-signature');
  const key = await wrappingKey(password,packet.salt,receiver.privateKey,packet.ephemeral,context,'decrypt');
  const plain = new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(packet.iv),additionalData:wire(context)},
      key, unb64(packet.sealed)));
  try {
    const receipt = plain.subarray(32,64);
    if (plain.length < 66 || hex(await sha(receipt)) !== packet.commitment) throw Error('invalid-packet');
    const ids = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(plain.subarray(64)));
    if (!Array.isArray(ids) || !ids.every(id=>typeof id==='string' && /^[A-Za-z0-9_-]{1,128}$/.test(id)))
      throw Error('invalid-item-list');
    return await accept(plain.subarray(0,32), receipt, ids);
  } finally { plain.fill(0); }
}

export async function receive(request, approval, password) {
  const existing = await loadProfile(), device = existing?.device ?? await pendingDevice(generateDevice);
  const receiver = await recipientKey();
  const signing = (await publicIdentity(device)).jkt, recipient = (await publicIdentity(receiver)).jkt;
  const props = {request, approval, signing, recipient};
  const staged=document.getElementById('receive-key').dataset.staged==='true';
  let result;
  if(staged){
    const probe=await post('delivery-probe',props);
    if(Object.entries(binding(probe.context)).some(([k,v])=>props[k]!==v))throw Error('wrong-receiving-context');
    const scope=['kagishiro-receipt-only-v1',...probe.context];
    const probeKey=await wrappingKey(password,probe.salt,receiver.privateKey,probe.ephemeral,scope,'decrypt');
    const receipt=new Uint8Array(await crypto.subtle.decrypt(
      {name:'AES-GCM',iv:unb64(probe.iv),additionalData:wire(scope)},probeKey,unb64(probe.sealed)));
    try{ result=await post('delivery-claim',{...props,receipt:hex(receipt)}); }
    finally{receipt.fill(0);}
  }else{ result=await post('delivery-fetch',props); }
  const {context,packet}=result;
  const trust = JSON.parse(await (await fetch('pair-trust.json')).text()).scope;
  if (context[2]!==trust.owner || context[3]!==trust.deployment || context[4]!==trust.vault ||
      context[5]!==trust.purpose || Object.entries(binding(context)).some(([k,v])=>props[k]!==v))
    throw Error('wrong-receiving-context');
  return openPacket(packet, context, password, receiver, async (raw,receipt,ids)=>{
    const bind = {owner:trust.owner,deployment:trust.deployment,vault:trust.vault,salt:packet.salt};
    // Persist protection before the irreversible acknowledgement. A failed reply can be retried.
    const profile = existing ?? await pairedProfile(password,bind,device,raw);
    if (Object.entries(bind).some(([k,v])=>profile[k]!==v)) throw Error('different-local-profile');
    if (existing) await unlockVault(password,existing);
    else await addProfile(profile);
    for (const id of ids) await rememberId(id);
    return staged ? {state:result.state,event:result.event} : post('delivery-commit',{...props,receipt:hex(receipt)});
  });
}

const field = id => document.getElementById(id);
for (const [id, action] of [['offer-key',offer], ['receive-key',receive]]) {
  field(id).addEventListener('click', async () => {
    const button = field(id); button.disabled = true;
    const request = field('request').value.trim(), password = field('master').value;
    const code = field('connection').value.trim(), approval = field('delivery-approval').value.trim();
    field('master').value=''; field('connection').value=''; field('delivery-out').textContent='';
    try {
      const result = id === 'offer-key' ? await action(request,password,code) : await action(request,approval,password);
      field('delivery-out').textContent=JSON.stringify(result);
    } catch (e) { field('delivery-out').textContent=JSON.stringify({error:e.message}); }
    finally { button.disabled=false; }
  });
}
