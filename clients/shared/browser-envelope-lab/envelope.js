// Browser-only codec for the published synthetic SP02-01 profile. Secrets are
// derived and consumed inside the extension; only ciphertext and receipts leave.
const encoder = new TextEncoder();
const wire = value => encoder.encode(JSON.stringify(value));
const random = n => crypto.getRandomValues(new Uint8Array(n));
const sha = async bytes => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const b64 = bytes => btoa(String.fromCharCode(...bytes)).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_');
const publicInput = label => sha(encoder.encode('kagishiro/sp02-01/public-fixture/' + label));
const suite = 'scrypt-hkdf-sha256-aes256gcm-v1';

class Refusal extends Error {}
function unpack(text, length) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]+$/.test(text)) throw new Refusal('encoding');
  const bytes = Uint8Array.from(atob(text.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
  if (b64(bytes) !== text || (length !== undefined && bytes.length !== length)) throw new Refusal('encoding');
  return bytes;
}

function header(v, expected) {
  if (v.format !== 'kagishiro-envelope' || v.version !== 1 || v.suite !== suite) throw new Refusal('format');
  for (const key of ['candidate','deployment','owner','vault','snapshot','vaultGeneration']) {
    if (v[key] !== expected[key]) throw new Refusal('vault-context');
  }
  const kdf = v.kdf;
  if (kdf?.name !== 'scrypt' || kdf.N !== 32768 || kdf.r !== 8 || kdf.p !== 1) throw new Refusal('kdf');
  unpack(kdf.salt,16);
  return [v.format,v.version,v.suite,v.candidate,v.deployment,v.owner,v.vault,v.snapshot,v.vaultGeneration,
    kdf.name,kdf.N,kdf.r,kdf.p,kdf.salt];
}

function objectInfo(purpose,id,revision) { return {purpose,id,revision}; }
async function keys(h, info, secret, salt, mode) {
  const context = [...h,info.purpose,info.id,info.revision];
  const base = await crypto.subtle.importKey('raw',secret,'HKDF',false,['deriveKey']);
  const key = await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:wire(['key',...context])},
    base,{name:'AES-GCM',length:256},false,[mode]);
  return {key, additionalData:wire(['aad',...context])};
}

async function seal(h, info, secret, salt, bytes) {
  const {key,additionalData} = await keys(h,info,secret,salt,'encrypt');
  const iv = random(12);
  const data = new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData,tagLength:128},key,bytes));
  return {...info,nonce:b64(iv),ciphertext:b64(data.subarray(0,-16)),tag:b64(data.subarray(-16))};
}

async function openPacket(h, info, entry, secret, salt) {
  if (!entry || Object.keys(info).some(field => info[field] !== entry[field])) throw new Refusal('object-context');
  const {key,additionalData} = await keys(h,info,secret,salt,'decrypt');
  const cipher = unpack(entry.ciphertext);
  const sealed = new Uint8Array(cipher.length+16);
  sealed.set(cipher); sealed.set(unpack(entry.tag,16),cipher.length);
  try {
    return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:unpack(entry.nonce,12),additionalData,
      tagLength:128},key,sealed));
  } catch (error) {
    if (error.name === 'OperationError') throw new Refusal(info.purpose + '-authentication');
    throw error;
  }
}

function slotOf(candidate, device) {
  if (!['A','B'].includes(candidate) || !['device-a','device-b'].includes(device)) throw new Refusal('holder');
  return candidate === 'A' ? 'owner' : device;
}

async function useDaily(v, expected, device, wrongKey, operation) {
  const h = header(v,expected);
  const slot = slotOf(expected.candidate,device);
  const salt = unpack(v.kdf.salt,16);
  const password = encoder.encode(hex(await publicInput('correct-input')));
  const material = await publicInput(expected.candidate + '/' + slot + '/1');
  let passwordKey;
  try {
    if (wrongKey) material[0] ^= 1;
    passwordKey = await globalThis.scrypt.scrypt(password,salt,32768,8,1,32);
    return await operation({h,slot,salt,material,passwordKey});
  } finally {
    password.fill(0); material.fill(0); passwordKey?.fill(0);
  }
}

async function withVault(seed, expected, device, wrongKey, operation) {
  return useDaily(seed,expected,device,wrongKey,async ({h,slot,salt,material,passwordKey}) => {
    const vaultKey = await openPacket(h,objectInfo('daily-vault-key',slot,1),seed.daily[slot],material,passwordKey);
    if (vaultKey.length !== 32) throw new Refusal('vault-key-length');
    try { return await operation({h,salt,vaultKey}); }
    finally { vaultKey.fill(0); }
  });
}

async function ownWrap(v, expected, device, vaultKey) {
  return useDaily(v,expected,device,false,({h,slot,material,passwordKey}) =>
    seal(h,objectInfo('daily-vault-key',slot,1),material,passwordKey,vaultKey));
}

async function write(seed, expected, device, source) {
  return withVault(seed,expected,device,false,async ({vaultKey}) => {
    const v = {...seed, kdf:{...seed.kdf,salt:b64(random(16))},daily:{},objects:{}};
    delete v.recovery;
    const h = header(v,expected);
    const salt = unpack(v.kdf.salt,16);
    const slot = slotOf(expected.candidate,device);
    v.daily[slot] = await ownWrap(v,expected,device,vaultKey);
    v.objects.record = await seal(h,objectInfo('record','P3',expected.revision),vaultKey,salt,wire(source.fields));
    v.objects.attachment = await seal(h,objectInfo('attachment','att-01',1),vaultKey,salt,new Uint8Array(source.attachment));
    return v;
  });
}

async function wrapForReader(seed, expected, device, fresh) {
  return withVault(seed,expected,device,false,({vaultKey}) => ownWrap(fresh,expected,device,vaultKey));
}

// A memory-only receiving client commits a revision and increments the count
// after authentication of BOTH objects. The runner observes real state deltas.
const received = new Map();
async function read(v, expected, device, fault) {
  const stateKey = JSON.stringify([expected.deployment,expected.vault,expected.candidate,expected.snapshot]);
  const before = received.get(stateKey) ?? {count:0,revision:null};
  const trusted = fault === 'wrong-vault' ? {...expected,vault:'other-vault'} : expected;
  let result = 'accepted', item;
  try {
    await withVault(v,trusted,device,fault === 'wrong-key',async ({h,salt,vaultKey}) => {
      const record = await openPacket(h,objectInfo('record','P3',expected.revision),v.objects.record,vaultKey,salt);
      let attachment;
      try {
        attachment = await openPacket(h,objectInfo('attachment','att-01',1),v.objects.attachment,vaultKey,salt);
        const fields = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(record));
        item = {id:v.objects.record.id,revision:v.objects.record.revision,attachmentId:v.objects.attachment.id,
          attachmentLength:attachment.length,recordSha256:hex(await sha(record)),attachmentSha256:hex(await sha(attachment)),
          // The title and username are published synthetic non-ASCII values. No password leaves the browser.
          title:fields[1],username:fields[2]};
        received.set(stateKey,{count:before.count+1,revision:item.revision});
      } finally { record.fill(0); attachment?.fill(0); }
    });
  } catch (error) {
    if (!(error instanceof Refusal)) throw error;
    result = error.message;
  }
  const after = received.get(stateKey) ?? before;
  return {result,delivered:after.count-before.count,before,after,...(item ? {item} : {})};
}

globalThis.envelopeLab = Object.freeze({write,wrapForReader,read});
