// A-L subset of the published v1 envelope. Only the extension holds the
// per-profile wrapping material, Master Password and ephemeral Vault Key.
const utf8 = new TextEncoder();
export const wire = value => utf8.encode(JSON.stringify(value));
const random = size => crypto.getRandomValues(new Uint8Array(size));
export const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
export const sha = async bytes => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
export function base64(bytes) {
  const view = new Uint8Array(bytes);
  let binary = '';
  for (let start = 0; start < view.length; start += 0x4000) {
    binary += String.fromCharCode(...view.subarray(start, start + 0x4000));
  }
  return btoa(binary);
}
export const b64 = bytes => base64(bytes).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_');
const unpack = value => Uint8Array.from(atob(value.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
const suite = 'scrypt-hkdf-sha256-aes256gcm-v1';
const info = (purpose,id,revision) => ({purpose,id,revision});
const wrapInfo = info('daily-vault-key','owner',1);

export async function newHkdf(raw) {
  try { return await crypto.subtle.importKey('raw',raw,'HKDF',false,['deriveKey']); }
  finally { raw.fill(0); }
}

function header(v, expected) {
  if (v.format !== 'kagishiro-envelope' || v.suite !== suite || v.version !== 1 ||
      v.candidate !== 'A' || v.snapshot !== 'L' || v.kdf.name !== 'scrypt' ||
      v.kdf.N !== 32768 || v.kdf.r !== 8 || v.kdf.p !== 1 || unpack(v.kdf.salt).length !== 16 ||
      ['deployment','owner','vault','vaultGeneration'].some(k => v[k] !== expected[k])) throw Error('vault-context');
  return [v.format,1,suite,'A',v.deployment,v.owner,v.vault,'L',v.vaultGeneration,'scrypt',32768,8,1,v.kdf.salt];
}

async function packet(mode, baseKey, salt, context, meta, data) {
  const c = [...context,meta.purpose,meta.id,meta.revision];
  const key = await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:wire(['key',...c])},
    baseKey,{name:'AES-GCM',length:256},false,[mode]);
  if (mode === 'decrypt' && Object.keys(meta).some(k => data[k] !== meta[k])) throw Error('record-context');
  const iv = mode === 'encrypt' ? random(12) : unpack(data.nonce);
  const cipher = {name:'AES-GCM',iv,additionalData:wire(['aad',...c]),tagLength:128};
  if (mode === 'encrypt') {
    const sealed = new Uint8Array(await crypto.subtle.encrypt(cipher,key,data));
    return {...meta,nonce:b64(iv),ciphertext:b64(sealed.subarray(0,-16)),tag:b64(sealed.subarray(-16))};
  }
  const ciphertext = unpack(data.ciphertext), tag = unpack(data.tag);
  if (iv.length !== 12 || tag.length !== 16) throw Error('invalid-packet');
  const joined = new Uint8Array(ciphertext.length+16);
  joined.set(ciphertext); joined.set(tag,ciphertext.length);
  return new Uint8Array(await crypto.subtle.decrypt(cipher,key,joined));
}

async function passwordMaterial(salt) {
  const input = document.querySelector('#master');
  const bytes = utf8.encode(input.value);
  input.value = '';
  try {
    if (!bytes.length) throw Error('missing-password');
    return await globalThis.scrypt.scrypt(bytes,salt,32768,8,1,32);
  } finally { bytes.fill(0); }
}

export {header as checkedEnvelopeHeader, packet as cryptPacket};

export function localVault(material, expected) {
  let active = null, generation = 0, count = 0;
  function lock() {
    generation++; active = null;
    document.querySelector('#master').value = '';
    document.querySelector('#state').value = '已鎖定';
    return {unlocked:false};
  }
  async function initialize(source) {
    const ticket = ++generation; active = null;
    const salt = random(16);
    const v = {format:'kagishiro-envelope',version:1,suite,candidate:'A',deployment:expected.deployment,
      owner:expected.owner,vault:expected.vault,snapshot:'L',vaultGeneration:1,
      kdf:{name:'scrypt',N:32768,r:8,p:1,salt:b64(salt)},daily:{},objects:{}};
    const c = header(v,expected);
    const passwordKey = await passwordMaterial(salt);
    const raw = random(32);
    try {
      v.daily.owner = await packet('encrypt',material,passwordKey,c,wrapInfo,raw);
      const key = await newHkdf(raw);
      v.objects.record = await packet('encrypt',key,salt,c,info('record','P3',expected.revision),wire(source.fields));
      v.objects.attachment = await packet('encrypt',key,salt,c,info('attachment','att-01',1),new Uint8Array(source.attachment));
      if (generation !== ticket) throw Error('locked-during-initialization');
      return v;
    } finally { raw.fill(0); passwordKey.fill(0); }
  }
  async function unlock(v) {
    const ticket = ++generation; active = null;
    const c = header(v,expected);
    const pass = await passwordMaterial(unpack(v.kdf.salt));
    try {
      const raw = await packet('decrypt',material,pass,c,wrapInfo,v.daily.owner);
      const key = await newHkdf(raw);
      if (ticket !== generation) return {unlocked:false};
      active = key;
      document.querySelector('#state').value = '已解鎖';
      return {unlocked:true};
    } catch (error) {
      if (error.name !== 'OperationError') throw error;
      return {unlocked:false};
    } finally { pass.fill(0); }
  }
  async function receive(v) {
    const before = {count}; const key = active, ticket = generation;
    if (!key) return {result:'locked',delivered:0,before,after:{count}};
    let record, attachment;
    try {
      const c = header(v,expected), salt = unpack(v.kdf.salt);
      record = await packet('decrypt',key,salt,c,info('record','P3',expected.revision),v.objects.record);
      attachment = await packet('decrypt',key,salt,c,info('attachment','att-01',1),v.objects.attachment);
      const [type,title,username] = JSON.parse(new TextDecoder('utf8',{fatal:true}).decode(record));
      if (type !== 'login') throw Error('item-type');
      const item = {id:'P3',revision:v.objects.record.revision,attachmentId:'att-01',attachmentLength:attachment.length,
        recordSha256:hex(await sha(record)),attachmentSha256:hex(await sha(attachment)),title,username};
      if (generation !== ticket) return {result:'locked',delivered:0,before,after:{count}};
      count++;
      return {result:'accepted',delivered:1,before,after:{count},item};
    } catch (error) {
      if (error.name !== 'OperationError' && !['vault-context','record-context','invalid-packet'].includes(error.message)) throw error;
      return {result:'authentication-refused',delivered:0,before,after:{count}};
    } finally { record?.fill(0); attachment?.fill(0); }
  }
  document.querySelector('#lock').onclick = lock;
  return {initialize,unlock,lock,receive};
}
