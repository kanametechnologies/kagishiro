// Same A/L scrypt, owner HKDF material, daily wrapper and per-record context as SP03.
import {wire, b64, newHkdf, sha, hex} from './base.js';
import {generateDevice} from './identity.js';
import {origin} from './endpoint.js';

const random = length => crypto.getRandomValues(new Uint8Array(length));
const unpack = text => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), ch => ch.charCodeAt(0));
const base64 = bytes => btoa(Array.from(bytes, ch => String.fromCharCode(ch)).join(''));
const parse = bytes => JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes));
export const ciphertextHash = async text => hex(await sha(unpack(text)));

function context(profile, purpose, id, revision) {
  return ['kagishiro-envelope', 1, 'scrypt-hkdf-sha256-aes256gcm-v1', 'A',
    profile.deployment, profile.owner, profile.vault, 'L', 1, 'scrypt', 32768, 8, 1, profile.salt,
    purpose, id, revision];
}

async function cipher(mode, base, salt, scope, iv, bytes) {
  const key = await crypto.subtle.deriveKey({name: 'HKDF', hash: 'SHA-256', salt, info: wire(['key', ...scope])},
    base, {name: 'AES-GCM', length: 256}, false, [mode]);
  return new Uint8Array(await crypto.subtle[mode]({name: 'AES-GCM', iv, additionalData: wire(['aad', ...scope])},
    key, bytes));
}

async function seal(base, salt, scope, data) {
  const nonce = random(12);
  const sealed = await cipher('encrypt', base, salt, scope, nonce, data);
  return {nonce: b64(nonce), ciphertext: b64(sealed.subarray(0, -16)), tag: b64(sealed.subarray(-16))};
}

async function open(base, salt, scope, packet) {
  const body = unpack(packet.ciphertext), tag = unpack(packet.tag), iv = unpack(packet.nonce);
  if (tag.length !== 16 || iv.length !== 12) throw Error('invalid encrypted packet');
  const data = new Uint8Array(body.length + tag.length);
  data.set(body); data.set(tag, body.length);
  return cipher('decrypt', base, salt, scope, iv, data);
}

async function withPassword(password, profile, fn) {
  const bytes = new TextEncoder().encode(password);
  let derived;
  try {
    derived = await globalThis.scrypt.scrypt(bytes, unpack(profile.salt), 32768, 8, 1, 32);
    return await fn(derived, context(profile, 'daily-vault-key', 'owner', 1));
  } finally { bytes.fill(0); derived?.fill(0); }
}

export async function initializeProfile(password, binding, device) {
  const profile = {...(binding ?? {deployment:origin, owner:'local-owner', vault:crypto.randomUUID()}),
    salt: b64(random(16)), device: device ?? await generateDevice(), ownerMaterial: await newHkdf(random(32))};
  const raw = random(32);
  try {
    profile.wrapped = await withPassword(password, profile, (salt, scope) =>
      seal(profile.ownerMaterial, salt, scope, raw));
    return profile;
  } finally { raw.fill(0); }
}

export async function enrollmentEnvelope(p,key) {
  const objects = {};
  for (const kind of ['record','attachment']) {
    const id = 'empty-' + kind;
    objects[kind] = {purpose:kind,id,revision:1,...await seal(key,unpack(p.salt),context(p,kind,id,1),wire([]))};
  }
  return {format:'kagishiro-envelope',version:1,suite:'scrypt-hkdf-sha256-aes256gcm-v1',candidate:'A',
    deployment:p.deployment,owner:p.owner,vault:p.vault,snapshot:'L',vaultGeneration:1,
    kdf:{name:'scrypt',N:32768,r:8,p:1,salt:p.salt},
    daily:{owner:{purpose:'daily-vault-key',id:'owner',revision:1,...p.wrapped}},objects};
}

export function unlockVault(password, profile) {
  return withPassword(password, profile, async (salt, scope) =>
    newHkdf(await open(profile.ownerMaterial, salt, scope, profile.wrapped)));
}

// Only the verifier is registered with the deployment. The private signing key
// has its own local, Master Password protected wrapper, separate from the Vault key.
export async function createPolicyKey(password, profile) {
  const pair = await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  const bytes = new Uint8Array(await crypto.subtle.exportKey('pkcs8',pair.privateKey));
  try {
    const jwk = await crypto.subtle.exportKey('jwk',pair.publicKey);
    const wrapped = await withPassword(password,profile,salt =>
      seal(profile.ownerMaterial,salt,context(profile,'policy-proof','device',1),bytes));
    return {publicKey:{crv:jwk.crv,kty:jwk.kty,x:jwk.x,y:jwk.y},wrapped};
  } finally { bytes.fill(0); }
}

export async function signPolicyChange(password, profile, challenge) {
  const bytes = await withPassword(password,profile,salt =>
    open(profile.ownerMaterial,salt,context(profile,'policy-proof','device',1),profile.policyKey.wrapped));
  try {
    const privateKey = await crypto.subtle.importKey('pkcs8',bytes,{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
    return b64(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},privateKey,wire(challenge)));
  } finally { bytes.fill(0); }
}

// Each paired profile wraps the original Vault key under fresh device-local protection.
export function protectForPairing(password, profile, protect) {
  return withPassword(password, profile, async (salt, scope) => {
    const raw = await open(profile.ownerMaterial, salt, scope, profile.wrapped);
    try { return await protect(raw); } finally { raw.fill(0); }
  });
}

export async function pairedProfile(password, binding, device, raw) {
  if (raw.byteLength !== 32) throw Error('invalid-vault-key');
  const profile = {...binding, device, ownerMaterial: await newHkdf(random(32))};
  profile.wrapped = await withPassword(password, profile, (salt, scope) =>
    seal(profile.ownerMaterial, salt, scope, raw));
  return profile;
}

export async function encryptItem(profile, key, id, revision, fields) {
  const data = wire(['login', fields.title, fields.username, fields.password, fields.site]);
  try {
    const packet = await seal(key, unpack(profile.salt), context(profile, 'record', id, revision), data);
    return base64(wire({purpose: 'record', id, revision, ...packet}));
  } finally { data.fill(0); }
}

export async function decryptItem(profile, key, id, revision, text) {
  const packet = parse(unpack(text));
  if (packet.purpose !== 'record' || packet.id !== id || packet.revision !== revision) throw Error('wrong item context');
  const data = await open(key, unpack(profile.salt), context(profile, 'record', id, revision), packet);
  try {
    const fields = parse(data);
    if (!Array.isArray(fields) || fields.length !== 5 || fields[0] !== 'login' ||
        !fields.every(v => typeof v === 'string')) throw Error('invalid login fields');
    const [, title, username, password, site] = fields;
    return {title, username, password, site};
  } finally { data.fill(0); }
}
