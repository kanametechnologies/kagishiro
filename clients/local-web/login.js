import {newHkdf} from './base.js';

const encoder = new TextEncoder();
const random = count => crypto.getRandomValues(new Uint8Array(count));
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const unpack = text => Uint8Array.from(atob(text), ch => ch.charCodeAt(0));

async function wrappingKey(password, salt) {
  const input = encoder.encode(password);
  let raw;
  try {
    raw = await scrypt.scrypt(input, unpack(salt), 32768, 8, 1, 32);
    return await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  } finally {
    input.fill(0);
    raw?.fill(0);
  }
}

const params = h => ({name: 'AES-GCM', iv: unpack(h.iv),
  additionalData: encoder.encode('kagishiro-local-web-v1/' + h.vault)});

export async function createHeader(password) {
  const signer = await crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-256'}, true, ['sign', 'verify']);
  const privateDer = new Uint8Array(await crypto.subtle.exportKey('pkcs8', signer.privateKey));
  const secret = new Uint8Array(32 + privateDer.length);
  crypto.getRandomValues(secret.subarray(0, 32));
  secret.set(privateDer, 32);
  privateDer.fill(0);
  try {
    const header = {vault: crypto.randomUUID(), salt: b64(random(16)), iv: b64(random(12)),
      publicKey: b64(await crypto.subtle.exportKey('spki', signer.publicKey))};
    header.wrapped = b64(await crypto.subtle.encrypt(params(header), await wrappingKey(password, header.salt), secret));
    return header;
  } finally { secret.fill(0); }
}

export async function unlock(header, password) {
  const kek = await wrappingKey(password, header.salt);
  let bytes;
  try {
    bytes = new Uint8Array(await crypto.subtle.decrypt(params(header), kek, unpack(header.wrapped)));
  } catch { throw Error('wrong-password'); }
  try {
    const key = await newHkdf(bytes.slice(0, 32));
    const signer = await crypto.subtle.importKey('pkcs8', bytes.subarray(32),
      {name: 'ECDSA', namedCurve: 'P-256'}, false, ['sign']);
    return {key, signer, profile: {vault: header.vault, salt: header.salt, deployment: 'local-web-v1', owner: 'local-owner'}};
  } finally { bytes.fill(0); }
}

export async function proof(signer, vault, challenge) {
  return b64(await crypto.subtle.sign({name: 'ECDSA', hash: 'SHA-256'}, signer,
    encoder.encode('kagishiro-local-web-v1/' + vault + '/' + challenge)));
}
