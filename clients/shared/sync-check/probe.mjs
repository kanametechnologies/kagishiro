import { randomBytes, webcrypto } from 'node:crypto';
import { verifyTranscript } from '../device-proof/verification/verify.mjs';
import { wait } from './browser.mjs';

export async function proofs(evaluate) {
  const issuedChallenges = [];
  const samples = [];
  for (let i = 0; i < 2; i++) {
    const challenge = randomBytes(32).toString('base64url');
    issuedChallenges.push(challenge);
    await evaluate('(() => {document.querySelector("#challenge").value=' + JSON.stringify(challenge) + ';document.querySelector("#prove").click()})()');
    samples.push(await wait(async () => {
      const text = await evaluate('document.querySelector("#proof").textContent');
      if (!text) return false;
      const proof = JSON.parse(text);
      if (proof.error) throw new Error('Device proof failed');
      return proof.challenge === challenge && proof;
    }, 'fresh device proof'));
  }
  const transcript = { issuedChallenges, firstProof: samples[0], proof: samples[1] };
  const verified = (await verifyTranscript(transcript)).AC01;
  if (!verified.passed) throw new Error('Accepted 01A verifier rejected this profile');
  return { ...transcript, verified };
}

export async function asSource(sourcePublicKey, target) {
  const key = await webcrypto.subtle.importKey('raw', Buffer.from(sourcePublicKey, 'base64url'),
    { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  return webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key,
    Buffer.from(target.proof.signature, 'base64url'), Buffer.from(target.issuedChallenges[1], 'base64url'));
}

// Evaluated in the accepted package's origin, after its normal proof UI
// initialized the local handle. Only ciphertext and verification status leave.
export async function vault(envelope, token) {
  const database = await new Promise((resolve, reject) => {
    const request = indexedDB.open('kagishiro-sp01-01a', 1);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  let handle;
  try {
    handle = await new Promise((resolve, reject) => {
      const req = database.transaction('devices', 'readonly').objectStore('devices').get('source');
      req.onsuccess = () => resolve(req.result?.wrapping);
      req.onerror = () => reject(req.error);
    });
  } finally { database.close(); }
  if (!handle || handle.extractable || handle.algorithm.name !== 'AES-KW') throw new Error('Missing expected local wrapping handle');
  const algorithm = { name: 'AES-GCM', length: 256 };
  const pack = data => btoa(String.fromCharCode(...new Uint8Array(data)));
  const unpack = data => Uint8Array.from(atob(data), c => c.charCodeAt(0));
  if (!envelope) {
    const contentKey = await crypto.subtle.generateKey(algorithm, true, ['encrypt']);
    const wrapped = await crypto.subtle.wrapKey('raw', contentKey, handle, 'AES-KW');
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, contentKey, new TextEncoder().encode(token));
    return { wrapped: pack(wrapped), iv: pack(iv), ciphertext: pack(ciphertext) };
  }
  let contentKey;
  try {
    contentKey = await crypto.subtle.unwrapKey('raw', unpack(envelope.wrapped), handle, 'AES-KW', algorithm, false, ['decrypt']);
  } catch (error) {
    if (error.name === 'OperationError') return { opened: false, reason: 'AES-KW unwrap OperationError' };
    throw error;
  }
  const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unpack(envelope.iv) }, contentKey, unpack(envelope.ciphertext));
  return { opened: new TextDecoder().decode(decrypted) === token, reason: 'AES-GCM plaintext comparison' };
}

export function invoke(fn, ...args) {
  return '(' + fn.toString() + ')(' + args.map(arg => JSON.stringify(arg)).join(',') + ')';
}
