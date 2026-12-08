import {base64, requireMatch, verifySignature, wire} from './archive.js';

// Both the browser and the local CLI authenticate each authority response.
export function readAuthority(endpoint, publicKey, origin) {
  return async (path, body) => {
    const headers = {'Content-Type':'application/json'};
    if (origin) headers.Origin = origin;
    const response = await fetch(endpoint+'/'+path, {method:'POST', credentials:'omit', cache:'no-store',
      redirect:'error', referrerPolicy:'no-referrer', headers, body:JSON.stringify(body),
      signal:AbortSignal.timeout(10000)});
    const result = await response.json();
    if (!response.ok) throw Error(result.error || 'authority-unavailable');
    await verifySignature(publicKey, result.signature, result.message);
    requireMatch(result.message.expires > Date.now(), 'authorization-expired');
    return result.message;
  };
}

const sameTarget = (a, b) => base64(wire(a)) === base64(wire(b));

export async function challengeRead(authority, target) {
  const nonce = crypto.randomUUID();
  const challenge = await authority('challenge', {target, nonce});
  requireMatch(challenge.action === 'restore-challenge' && challenge.nonce === nonce &&
    sameTarget(challenge.target, target), 'challenge-binding');
  return challenge;
}

export async function approveRead(authority, challenge, target, manifest, signer) {
  const nonce = challenge.nonce;
  const request = {action:'read-fixed-version', challenge:challenge.id, nonce, target, manifest};
  const signature = base64(new Uint8Array(await crypto.subtle.sign({name:'ECDSA', hash:'SHA-256'}, signer, wire(request))));
  const grant = await authority('approve', {request, signature});
  requireMatch(grant.action === 'allowed' && grant.nonce === nonce && grant.manifest === manifest &&
    grant.challenge === challenge.id && sameTarget(grant.target, target), 'read-grant-binding');
  return grant;
}

export async function finishRead(authority, grant) {
  const confirmed = await authority('finish', {id:grant.confirmation, nonce:grant.nonce});
  requireMatch(confirmed.action === 'read-complete' && confirmed.nonce === grant.nonce &&
    confirmed.manifest === grant.manifest && confirmed.challenge === grant.challenge &&
    sameTarget(confirmed.target, grant.target), 'confirmation-binding');
  return confirmed;
}
