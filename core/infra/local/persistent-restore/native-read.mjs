// The sibling browser modules are copied from the trusted local distribution by native_reader.py.
import {readFile, readdir, lstat} from 'node:fs/promises';
import {join} from 'node:path';
import {createDecipheriv, createHash, createPrivateKey, scryptSync} from 'node:crypto';
import {attachmentCrypt, base64, openArchive, requireMatch} from './archive.js';
import {approveRead, challengeRead, finishRead, readAuthority} from './read-grant.js';
import {newHkdf} from './base.js';

const bytes = text => Buffer.from(text, 'base64url');
const sha = data => createHash('sha256').update(data).digest('hex');
const derive = (password, salt, n, r, p, size) => scryptSync(password, salt, size, {N:n, r, p, maxmem:67108864});

async function archiveFiles(root) {
  const files = [];
  for (const name of ['signer.pub', 'versions', 'baselines', 'objects']) {
    const entry = await lstat(join(root, name));
    requireMatch(!entry.isSymbolicLink(), 'archive-path');
    const names = name === 'signer.pub' ? [name] :
      (await readdir(join(root, name), {withFileTypes:true})).map(e => {
        requireMatch(e.isFile(), 'archive-path');
        return name + '/' + e.name;
      });
    for (const file of names) {
      files.push({webkitRelativePath:'backup/' + file, arrayBuffer:() => readFile(join(root, file))});
    }
  }
  return files;
}

async function originalProfile(file, password, installation) {
  const saved = JSON.parse(await readFile(file, 'utf8'));
  const key = derive(password, bytes(saved.salt), 32768, 8, 1, 32);
  let plain;
  try {
    const sealed = bytes(saved.wrapped);
    const decipher = createDecipheriv('aes-256-gcm', key, bytes(saved.nonce));
    decipher.setAAD(Buffer.from(JSON.stringify(['sp06-local-test-profile-v1', installation])));
    decipher.setAuthTag(sealed.subarray(-16));
    plain = Buffer.concat([decipher.update(sealed.subarray(0,-16)), decipher.final()]);
    return JSON.parse(plain);
  } catch { throw Error('local-unlock'); }
  finally { key.fill(0); plain?.fill(0); }
}

async function read(input) {
  const {pins,target,deployment,password} = input;
  requireMatch(pins.source === deployment.identity.source && pins.vault === deployment.vault, 'deployment-binding');
  requireMatch(Number.isSafeInteger(target.seq) && target.seq > 0 && Number.isSafeInteger(target.version) &&
    target.version > 0 && Number.isSafeInteger(pins.cut) && pins.cut >= 0, 'invalid-target');
  globalThis.location = new URL(pins.origin);
  globalThis.scrypt = {scrypt:derive};
  const {unlockVault, decryptItem} = await import('./keys.js');
  const authority = readAuthority(pins.authority, pins.verifierPublic, pins.origin);
  const scope = {source:pins.source, vault:pins.vault, item:target.item, version:target.version, seq:target.seq};
  const challenge = await challengeRead(authority, scope);
  const archive = await openArchive(await archiveFiles(input.archive), pins, scope);
  const device = await originalProfile(input.profile, password, deployment.installation);
  const wrap = archive.wrap;
  const registered = device.envelope;
  requireMatch(wrap.format === 'kagishiro-envelope' && wrap.version === 1 && wrap.candidate === 'A' &&
    wrap.snapshot === 'L' && wrap.suite === 'scrypt-hkdf-sha256-aes256gcm-v1' && wrap.vaultGeneration === 1 &&
    wrap.vault === pins.vault && registered.vault === wrap.vault && wrap.deployment === deployment.identity.deployment &&
    registered.deployment === wrap.deployment && wrap.owner === registered.owner && wrap.kdf.name === 'scrypt' &&
    wrap.kdf.N === 32768 && wrap.kdf.r === 8 && wrap.kdf.p === 1 && wrap.kdf.salt === registered.kdf.salt &&
    wrap.daily.owner.purpose === 'daily-vault-key' && wrap.daily.owner.id === 'owner' &&
    wrap.daily.owner.revision === 1, 'archive-wrap-binding');
  const privateBytes = createPrivateKey(device.pem).export({format:'der',type:'pkcs8'});
  let signer;
  try {
    signer = await crypto.subtle.importKey('pkcs8', privateBytes, {name:'ECDSA',namedCurve:'P-256'}, false, ['sign']);
  } finally { privateBytes.fill(0); }
  const grant = await approveRead(authority, challenge, scope, archive.manifest, signer);
  const profile = {deployment:wrap.deployment, owner:wrap.owner, vault:wrap.vault, salt:wrap.kdf.salt,
    wrapped:wrap.daily.owner, ownerMaterial:await newHkdf(bytes(device.material))};
  const key = await unlockVault(password, profile);
  const fields = await decryptItem(profile, key, scope.item, scope.version, base64(await archive.object(archive.item)));
  const fieldHashes = Object.fromEntries(Object.entries(fields).map(([k,v]) => [k,sha(v)]));
  const attachments = [];
  for (const ref of archive.attachments) {
    const plain = await attachmentCrypt('decrypt', key, scope, ref, await archive.object(ref));
    try { attachments.push({name:ref.name,length:plain.length,sha256:sha(plain)}); }
    finally { plain.fill(0); }
  }
  const finished = await finishRead(authority, grant);
  return {...scope,manifest:archive.manifest,fieldHashes,attachments,
    authority:[challenge,grant,finished].map(m => ({action:m.action,target:m.target,manifest:m.manifest}))};
}

try {
  let input = '';
  for await (const chunk of process.stdin) input += chunk;
  process.stdout.write(JSON.stringify(await read(JSON.parse(input))));
} catch (error) {
  process.stderr.write(/^[a-z-]{1,64}$/.test(error.message) ? error.message : 'restore-verification-failed');
  process.exitCode = 1;
}
