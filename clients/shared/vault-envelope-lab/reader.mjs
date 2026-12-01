// Independent reader for the SP02-01 public vectors. Expected deployment,
// owner, Vault, snapshot and object descriptors come from the caller.
import {createDecipheriv, hkdfSync, scryptSync} from 'node:crypto';

const suite = 'scrypt-hkdf-sha256-aes256gcm-v1';
const utf8 = value => Buffer.from(JSON.stringify(value), 'utf8');

export class Refusal extends Error {
  constructor(code) { super(code); this.code = code; }
}

function decode(text, length) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]+$/.test(text)) throw new Refusal('invalid-encoding');
  const bytes = Buffer.from(text, 'base64url');
  if (text !== bytes.toString('base64url') || (length !== undefined && bytes.length !== length)) {
    throw new Refusal('invalid-encoding');
  }
  return bytes;
}

function openItem(entry, descriptor, header, secret, salt) {
  if (!entry || descriptor.purpose !== entry.purpose || descriptor.id !== entry.id ||
      descriptor.revision !== entry.revision) throw new Refusal('unexpected-purpose-or-object');
  const context = [...header,descriptor.purpose,descriptor.id,descriptor.revision];
  const key = hkdfSync('sha256',secret,salt,utf8(['key',...context]),32);
  const gcm = createDecipheriv('aes-256-gcm',key,decode(entry.nonce,12),{authTagLength:16});
  gcm.setAAD(utf8(['aad',...context]));
  gcm.setAuthTag(decode(entry.tag,16));
  const tentative = gcm.update(decode(entry.ciphertext));
  try { return Buffer.concat([tentative,gcm.final()]); }
  catch { throw new Refusal('authentication-failed'); }
  finally { tentative.fill(0); }
}

export function read(vector, expected, capability, receive) {
  if (vector.format !== 'kagishiro-envelope' || vector.version !== 1 || vector.suite !== suite) {
    throw new Refusal('unsupported-format');
  }
  if (!['A','B'].includes(expected.candidate) || expected.vaultGeneration !== 1 ||
      ['candidate','deployment','owner','vault','snapshot','vaultGeneration'].some(k => vector[k] !== expected[k])) {
    throw new Refusal('wrong-context');
  }
  const kdf = vector.kdf;
  if (kdf?.name !== 'scrypt' || kdf.N !== 32768 || kdf.r !== 8 || kdf.p !== 1) throw new Refusal('unsupported-kdf');
  const salt = decode(kdf.salt,16);
  const header = [vector.format,vector.version,vector.suite,expected.candidate,expected.deployment,
    expected.owner,expected.vault,expected.snapshot,expected.vaultGeneration,kdf.name,kdf.N,kdf.r,kdf.p,kdf.salt];
  if (!capability.password) throw new Refusal('missing-master-input');
  const passwordKey = scryptSync(capability.password,salt,32,{N:kdf.N,r:kdf.r,p:kdf.p,maxmem:67108864});
  let vaultKey;
  try {
    if (capability.route === 'recovery') {
      if (!vector.recovery) throw new Refusal('no-recovery-envelope');
      vaultKey = openItem(vector.recovery,{purpose:'recovery-vault-key',id:'owner',revision:1},header,passwordKey,salt);
    } else if (capability.route === 'daily') {
      const {slot,material,slotRevision} = capability;
      if (!Buffer.isBuffer(material) || material.length !== 32) throw new Refusal('missing-local-material');
      if (![1,2].includes(slotRevision)) throw new Refusal('unknown-slot-generation');
      const slots = expected.candidate === 'A' ? ['owner'] : ['device-a','device-b'];
      if (!slots.includes(slot) || !Object.hasOwn(vector.daily,slot)) throw new Refusal('unknown-slot');
      vaultKey = openItem(vector.daily[slot],{purpose:'daily-vault-key',id:slot,revision:slotRevision},header,material,passwordKey);
    } else throw new Refusal('unknown-route');
    if (vaultKey.length !== 32) throw new Refusal('invalid-vault-key');
    const record = openItem(vector.objects.record,expected.record,header,vaultKey,salt);
    const attachment = openItem(vector.objects.attachment,expected.attachment,header,vaultKey,salt);
    receive({record,attachment});
  } finally {
    passwordKey.fill(0);
    vaultKey?.fill(0);
  }
}
