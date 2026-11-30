import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import { lstatSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export const project = 'kagishiro';
export const purpose = 'sprint-test-artifacts';
export const format = 'kagishiro-offline-manifest/1';

function fail(code, detail) {
  throw Object.assign(new Error(detail), { code });
}

function digest(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export function fingerprint(key) {
  return digest(key.export({ format: 'der', type: 'spki' }));
}

function inventory(root) {
  if (!lstatSync(root).isDirectory()) fail('INVALID_PAYLOAD', 'Expected an ordinary payload directory');
  const files = [];
  function walk(directory, prefix) {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const filename = join(directory, entry.name);
      const relative = prefix + entry.name;
      if (entry.isDirectory()) walk(filename, relative + '/');
      else if (entry.isFile()) files.push({ path: relative, sha256: digest(readFileSync(filename)) });
      else fail('INVALID_PAYLOAD', 'Expected a regular file or directory: ' + relative);
    }
  }
  walk(root, '');
  if (!files.length) fail('EMPTY_PAYLOAD', 'No files to sign or verify');
  return files.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
}

export function signPayload(privateKey, version, payload, metadata) {
  if (privateKey.asymmetricKeyType !== 'ed25519') fail('WRONG_ALGORITHM', 'Expected Ed25519 key');
  if (!version || !version.trim()) fail('MISSING_VERSION', 'Expected a release version');
  const manifest = {
    format, project, purpose, version, signer: fingerprint(createPublicKey(privateKey)),
    files: inventory(payload),
  };
  const bytes = Buffer.from(JSON.stringify(manifest, null, 2) + '\n');
  const signature = sign(null, bytes, privateKey);
  mkdirSync(metadata);  // A release never overwrites an existing manifest.
  writeFileSync(join(metadata, 'manifest.json'), bytes);
  writeFileSync(join(metadata, 'manifest.sig'), signature);
  return manifest;
}

export function verifyPayload(expectedFingerprint, publicKey, version, payload, metadata) {
  const signer = fingerprint(publicKey);
  if (publicKey.asymmetricKeyType !== 'ed25519' || signer !== expectedFingerprint) {
    fail('TRUST_ANCHOR_MISMATCH', 'The public key does not match the preapproved fingerprint');
  }
  const bytes = readFileSync(join(metadata, 'manifest.json'));
  const manifest = JSON.parse(bytes);
  // A claimed signer only selects a rejection reason. Verification still uses the pinned key.
  if (manifest.signer !== signer) fail('UNAPPROVED_SIGNER', 'Manifest names an unapproved signer');
  if (!verify(null, bytes, publicKey, readFileSync(join(metadata, 'manifest.sig')))) {
    fail('INVALID_SIGNATURE', 'Manifest signature did not verify with the pinned key');
  }
  if (manifest.format !== format || manifest.project !== project ||
      manifest.purpose !== purpose || manifest.version !== version) {
    fail('WRONG_RELEASE', 'Signed format, project, purpose or version does not match the requested release');
  }
  const files = inventory(payload);
  if (!Array.isArray(manifest.files) || files.length !== manifest.files.length) {
    fail('INVENTORY_MISMATCH', 'Received file count differs from the signed inventory');
  }
  for (const [index, file] of files.entries()) {
    const expected = manifest.files[index];
    if (expected?.path !== file.path) fail('INVENTORY_MISMATCH', 'Unexpected file: ' + file.path);
    if (expected.sha256 !== file.sha256) fail('DIGEST_MISMATCH', 'Digest differs: ' + file.path);
  }
  return { accepted: true, format, project, purpose, version, signer, files };
}
