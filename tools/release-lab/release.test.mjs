import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fingerprint, signPayload, verifyPayload } from './release.mjs';

test('verification requires a valid signature, pinned public key, known version and full inventory', t => {
  const base = resolve(tmpdir());
  const root = mkdtempSync(join(base, 'kagishiro-sp01-04-test-'));
  t.after(() => {
    assert.equal(dirname(root), base);
    rmSync(root, { recursive: true, force: true });
  });
  const known = generateKeyPairSync('ed25519');
  const signer = fingerprint(known.publicKey);
  const body = join(root, 'payload');
  const metadata = join(root, 'metadata');
  mkdirSync(body);
  writeFileSync(join(body, 'fixture.json'), '{}\n');
  signPayload(known.privateKey, 'v1', body, metadata);
  const check = (key = known.publicKey, version = 'v1') => verifyPayload(signer, key, version, body, metadata);
  assert.equal(check().accepted, true);
  assert.throws(() => check(generateKeyPairSync('ed25519').publicKey), { code: 'TRUST_ANCHOR_MISMATCH' });
  assert.throws(() => check(known.publicKey, 'v2'), { code: 'WRONG_RELEASE' });
  // Keep the approved signer and the whole signed manifest identical.
  const signatureFile = join(metadata, 'manifest.sig');
  const signature = readFileSync(signatureFile);
  const invalid = Buffer.from(signature);
  invalid[0] ^= 1;
  writeFileSync(signatureFile, invalid);
  assert.throws(() => check(), { code: 'INVALID_SIGNATURE' });
  writeFileSync(signatureFile, signature);
  writeFileSync(join(body, 'unlisted.txt'), 'extra');
  assert.throws(() => check(), { code: 'INVENTORY_MISMATCH' });
});
