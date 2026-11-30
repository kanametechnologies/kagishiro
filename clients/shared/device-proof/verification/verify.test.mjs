import assert from 'node:assert/strict';
import { randomBytes, webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { verifyMatrix, verifyTranscript } from './verify.mjs';

const { subtle } = webcrypto;
const curve = { name: 'ECDSA', namedCurve: 'P-256' };
const source = await subtle.generateKey(curve, false, ['sign', 'verify']);
const control = await subtle.generateKey(curve, false, ['sign', 'verify']);
const toBase64url = bytes => Buffer.from(bytes).toString('base64url');

async function makeProof(device = source, alternate = control) {
  const challenge = randomBytes(32);
  const signature = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, device.privateKey, challenge);
  return {
    challenge: toBase64url(challenge),
    signature: toBase64url(signature),
    publicKey: toBase64url(await subtle.exportKey('raw', device.publicKey)),
    otherPublicKey: toBase64url(await subtle.exportKey('raw', alternate.publicKey)),
  };
}

async function makeTranscript() {
  const file = JSON.parse(await readFile(new URL('./alternate-item.json', import.meta.url), 'utf8'));
  const firstProof = await makeProof();
  const proof = await makeProof();
  return {
    issuedChallenges: [firstProof.challenge, proof.challenge], firstProof, proof,
    defaultReceipt: { itemId: 'demo-01', version: 1, field: 'label', value: 'sample-one', count: 1 },
    fileReceipt: { itemId: file.itemId, version: file.version, field: 'label', value: file.fields.label, count: 2 },
  };
}

test('accepts two challenges from the same source with an independent alternate key and reviewed receipts', async () => {
  const verdict = await verifyTranscript(await makeTranscript());
  assert.equal(verdict.passed, true);
  assert.equal(verdict.AC01.first.sourceVerified, true);
  assert.equal(verdict.AC01.second.controlVerified, false);
  assert.equal(verdict.AC02.fileReceipt.passed, true);
});

test('rejects a changed challenge even when the browser declares success', async () => {
  const transcript = await makeTranscript();
  transcript.proof.challenge = toBase64url(randomBytes(32));
  transcript.proof.sourceVerified = true;
  const verdict = await verifyTranscript(transcript);
  assert.equal(verdict.AC01.second.sourceVerified, false);
  assert.equal(verdict.AC01.passed, false);
  assert.equal(verdict.AC02.passed, true);
});

test('requires a genuine different-key control and a source signature', async () => {
  const transcript = await makeTranscript();
  const proof = transcript.proof;
  transcript.proof = { ...proof, otherPublicKey: proof.publicKey };
  const sameKey = await verifyTranscript(transcript);
  assert.equal(sameKey.AC01.second.controlVerified, true);
  assert.equal(sameKey.AC01.second.distinctKeys, false);
  assert.equal(sameKey.passed, false);
  transcript.proof = { ...proof, otherPublicKey: proof.publicKey, publicKey: proof.otherPublicKey };
  const swappedKeys = await verifyTranscript(transcript);
  assert.equal(swappedKeys.AC01.second.sourceVerified, false);
  assert.equal(swappedKeys.AC01.second.controlVerified, true);
  assert.equal(swappedKeys.passed, false);
});

test('rejects repeated challenges, a device change between proofs, or a missing first proof', async () => {
  const transcript = await makeTranscript();
  transcript.proof = transcript.firstProof;
  assert.equal((await verifyTranscript(transcript)).AC01.distinctChallenges, false);
  transcript.proof = await makeProof(control, source);
  assert.equal((await verifyTranscript(transcript)).AC01.sameDevice, false);
  delete transcript.firstProof;
  const missing = await verifyTranscript(transcript);
  assert.equal(missing.AC01.second.passed, true);
  assert.equal(missing.passed, false);
});

test('requires each valid signature to match its ordered, independently issued challenge', async () => {
  const transcript = await makeTranscript();
  const [a, b] = transcript.issuedChallenges;
  for (const issuedChallenges of [undefined, [a], [a, b, a], [a, a], [b, a], [a, toBase64url(randomBytes(32))], [a, b + '=']]) {
    const verdict = await verifyTranscript({ ...transcript, issuedChallenges });
    assert.equal(verdict.AC01.first.sourceVerified, true);
    assert.equal(verdict.AC01.second.sourceVerified, true);
    assert.equal(verdict.AC01.matchesIssuedChallenges, false);
    assert.equal(verdict.passed, false);
  }
});

test('rejects malformed or noncanonical encoded material while still evaluating AC02', async () => {
  const transcript = await makeTranscript();
  const original = transcript.proof;
  for (const [field, value] of [
    ['signature', original.signature + '='],
    ['challenge', ''],
    ['otherPublicKey', toBase64url(Buffer.alloc(65))],
    ['publicKey', toBase64url(Buffer.from([4, ...new Array(64).fill(0)]))],
  ]) {
    transcript.proof = { ...original, [field]: value };
    const verdict = await verifyTranscript(transcript);
    assert.equal(verdict.passed, false, field);
    assert.equal(verdict.AC02.passed, true, field);
  }
});

test('checks every field against the independent expected answer for both receipts', async () => {
  const transcript = await makeTranscript();
  for (const receipt of ['defaultReceipt', 'fileReceipt']) {
    for (const field of ['itemId', 'version', 'field', 'value', 'count']) {
      const changed = { ...transcript, [receipt]: { ...transcript[receipt], [field]: 'unexpected' } };
      const verdict = await verifyTranscript(changed);
      assert.deepEqual(verdict.AC02[receipt].mismatches, [field]);
      assert.equal(verdict.AC01.passed, true);
      assert.equal(verdict.passed, false);
    }
  }
});

async function makeMatrix() {
  const result = [];
  for (const [name, brand] of Object.entries({ chrome: 'Google Chrome', brave: 'Brave', edge: 'Microsoft Edge', firefox: 'Firefox' })) {
    const isFirefox = name === 'firefox';
    result.push({
      ...await makeTranscript(), browser: name, browserVersion: 'test',
      installMethod: isFirefox ? 'BiDi webExtension.install' : 'CDP Extensions.loadUnpacked',
      environment: isFirefox ? { page: 'moz-extension://test/index.html', userAgent: 'Firefox/160.0' }
        : { page: 'chrome-extension://test/index.html', brands: [{ brand }] },
      fileSelection: { status: 'observed' },
    });
  }
  return result;
}

const firefoxUnmeasured = { status: 'unmeasured', reason: 'input.setFiles: The command does not support browsing contexts in privileged scope' };

test('four-brand matrix explicitly reports an unobserved Firefox local file when three actual replacement receipts match', async () => {
  const rows = await makeMatrix();
  assert.equal((await verifyMatrix(rows)).AC02.fileReceiptsVerified, 4);
  Object.assign(rows[3], { fileReceipt: null, fileSelection: firefoxUnmeasured });
  const report = await verifyMatrix(rows);
  assert.equal(report.passed, true);
  assert.equal(report.AC02.fileReceiptsVerified, 3);
  assert.equal(report.browsers[3].fileReceipt.result, 'unmeasured');
  assert.equal((await verifyTranscript(rows[3])).passed, false);
  rows[3].issuedChallenges = [];
  assert.equal((await verifyMatrix(rows)).AC01.passed, false);
});

test('rejects missing, duplicate or misidentified brands in the matrix', async () => {
  const rows = await makeMatrix();
  assert.equal((await verifyMatrix(rows.slice(0, 3))).passed, false);
  assert.equal((await verifyMatrix([rows[0], rows[1], rows[2], rows[0]])).passed, false);
  rows[1].environment = rows[0].environment;
  assert.equal((await verifyMatrix(rows)).passed, false);
});

test('matrix requires all default receipts and rejects any observed mismatching external file', async () => {
  const rows = await makeMatrix();
  Object.assign(rows[3], { fileReceipt: null, fileSelection: firefoxUnmeasured, defaultReceipt: null });
  assert.equal((await verifyMatrix(rows)).AC02.passed, false);
  const badFile = await makeMatrix();
  badFile[0].fileReceipt.version += 1;
  assert.equal((await verifyMatrix(badFile)).AC02.passed, false);
});

test('matrix refuses absent local-file evidence without the exact native Firefox exception', async () => {
  const rows = await makeMatrix();
  rows[3].fileReceipt = null;
  assert.equal((await verifyMatrix(rows)).AC02.passed, false);
  rows[3].fileSelection = { status: 'unmeasured', reason: 'unknown' };
  assert.equal((await verifyMatrix(rows)).AC02.passed, false);
  for (const row of rows) Object.assign(row, { fileReceipt: null, fileSelection: firefoxUnmeasured });
  const empty = await verifyMatrix(rows);
  assert.equal(empty.AC02.fileReceiptsVerified, 0);
  assert.equal(empty.AC02.passed, false);
});
