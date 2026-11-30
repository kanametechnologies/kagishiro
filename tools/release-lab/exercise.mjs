import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { platform, release } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fingerprint, signPayload } from './release.mjs';

const [output] = process.argv.slice(2);
if (!output || process.argv.length !== 3) throw new Error('Usage: node exercise.mjs <new-output-directory>');
const root = resolve(output);
mkdirSync(root);  // Three clean working directories will be created under this new root.
const version = 'sp01-04.test.1';
const cli = fileURLToPath(new URL('./cli.mjs', import.meta.url));
const trust = join(root, 'owner-trust');
mkdirSync(trust);
const approved = generateKeyPairSync('ed25519');
const other = generateKeyPairSync('ed25519');
const pin = fingerprint(approved.publicKey);
const pem = join(trust, 'approved.pem');
// Owner provisions the verifier before preparing or receiving any release.
writeFileSync(pem, approved.publicKey.export({ format: 'pem', type: 'spki' }));
writeFileSync(join(trust, 'approved.sha256'), pin + '\n');
const makeDir = name => { const dir = join(root, name); mkdirSync(dir); return dir; };
const original = makeDir('original');
const payload = join(original, 'payload');
mkdirSync(payload);
const probe = "import { appendFileSync } from 'node:fs';\nappendFileSync(process.argv[2], 'started\\n');\n";
writeFileSync(join(payload, 'probe.mjs'), probe);
writeFileSync(join(payload, 'config.json'), '{"snapshot":"S1"}\n');
const signed = join(original, 'metadata');
const manifest = signPayload(approved.privateKey, version, payload, signed);
const changed = makeDir('changed');
const changedPayload = join(changed, 'payload');
cpSync(payload, changedPayload, { recursive: true });
writeFileSync(join(changedPayload, 'config.json'), '{"snapshot":"L"}\n');
const foreign = makeDir('foreign');
const foreignMetadata = join(foreign, 'metadata');
signPayload(other.privateKey, version, payload, foreignMetadata);
const foreignPub = join(foreign, 'unapproved.pem');
writeFileSync(foreignPub, other.publicKey.export({ format: 'pem', type: 'spki' }));

function verification(approvedPin, publicPath, files, metadata, cwd) {
  const run = spawnSync(process.execPath, [cli, 'verify', approvedPin, publicPath, version, files, metadata],
    { cwd, encoding: 'utf8', shell: false });
  if (run.error) throw run.error;
  const result = JSON.parse(run.status === 0 ? run.stdout : run.stderr);
  return { exit: run.status, ...result };
}

function testCase(name, files, metadata, expectedCode, expectedCount) {
  const cwd = makeDir('run-' + name);
  const verdict = verification(pin, pem, files, metadata, cwd);
  const marker = join(cwd, 'starts.txt');
  if (verdict.accepted) {
    // This study executes only the known synthetic probe produced above after acceptance.
    const run = spawnSync(process.execPath, [join(files, 'probe.mjs'), marker], { cwd, encoding: 'utf8', shell: false });
    if (run.error) throw run.error;
    assert.equal(run.status, 0, run.stderr);
  }
  const actualCount = existsSync(marker) ? readFileSync(marker, 'utf8').trim().split('\n').length : 0;
  assert.equal(verdict.exit, expectedCode ? 1 : 0);
  assert.equal(verdict.code, expectedCode);
  assert.equal(verdict.accepted, expectedCount === 1);
  assert.equal(actualCount, expectedCount);
  return { name, expectedCode: expectedCode || 'ACCEPT', expectedStarts: expectedCount, actualStarts: actualCount, verdict };
}

const foreignControl = verification(fingerprint(other.publicKey), foreignPub, payload, foreignMetadata, foreign);
assert.equal(foreignControl.accepted, true, 'The second signer must supply a genuine signature');
const cases = [
  testCase('original', payload, signed, undefined, 1),
  testCase('changed-content', changedPayload, signed, 'DIGEST_MISMATCH', 0),
  testCase('unapproved-signer', payload, foreignMetadata, 'UNAPPROVED_SIGNER', 0),
];
const report = {
  story: 'SP01-04', toolVersion: '1', recordedAt: new Date().toISOString(),
  environment: { node: process.version, os: platform(), release: release(), arch: process.arch },
  project: manifest.project, purpose: manifest.purpose, version, approvedSigner: pin,
  foreignSigner: fingerprint(other.publicKey), foreignSignatureValidUnderOwnKey: foreignControl.accepted,
  results: { AC01: 'PASS', AC02: 'PASS' }, cases,
};
writeFileSync(join(root, 'acceptance.json'), JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(report, null, 2));
