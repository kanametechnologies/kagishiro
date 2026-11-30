// Recheck the independent K02 controls offline using only public transcripts.
import { createHash, webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { verifyMatrix } from '../device-proof/verification/verify.mjs';

const browsers = ['chrome', 'firefox', 'edge', 'brave'];
const archiveHashes = {
  chromium: '35aad5afa51f203b9e21c87285c0067dde4ebdfef198af133a81e9da25eb24e5',
  firefox: '1f9d520ad3320caa537b8e7d69a1f9b8c0ab01c0a1964160d2ca972a68c7a567',
};
const directory = process.argv[2];
if (!directory || process.argv.length !== 3) {
  console.error('Usage: node verify.mjs <directory holding the eight source and control transcripts>');
  process.exit(2);
}

async function readRole(role) {
  const transcripts = await Promise.all(browsers.map(async browser => {
    const json = await readFile(path.join(directory, browser + '-' + role + '.json'), 'utf8');
    return JSON.parse(json);
  }));
  const matrix = await verifyMatrix(transcripts);
  return transcripts.map((observed, index) => ({
    observed,
    // Only the public proof and runtime identity portions of 01A apply to K02.
    identityVerified: matrix.browsers[index].runtimeBrandMatches && matrix.browsers[index].AC01.passed,
  }));
}

async function verifyWithPeersKey(observed, peer) {
  const publicKey = await webcrypto.subtle.importKey('raw', Buffer.from(peer.proof.publicKey, 'base64url'),
    { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  return Promise.all([observed.firstProof, observed.proof].map((proof, index) =>
    webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, publicKey,
      Buffer.from(proof.signature, 'base64url'), Buffer.from(observed.issuedChallenges[index], 'base64url'))));
}

function fingerprint(observed) {
  return createHash('sha256').update(Buffer.from(observed.proof.publicKey, 'base64url')).digest('hex');
}

async function checkPair(browser, sourceRole, controlRole) {
  const source = sourceRole.observed;
  const control = controlRole.observed;
  const archive = archiveHashes[browser === 'firefox' ? 'firefox' : 'chromium'];
  const sameBuild = source.browserVersion === control.browserVersion &&
    source.environment.runtimeId === control.environment.runtimeId &&
    [source, control].every(t => t.browser === browser && t.archiveSha256 === archive &&
      t.environment.manifestVersion === '0.1.0');
  const distinctChallenges = new Set([...source.issuedChallenges, ...control.issuedChallenges]).size === 4;
  const distinctKeys = source.proof.publicKey !== control.proof.publicKey;
  const sourceUsingControlKey = await verifyWithPeersKey(source, control);
  const controlUsingSourceKey = await verifyWithPeersKey(control, source);
  return {
    browser, browserVersion: source.browserVersion, sourceFingerprint: fingerprint(source),
    controlFingerprint: fingerprint(control), sameBuild, distinctChallenges, distinctKeys,
    sourceOwnKeyBothVerified: sourceRole.identityVerified, controlOwnKeyBothVerified: controlRole.identityVerified,
    sourceUsingControlKey, controlUsingSourceKey,
    independentControlPassed: sameBuild && distinctChallenges && distinctKeys && sourceRole.identityVerified &&
      controlRole.identityVerified && [...sourceUsingControlKey, ...controlUsingSourceKey].every(value => !value),
  };
}

const [sources, controls] = await Promise.all([readRole('source'), readRole('control')]);
const pairs = await Promise.all(browsers.map((browser, index) => checkPair(browser, sources[index], controls[index])));
const distinctChallenges = new Set([...sources, ...controls].flatMap(role => role.observed.issuedChallenges)).size;
const independentControlsPassed = distinctChallenges === 16 && pairs.every(pair => pair.independentControlPassed);
console.log(JSON.stringify({ story: 'SP01-01B', measurement: 'independently-created-profile-controls',
  distinctChallenges, independentControlsPassed, pairs }, null, 2));
process.exitCode = independentControlsPassed ? 0 : 1;
