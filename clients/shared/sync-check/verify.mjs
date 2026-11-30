import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { verifyTranscript } from '../device-proof/verification/verify.mjs';
import { asSource } from './probe.mjs';

// This rechecks the public signatures and consistency of recorded observations.
// A captured refusal or a missing positive control is still an observation.
if (!process.argv[2]) throw new Error('Pass one or more SP01-01C evidence JSON files');
for (const file of process.argv.slice(2)) {
  const data = JSON.parse(await readFile(file,'utf8'));
  assert.equal(data.story,'SP01-01C');
  const nonces = new Set(), names = new Set();
  const original = data.rounds[0];
  for (const r of data.rounds) {
    assert(!names.has(r.alias)); names.add(r.alias);
    assert.notEqual(r.source.profileAlias,r.target.profileAlias);
    assert.equal(r.source.packageId,r.target.packageId);
    assert.equal(r.source.markerId,r.target.markerId);
    assert.deepEqual(r.before,{ preference:false, bookmark:false });
    assert.deepEqual(r.sourceMarker,{ preference:true, bookmark:true });
    for (const proof of [r.sourceProof,r.targetProof]) {
      assert((await verifyTranscript(proof)).AC01.passed);
      for (const c of proof.issuedChallenges) { assert(!nonces.has(c)); nonces.add(c); }
    }
    assert.equal(await asSource(r.sourceProof.proof.publicKey,r.targetProof),r.targetAsSource);
    assert.equal(r.sourceProof.proof.publicKey,original.sourceProof.proof.publicKey);
    assert.equal(r.envelopeSha256,original.envelopeSha256);
    assert(r.sourceVault.opened && typeof r.targetVault.opened === 'boolean');
    assert.match(r.envelopeSha256,/^[0-9a-f]{64}$/);
    if (r.markerPeerChecks) assert(Object.values(r.markerPeerChecks).every(Boolean));
  }
  console.log(file + ': public proof pairs rechecked = ' + data.rounds.length);
}
