// Verify continuity only within one disposable source, before and after a normal browser exit.
import { createHash, randomUUID } from 'node:crypto';
import { copyFile, cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { open, until } from '../lifecycle/browser.mjs';
import { asSource, invoke, proofs, vault } from '../sync-check/probe.mjs';

const [browserName, binary, packages, output] = process.argv.slice(2);
if (!['chrome', 'firefox', 'edge', 'brave'].includes(browserName) || !binary || !packages || !output) {
  throw new Error('Usage: node reopen.mjs <browser> <binary> <verified-01A-package-directory> <new-output.json>');
}
const isFirefox = browserName === 'firefox';
const hash = data => createHash('sha256').update(data).digest('hex');
const archive = path.join(packages, browserName + '.zip');
const archiveSha256 = hash(await readFile(archive));
if (archiveSha256 !== (isFirefox ? '1f9d520ad3320caa537b8e7d69a1f9b8c0ab01c0a1964160d2ca972a68c7a567'
  : '35aad5afa51f203b9e21c87285c0067dde4ebdfef198af133a81e9da25eb24e5')) {
  throw new Error('Expected the accepted 0.1.0 test package');
}

// The Firefox transport serializes returned values synchronously. Observe the
// public test result after its crypto promise resolves in either browser family.
async function localEnvelope(evaluate, envelope, marker) {
  const expression = invoke(vault, envelope, marker);
  await evaluate('(() => { delete document.documentElement.dataset.envelopeResult; ' + expression +
    '.then(r => { document.documentElement.dataset.envelopeResult = JSON.stringify(r); },' +
    'e => { document.documentElement.dataset.envelopeResult = JSON.stringify({error:e.name}); }); })()');
  const result = await until(() => evaluate('document.documentElement.dataset.envelopeResult'), 'local envelope result');
  const observed = JSON.parse(result);
  if (observed.error) throw new Error('Envelope observer: ' + observed.error);
  return observed;
}

const root = await mkdtemp(path.join(os.tmpdir(), 'kagishiro-source-reopen-'));
const profile = path.join(root, 'only-source-profile');
const build = path.join(root, 'public-package');
let active;
try {
  await mkdir(profile);
  await mkdir(build);
  if (isFirefox) await copyFile(archive, path.join(build, 'firefox.zip'));
  else await cp(path.join(packages, browserName), path.join(build, 'chromium'), { recursive: true });
  const args = { browser: browserName, binary, build };
  const marker = 'synthetic-source-' + randomUUID();
  let envelope;
  const visits = [];
  for (const phase of ['first-open', 'same-source-reopen']) {
    active = await open(args, profile);
    const evaluate = active.evaluate;
    await until(() => evaluate('Boolean(document.querySelector("#prove") && !document.querySelector("#prove").disabled)'),
      'accepted proof UI');
    const runtime = await evaluate('({ id: (globalThis.browser ?? chrome).runtime.id, ' +
      'version: (globalThis.browser ?? chrome).runtime.getManifest().version, origin: location.origin,' +
      'brands: navigator.userAgentData?.brands || [], userAgent: navigator.userAgent })');
    const brand = { chrome: 'Google Chrome', edge: 'Microsoft Edge', brave: 'Brave' }[browserName];
    if (runtime.version !== '0.1.0' || runtime.id !== active.id || runtime.origin !== active.origin ||
      !(isFirefox ? /Firefox\/\d+/.test(runtime.userAgent) : runtime.brands.some(entry => entry.brand === brand))) {
      throw new Error('Unexpected running browser or extension');
    }
    const device = await proofs(evaluate);
    if (phase === 'first-open') envelope = await localEnvelope(evaluate, null, marker);
    const decryption = await localEnvelope(evaluate, envelope, marker);
    const visit = { phase, at: new Date().toISOString(), browserVersion: active.version, runtime, install: active.install,
      pid: active.pid, device, envelopeSha256: hash(JSON.stringify(envelope)), decryption };
    visit.shutdown = await active.close();
    active = null;
    visits.push(visit);
  }
  const [before, after] = visits;
  const originalKeyAcceptsNewProof = await asSource(before.device.proof.publicKey, after.device);
  const distinctChallenges = new Set(visits.flatMap(visit => visit.device.issuedChallenges)).size;
  const normalExitAndRestart = before.pid !== after.pid && visits.every(visit =>
    !visit.shutdown.forcedByRunner && visit.shutdown.exit.code === 0 && visit.shutdown.exit.signal === null);
  const sameRuntimeId = before.runtime.id === after.runtime.id;
  const samePublicKey = before.device.proof.publicKey === after.device.proof.publicKey;
  const sameEnvelopeOpened = before.decryption.opened && after.decryption.opened &&
    before.envelopeSha256 === after.envelopeSha256;
  const positiveControlPassed = normalExitAndRestart && sameRuntimeId && samePublicKey &&
    distinctChallenges === 4 && originalKeyAcceptsNewProof && sameEnvelopeOpened;
  await writeFile(output, JSON.stringify({ browser: browserName, archiveSha256, visits, normalExitAndRestart,
    sameRuntimeId, distinctChallenges, samePublicKey, originalKeyAcceptsNewProof, sameEnvelopeOpened,
    positiveControlPassed }, null, 2) + '\n', { flag: 'wx' });
  console.log(browserName, 'original key accepts new proof:', originalKeyAcceptsNewProof, 'same envelope opened:', sameEnvelopeOpened);
  process.exitCode = positiveControlPassed ? 0 : 1;
} finally {
  if (active) await active.close();
  if (path.dirname(root) === path.resolve(os.tmpdir()) && path.basename(root).startsWith('kagishiro-source-reopen-')) {
    await rm(root, { recursive: true, force: true, maxRetries: 6, retryDelay: 250 });
  }
}
