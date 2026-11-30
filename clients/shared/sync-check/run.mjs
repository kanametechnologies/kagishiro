import { execFileSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, open, readFile, readdir, realpath, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as pause } from 'node:timers/promises';
import { parseArgs } from 'node:util';
import { fileURLToPath } from 'node:url';
import { launch, wait } from './browser.mjs';
import { asSource, invoke, proofs, vault } from './probe.mjs';
import { braveSync } from './brave.mjs';

const { values: args } = parseArgs({ options: Object.fromEntries(['browser','binary','packages','output'].map(key => [key,{ type:'string' }])) });
if (!['brave','chrome','edge','firefox'].includes(args.browser) || !args.binary || !args.packages || !args.output)
  throw new Error('Use --browser --binary --packages --output');
const { browser: name } = args;
const packages = path.resolve(args.packages);
execFileSync('python', [fileURLToPath(new URL('../device-proof/build.py', import.meta.url)), '--check','--output',packages]);
await mkdir(path.dirname(path.resolve(args.output)), { recursive: true });
const output = await open(args.output, 'wx');
const root = await mkdtemp(path.join(await realpath(os.tmpdir()), 'kagishiro-sp01-sync-'));
const archive = path.join(packages, name + '.zip');
const expected = name === 'firefox' ? 'firefox' : 'chromium';
const pinned = await readFile(new URL('../../../docs/reports/sp01-01a/packages/' + expected + '-0.1.0.zip', import.meta.url));
const hash = data => createHash('sha256').update(data).digest('hex');
const report = { story: 'SP01-01C', candidate: 'D05 A', browser: name, observedAt: new Date().toISOString(),
  os: [os.platform(), os.release(), os.arch()].join(' '), packageSha256: hash(await readFile(archive)), rounds: [] };
if (hash(pinned) !== report.packageSha256) throw new Error('Mismatch against accepted SP01-01A archive');
const cleanups = [];
const observer = path.join(root, 'observer');
const observerArchive = path.join(root, 'observer.zip');
function createMarker() { return 'k03-' + randomUUID(); }

async function installPeer(role, existingProfile) {
  const profile = existingProfile ?? await mkdtemp(path.join(root, role + '-'));
  if (!existingProfile && (await readdir(profile)).length) throw new Error('Expected empty lab profile');
  const browser = await launch(name, args.binary, profile, cleanups);
  const proof = await browser.install(path.join(packages, name), archive, 'index.html');
  const marker = await browser.install(observer, observerArchive, 'marker.html');
  const runtime = await wait(() => proof.evaluate('document.querySelector("#prove") && (globalThis.browser ?? chrome).runtime.id'), 'fixed package ready');
  const markerRuntime = await wait(() => marker.evaluate('document.title === "K03 markers" && (globalThis.browser ?? chrome).runtime.id'), 'marker helper ready');
  if (runtime !== proof.id || markerRuntime !== marker.id) throw new Error('Unexpected fixed/observer runtime ID: ' +
    JSON.stringify([runtime, proof.id, markerRuntime, marker.id]));
  const brand = await proof.evaluate('({brands: navigator.userAgentData?.brands || [], ua: navigator.userAgent, brave: Boolean(navigator.brave)})');
  const expectedBrand = { chrome: 'Google Chrome', edge: 'Microsoft Edge', brave: 'Brave' }[name];
  if (name === 'firefox' ? !brand.ua.includes('Firefox/') : !brand.brands.some(x => x.brand === expectedBrand)) throw new Error('Unexpected browser brand');
  const profileAlias = path.basename(profile);
  const localSlot = 'k03-profile-only';
  if (!existingProfile) {
    if (await marker.evaluate('(async()=>Boolean((await (globalThis.browser??chrome).storage.local.get(' + JSON.stringify(localSlot) + '))[' + JSON.stringify(localSlot) + ']))()'))
      throw new Error('An existing local peer marker was found in a purportedly fresh profile');
    await marker.evaluate('(globalThis.browser??chrome).storage.local.set(' + JSON.stringify({ [localSlot]: profileAlias }) + ')');
  }
  async function endpointCheck() {
    const slot = await marker.evaluate('(globalThis.browser??chrome).storage.local.get(' + JSON.stringify(localSlot) + ')');
    if (slot[localSlot] !== profileAlias) throw new Error('Unexpected peer for marker check');
    return true;
  }
  await endpointCheck();
  let pathConfirmed = null;
  if (name !== 'firefox') {
    const version = await browser.page(name + '://version');
    const actual = await wait(() => version('document.getElementById("profile_path")?.textContent?.trim()'), 'runtime user data path');
    pathConfirmed = path.dirname(path.resolve(actual)).toLowerCase() === path.resolve(profile).toLowerCase();
    if (!pathConfirmed) throw new Error('Browser did not report its assigned disposable profile');
  }
  return { browser, profile, check: endpointCheck, proof: proof.evaluate, marker: marker.evaluate, meta: {
    role, profileAlias: path.basename(profile), emptyAtLaunch: !existingProfile, version: browser.version,
    processId: browser.pid, profilePathConfirmed: pathConfirmed, syncDisabledByCommand: name === 'edge',
    packageId: proof.id, markerId: marker.id, brand, installation: 'local manual test installation',
  } };
}

async function observeMarker(alias, write) {
  const api = globalThis.browser ?? chrome;
  const url = 'https://example.invalid/' + alias;
  if (write) {
    await api.storage.sync.set({ [alias]: 'compact' });
    await api.bookmarks.create({ title: alias, url });
  }
  return { preference: (await api.storage.sync.get(alias))[alias] === 'compact',
    bookmark: (await api.bookmarks.search({ url })).some(item => item.title === alias) };
}

let registered, envelope;
const vaultToken = createMarker();
async function readOffState(peer) {
  const url = name === 'firefox' ? 'about:preferences#sync' : name + '://sync-internals';
  const inspect = await peer.browser.page(url);
  let result;
  function read(name) {
    const visible = el => el && el.getClientRects().length > 0;
    if (name === 'firefox') {
      const selectors = ['#fxaLoginUnverified', '#fxaSignedOut', '#fxaSignedOutSection', '#noFxaAccount', '#noFxaAccount button'];
      const visibleSignedOutControls = selectors.filter(selector => visible(document.querySelector(selector)));
      return { visibleSignedOutControls, confirmed: visibleSignedOutControls.some(id => !id.includes('Unverified')) };
    }
    const roots = [document];
    for (const root of roots) for (const el of root.querySelectorAll('*')) if (el.shadowRoot) roots.push(el.shadowRoot);
    const fields = [];
    for (const root of roots) for (const row of root.querySelectorAll('tr')) {
      const cells = [...row.querySelectorAll('td,th')].map(e => e.textContent.trim());
      if (cells.length === 2 && /^(Transport State|Disable Reasons)$/i.test(cells[0]) &&
          /^(Disabled|Not signed in|NotSignedIn|SyncDisabledByUser|User choice)$/i.test(cells[1])) fields.push(cells);
    }
    return { fields, confirmed: fields.length > 0 };
  }
  for (let i = 0; i < 4; i++) {
    await pause(350);
    result = await inspect(invoke(read, name));
    if (result.confirmed) break;
  }
  peer.meta.syncSettings = { phase: 'initial-off-before-pairing', page: url, ...result };
}
async function braveStatus(peer) {
  const page = await peer.browser.page('brave://sync-internals');
  function status() {
    const result = {};
    for (const row of document.querySelectorAll('tr')) {
      const cells = [...row.querySelectorAll('td,th')].map(cell => cell.textContent.trim());
      if (cells[0] === 'Transport State' && /^(active|disabled|initializing|configuring|pending desired configuration|starting|paused|deferred)$/i.test(cells[1]))
        result.transport = cells[1];
      if (cells[0] === 'Last Synced') result.lastSynced = /never|n\/a/i.test(cells[1]) ? 'no successful time reported' : 'time or other status shown';
      if (['Bookmarks','Extensions','Extension Settings'].includes(cells[0])) {
        result[cells[0]] = cells.find(value => /^(running|active|disabled|error|not running|waiting)$/i.test(value)) ?? 'row present';
      }
    }
    return result;
  }
  await pause(500);
  return page(invoke(status));
}
async function testRound(phase, source, target, waitMs, notes, restart = false) {
  const alias = createMarker();
  const before = await target.marker(invoke(observeMarker, alias, false));
  if (before.preference || before.bookmark) throw new Error('New alias exists before source write');
  if (restart) await target.browser.stop();
  const sourceMarker = await source.marker(invoke(observeMarker, alias, true));
  if (!sourceMarker.preference || !sourceMarker.bookmark) throw new Error('Source control write failed');
  const start = Date.now();
  if (restart) Object.assign(target, await installPeer('target-chain', target.profile));
  let targetMarker;
  do {
    await pause(500);
    targetMarker = await target.marker(invoke(observeMarker, alias, false));
  } while ((!targetMarker.preference || !targetMarker.bookmark) && Date.now() - start < waitMs);
  const elapsedMs = Date.now() - start;
  const markerPeerChecks = { distinctProcesses: source.browser.pid !== target.browser.pid,
    sourceLocalSlot: await source.check(), targetLocalSlot: await target.check() };
  if (!markerPeerChecks.distinctProcesses) throw new Error('Peers shared a browser process');
  const sourceProof = await proofs(source.proof);
  registered ??= sourceProof.proof.publicKey;
  if (registered !== sourceProof.proof.publicKey) throw new Error('Source device fingerprint changed');
  envelope ??= await source.proof(invoke(vault, null, vaultToken));
  const sourceVault = await source.proof(invoke(vault, envelope, vaultToken));
  if (!sourceVault.opened) throw new Error('Original fixture could not be opened by source');
  const targetProof = await proofs(target.proof);
  const targetVault = await target.proof(invoke(vault, envelope, vaultToken));
  const targetAsSource = await asSource(registered, targetProof);
  const transport = name === 'brave' ? await Promise.all([braveStatus(source),braveStatus(target)]) : undefined;
  report.rounds.push({ phase, notes, started: new Date(start).toISOString(), elapsedMs,
    source: structuredClone(source.meta), target: structuredClone(target.meta), transport, alias, before, sourceMarker, targetMarker,
    sourceProof, targetProof, targetAsSource, markerPeerChecks, envelopeSha256: hash(JSON.stringify(envelope)), sourceVault, targetVault });
  return targetMarker;
}

try {
  await mkdir(observer);
  const manifest = { manifest_version: 3, name: 'K03 synthetic preference observer', version: '1.0',
    permissions: ['storage', 'bookmarks'], options_ui: { page: 'marker.html', open_in_tab: true } };
  if (name === 'firefox') {
    manifest.browser_specific_settings = { gecko: { id: 'k03-marker@kagishiro.invalid' } };
    manifest.background = { scripts: ['install.js'] };
  }
  await writeFile(path.join(observer, 'manifest.json'), JSON.stringify(manifest));
  await writeFile(path.join(observer, 'marker.html'), '<!doctype html><title>K03 markers</title>');
  await writeFile(path.join(observer, 'install.js'), 'browser.runtime.onInstalled.addListener(() => browser.runtime.openOptionsPage());');
  execFileSync('python', ['-m', 'zipfile', '-c', observerArchive, 'manifest.json','marker.html','install.js'], { cwd: observer });
  const source = await installPeer('source');
  const target = await installPeer('target-off');
  await Promise.all([readOffState(source), readOffState(target)]);
  await testRound('off', source, target, 3000, 'New distinct unsigned profiles. No account sign-in or Brave chain configured.');
  if (name === 'brave') {
    const joined = await installPeer('target-chain');
    report.sync = await braveSync(source, joined, (phase, notes, restart) =>
      testRound(phase, source, joined, phase === 'type-disabled' ? 3500 : 30000, notes, restart));
  } else report.sync = { enabled: 'not run', reconnect: 'not run', reason: 'No dedicated vendor sync account supplied' };
} catch (error) {
  report.executionError = error.message;
  process.exitCode = 1;
} finally {
  for (const cleanup of cleanups.reverse()) await cleanup();
  const actual = await realpath(root);
  if (path.dirname(actual) !== await realpath(os.tmpdir()) || !path.basename(actual).startsWith('kagishiro-sp01-sync-')) throw new Error('Invalid temporary root');
  await rm(actual, { recursive: true, force: true, maxRetries: 8, retryDelay: 250 });
  await output.writeFile(JSON.stringify(report, null, 2) + '\n');
  await output.close();
  console.log(JSON.stringify({ browser: name, phases: report.rounds.map(row => row.phase), sync: report.sync, error: report.executionError }));
}
