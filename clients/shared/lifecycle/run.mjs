// Windows + Node 22+. The OS process and background observations are separate from the lock gate.
import { randomBytes, createHash } from 'node:crypto';
import { readFile, writeFile, mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { setTimeout as sleep } from 'node:timers/promises';
import { open, until, now } from './browser.mjs';
import { verifyTranscript } from '../device-proof/verification/verify.mjs';

const names = ['browser', 'binary', 'build', 'output'];
const {values: args} = parseArgs({options: Object.fromEntries(names.map(name => [name, {type: 'string'}]))});
if (names.some(name => !args[name]) || !['chrome','edge','brave','firefox'].includes(args.browser)) {
  throw new Error('Usage: node run.mjs --browser chrome|edge|brave|firefox --binary PATH --build DIR --output NEW_JSON');
}
for (const name of ['binary','build','output']) args[name] = path.resolve(args[name]);
const hash = data => createHash('sha256').update(data).digest('hex');
const kind = args.browser === 'firefox' ? 'firefox' : 'chromium';
const report = { story: 'SP01-01D', browser: args.browser, started: now(), os: [os.platform(),os.release(),os.arch()],
  candidate: '0.1.1', archiveSha256: hash(await readFile(path.join(args.build, kind + '.zip'))),
  policySha256: hash(await readFile(new URL('../../../docs/reports/sp01-01d/policy.md', import.meta.url), 'utf8').then(s => s.replaceAll('\r\n','\n'))),
  events: [], results: {} };
const root = path.resolve(os.tmpdir());
const profile = await mkdtemp(path.join(root, 'kagishiro-sp01-01d-'));
const record = (action, details) => { const entry = {at: now(), action, ...details}; report.events.push(entry); return entry; };
let browser;
const get = name => 'document.getElementById(' + JSON.stringify(name) + ')';
const evaluate = expression => browser.evaluate(expression);
async function readJson(name) {
  return until(async () => {
    const text = await evaluate(get(name) + '.textContent');
    return text && JSON.parse(text);
  }, name + ' result');
}
async function click(button, output) {
  // Clear the previous display so an earlier lock/receipt cannot masquerade as the reply to this click.
  await evaluate('(() => {' + get(output) + '.textContent=""; ' + get(button) + '.click(); return true;})()');
  return readJson(output);
}
async function snapshot() { return click('inspect','snapshot'); }
async function gate(action) {
  if (action === 'unlock') await evaluate(get('phrase') + '.value="sample-unlock"');
  const reply = await click(action,'gate');
  record(action, {reply});
  if (reply.error || reply.action !== action || !reply.instance || reply.allowed !== (action === 'unlock')) {
    throw new Error('Invalid ' + action + ' control');
  }
  return reply;
}
async function deliver(label) {
  const before = await snapshot();
  const requestedAt = now();
  const reply = await click('deliver','receipt');
  const gateReply = await readJson('gate');
  const after = await snapshot();
  return record(label, {requestedAt, gate: gateReply, before, reply, after, delta: after.count - before.count});
}
const sameReceipt = receipt => receipt?.itemId === 'demo-01' && receipt.version === 1 && receipt.field === 'label' && receipt.value === 'sample-one';
const sameReceiver = event => event.before.receiverId === event.after.receiverId;
const positive = e => sameReceiver(e) && e.gate.action === 'permit' && e.gate.allowed && e.delta === 1 &&
  sameReceipt(e.reply) && e.reply.count === e.after.count && sameReceipt(e.after.lastReceipt);
const denied = e => sameReceiver(e) && e.gate.action === 'permit' && e.gate.allowed === false && !e.gate.error &&
  e.reply.denied && !Object.hasOwn(e.reply, 'value') && e.delta === 0 &&
  JSON.stringify(e.before.lastReceipt) === JSON.stringify(e.after.lastReceipt);
async function launch(round) {
  browser = await open(args, profile);
  await until(() => evaluate('Boolean(document.getElementById("inspect")?.onclick)'), 'candidate UI');
  const environment = await evaluate(`({page: location.href, id: (globalThis.browser ?? chrome).runtime.id,
    version: (globalThis.browser ?? chrome).runtime.getManifest().version, ua: navigator.userAgent, brands: navigator.userAgentData?.brands ?? []})`);
  if (environment.page !== browser.origin + '/index.html' || environment.id !== browser.id || environment.version !== report.candidate) throw new Error('Candidate origin/ID/version mismatch');
  const brand = {chrome:'Google Chrome',edge:'Microsoft Edge',brave:'Brave'}[args.browser];
  if (brand ? !environment.brands.some(x => x.brand === brand) : !/Firefox\/\d+/.test(environment.ua)) throw new Error('Browser identity mismatch');
  return record(round, {pid: browser.pid, version: browser.version, install: browser.install, context: browser.targetId, environment});
}
async function proofPair() {
  const challenges = [randomBytes(32).toString('base64url'), randomBytes(32).toString('base64url')];
  const proofs = [];
  for (const challenge of challenges) {
    await evaluate(get('challenge') + '.value=' + JSON.stringify(challenge));
    proofs.push(await click('prove','proof'));
  }
  const {AC01} = await verifyTranscript({issuedChallenges: challenges, firstProof: proofs[0], proof: proofs[1]});
  if (!AC01.passed) throw new Error('01A independent proof verification failed');
  return record('device-proof', {challenges, proofs, independentVerifier: AC01});
}

try {
  const start = await launch('first-launch');
  const original = await proofPair();
  const unlocked = await gate('unlock');
  const first = await deliver('manual-before');
  const locked = await gate('lock');
  const blocked = await deliver('manual-after-lock');
  const unlockedAgain = await gate('unlock');
  const retry = await deliver('manual-after-unlock');
  const manualPassed = positive(first) && denied(blocked) && positive(retry) && first.before.count === 0 &&
    [locked, unlockedAgain, first.gate, blocked.gate, retry.gate].every(x => x.instance === unlocked.instance) &&
    [blocked, retry].every(e => e.before.receiverId === first.before.receiverId) && blocked.before.count === 1 && retry.before.count === 1;
  report.results.manual = manualPassed ? 'pass' : 'fail';
  // No debugger is attached to the background target. Query only the browser / the options-page view list.
  const before = await browser.backgrounds();
  const observed = record('background-visible-before-idle', {targets: before});
  let missing = false;
  let samples = 0;
  let lastSeenAt = observed.at;
  if (before.length === 1) {
    for (let n = 0; n < 95; n++) {
      await sleep(1000);
      const targets = await browser.backgrounds();
      samples++;
      if (!targets.length) { missing = true; break; }
      if (targets.length !== 1 || targets[0].id !== before[0].id) break;
      lastSeenAt = now();
    }
  }
  record('background-idle-observation', {missing, samples, lastSeenAt, targets: await browser.backgrounds()});
  const awake = await deliver('background-first-operation');
  const after = await browser.backgrounds();
  record('background-after-first-operation', {targets: after});
  const freshGate = await gate('unlock');
  const recovery = await deliver('background-after-unlock');
  const backgroundProved = missing && after.length === 1 && after[0].id !== before[0].id && awake.gate.instance !== retry.gate.instance;
  const backgroundPassed = denied(awake) && positive(recovery) && retry.after.receiverId === awake.before.receiverId &&
    awake.after.receiverId === recovery.before.receiverId && awake.before.count === retry.after.count &&
    recovery.before.count === awake.after.count && freshGate.instance === awake.gate.instance;
  report.results.background = !backgroundProved ? 'insufficient' : backgroundPassed ? 'pass' : 'fail';
  const beforeExit = await deliver('restart-before-exit');
  const shutdown = await browser.close(true);
  browser = null;
  record('full-exit', shutdown);
  const reopened = await launch('reopened');
  const afterExit = await deliver('restart-first-operation');
  const afterUnlock = await gate('unlock');
  const restarted = await deliver('restart-after-unlock');
  const restored = await proofPair();
  const sameDevice = original.proofs[0].publicKey === restored.proofs[0].publicKey;
  const sameOrigin = start.environment.page === reopened.environment.page;
  record('retained-profile', {sameDevice, sameOrigin, sameProfileArgument: true});
  const exitProved = shutdown.before.some(x => x.pid === start.pid) && !shutdown.stillAlive.length &&
    shutdown.exit.code === 0 && !shutdown.forcedByRunner && start.pid !== reopened.pid;
  const restartPassed = positive(beforeExit) && denied(afterExit) && positive(restarted) && afterExit.before.count === 0 &&
    beforeExit.gate.instance !== afterExit.gate.instance && afterUnlock.instance === afterExit.gate.instance &&
    beforeExit.after.receiverId !== afterExit.before.receiverId && afterExit.after.receiverId === restarted.before.receiverId &&
    restarted.before.count === afterExit.after.count;
  report.results.restart = !exitProved || !sameOrigin || !sameDevice ? 'insufficient' : restartPassed ? 'pass' : 'fail';
  report.results.AC01 = report.results.manual;
  report.results.AC02 = [report.results.background, report.results.restart].includes('fail') ? 'fail' :
    [report.results.background, report.results.restart].every(x => x === 'pass') ? 'pass' : 'insufficient';
} catch (error) {
  report.error = error.message;
  console.error(error.message);
  process.exitCode = 1;
} finally {
  if (browser) await browser.close().catch(() => {});
  if (path.dirname(profile) !== root || !path.basename(profile).startsWith('kagishiro-sp01-01d-')) throw new Error('Unexpected temporary profile path');
  await rm(profile, {recursive: true, force: true, maxRetries: 8, retryDelay: 250});
  report.finished = now();
  await writeFile(args.output, JSON.stringify(report, null, 2) + '\n', {flag:'wx'});
  console.log(args.browser, JSON.stringify(report.results));
  if (Object.values(report.results).includes('fail')) process.exitCode = 1;
}
