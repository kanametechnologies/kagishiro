// Recompute verdicts from recorder timestamps, independent receiver observations and the 01A verifier.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { verifyTranscript } from '../device-proof/verification/verify.mjs';

const [evidence, build] = process.argv.slice(2);
if (!evidence || !build) throw new Error('Usage: node verify.mjs EVIDENCE_DIR_OR_JSON PACKAGE_DIR');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const policy = await readFile(new URL('../../../docs/reports/sp01-01d/policy.md', import.meta.url),'utf8');

const browsers = ['chrome','firefox','edge','brave'];
const inputs = path.extname(evidence) === '.json' ? [{source:evidence}] :
  browsers.map(name => ({name, source:path.join(evidence, name + '.json')}));
for (const input of inputs) {
  const file = await readFile(input.source);
  const run = JSON.parse(file);
  const name = input.name ?? run.browser;
  assert.ok(browsers.includes(name));
  assert.equal(run.browser, name);
  assert.equal(run.candidate, '0.1.1');
  assert.equal(run.error, undefined);
  assert.equal(run.policySha256, digest(policy.replaceAll('\r\n','\n')));
  assert.equal(run.archiveSha256, digest(await readFile(path.join(build, (name === 'firefox' ? 'firefox' : 'chromium') + '.zip'))));
  const e = run.events;
  const at = (action, index = 0) => {
    const entry = e.filter(x => x.action === action)[index];
    assert.ok(entry, 'Missing ' + action);
    return entry;
  };
  assert.ok(e.every((x,i) => Number.isFinite(Date.parse(x.at)) && (i === 0 || e[i-1].at <= x.at)));
  for (const [index, label] of ['first-launch','reopened'].entries()) {
    const launch = at(label);
    const proof = at('device-proof',index);
    assert.equal(launch.environment.version, run.candidate);
    const brand = {chrome:'Google Chrome',edge:'Microsoft Edge',brave:'Brave'}[name];
    if (brand) assert.ok(launch.environment.brands.some(x => x.brand === brand));
    else assert.match(launch.environment.ua, /Firefox\/\d+/);
    const {AC01} = await verifyTranscript({issuedChallenges: proof.challenges, firstProof: proof.proofs[0], proof: proof.proofs[1]});
    assert.equal(AC01.passed, true);
  }
  const sample = {itemId:'demo-01',version:1,field:'label',value:'sample-one'};
  function checkStep(step, delta) {
    const previous = step.before;
    const current = step.after;
    const change = current.count - previous.count;
    if (step.gate?.action !== 'permit' || step.gate.error || !step.gate.instance || previous.receiverId !== current.receiverId ||
      change !== step.delta || change !== delta) return false;
    if (delta === 0) return step.gate.allowed === false && step.reply.denied === true && !Object.hasOwn(step.reply,'value') &&
      JSON.stringify(previous.lastReceipt) === JSON.stringify(current.lastReceipt);
    return step.gate.allowed && Object.entries({...sample, count:current.count}).every(([key,value]) =>
      current.lastReceipt?.[key] === value && step.reply[key] === value);
  }
  const manual = ['manual-before','manual-after-lock','manual-after-unlock'].map(x => at(x));
  const [first, blocked, retry] = manual;
  const same = (a,b) => a.after.receiverId === b.before.receiverId && a.after.count === b.before.count;
  const u = at('unlock').reply, l = at('lock').reply, u2 = at('unlock',1).reply;
  const goodManual = first.before.count === 0 && checkStep(first,1) && checkStep(blocked,0) && checkStep(retry,1) &&
    same(first,blocked) && same(blocked,retry) && u.allowed && !l.allowed && u2.allowed &&
    [u2,l,...manual.map(step => step.gate)].every(x => x.instance === u.instance);
  const old = at('background-visible-before-idle').targets, idle = at('background-idle-observation'), next = at('background-after-first-operation').targets;
  const awake = at('background-first-operation'), warm = at('background-after-unlock');
  const witnessed = old.length === 1 && idle.samples > 0 && idle.missing && idle.targets.length === 0 &&
    next.length === 1 && next[0].id !== old[0].id && awake.gate.instance !== retry.gate.instance;
  const goodBackground = same(retry,awake) && same(awake,warm) && checkStep(awake,0) && checkStep(warm,1) &&
    at('unlock',2).reply.instance === awake.gate.instance;
  const exit = at('full-exit'), pre = at('restart-before-exit'), cold = at('restart-first-operation'), hot = at('restart-after-unlock');
  const start = at('first-launch'), reopened = at('reopened');
  const exitProved = start.pid !== reopened.pid && exit.before.some(x => x.pid === start.pid) && exit.exit.pid === start.pid &&
    exit.exit.code === 0 && !exit.forcedByRunner && exit.stillAlive.length === 0 && exit.checkedAt <= reopened.at;
  const sameProfile = at('device-proof').proofs[0].publicKey === at('device-proof',1).proofs[0].publicKey &&
    start.environment.page === reopened.environment.page;
  const goodRestart = checkStep(pre,1) && checkStep(cold,0) && checkStep(hot,1) && same(cold,hot) &&
    pre.after.receiverId !== cold.before.receiverId && cold.before.count === 0 &&
    pre.gate.instance !== cold.gate.instance && at('unlock',3).reply.instance === cold.gate.instance;
  const manualResult = goodManual ? 'pass' : 'fail';
  const bgResult = !witnessed ? 'insufficient' : goodBackground ? 'pass' : 'fail';
  const restartResult = !exitProved || !sameProfile ? 'insufficient' : goodRestart ? 'pass' : 'fail';
  const ac2 = [bgResult,restartResult].includes('fail') ? 'fail' : [bgResult,restartResult].includes('insufficient') ? 'insufficient' : 'pass';
  assert.deepEqual(run.results, {manual:manualResult,background:bgResult,restart:restartResult,AC01:manualResult,AC02:ac2});
  console.log(name, 'AC01', manualResult, 'L01', bgResult, 'L02', restartResult, 'AC02', ac2, 'SHA256', digest(file));
  if (manualResult !== 'pass' || ac2 !== 'pass') process.exitCode = 2;
}
