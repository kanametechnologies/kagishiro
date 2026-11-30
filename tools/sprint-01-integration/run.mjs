import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createPublicKey } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir, release as osRelease } from 'node:os';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { verifyPayload } from '../release-lab/release.mjs';
import { check, readConfig } from '../../core/infra/aws/backup-lab/check.mjs';
import { cases, evidence, release, replaceS1, root, sha256, stage } from './payload.mjs';
import { runAcceptance } from './browser.mjs';

const pin = '2314aa79a21734ee0bd95ac8c89923e7f8c8a9325a54b7368954ba030cfb6c96';
const metadata = path.join(evidence, 'metadata');
const options = parseArgs({ options: { binary: {type: 'string'}, output: {type: 'string'} } }).values;
if (!options.binary || !options.output) throw new Error('Usage: node run.mjs --binary CHROME --output NEW_JSON');
const binary = path.resolve(options.binary);
const publicKey = createPublicKey(await readFile(path.join(evidence, 'trust/publisher.pem')));
const scratch = await mkdtemp(path.join(tmpdir(), 'kagishiro-sp01-int-'));
const report = {story: 'SP01-INT', scope: ['AC01','AC02','AC03'], release, pin, startedAt: new Date().toISOString(),
  os: [process.platform, osRelease(), process.arch], node: process.version, trials: {}};
const metadataDigest = async () => ({
  manifest: sha256(await readFile(path.join(metadata, 'manifest.json'))),
  signature: sha256(await readFile(path.join(metadata, 'manifest.sig'))),
});

async function exercise(directory, staged, trial) {
  const {received} = staged;
  trial.events = [];
  const emit = event => trial.events.push({at: new Date().toISOString(), ...event});
  trial.originLookup = staged.originLookup;
  trial.metadata = await metadataDigest();
  emit({type: 'verify-start'});
  try {
    trial.verification = verifyPayload(pin, publicKey, release, received, metadata);
  } catch (error) {
    trial.verification = {accepted: false, code: error.code, message: error.message};
    emit({type: 'verify-rejected'});
    return;
  }
  emit({type: 'verify-accepted'});
  const {locators, configuration} = check(await readConfig(path.join(received, 'config.json')));
  trial.configuration = configuration;
  trial.locators = Object.fromEntries(cases.map(id => [id, locators[id]]));
  // Both unpacked extensions are derived from precisely the ZIPs just verified,
  // in this isolated run. No ambient developer build directory is loaded.
  const unpack = async name => {
    const directoryName = path.join(directory, name);
    const archive = path.join(received, 'extensions', name + '.zip');
    await mkdir(directoryName);
    execFileSync('python', ['-B', '-m', 'zipfile', '-e', archive, directoryName]);
    return directoryName;
  };
  const p3 = id => path.join(received, locators[id].find(p => path.basename(p) === 'p3.json'));
  trial.browser = await runAcceptance({binary, workDir: directory, aExtension: await unpack('device-proof'),
    dExtension: await unpack('lifecycle'), s1File: p3('S1'), latestFile: p3('L'), onEvent: emit});
  trial.snapshots = {};
  for (const id of cases) {
    const vaultPath = path.join(received, locators[id].find(p => path.basename(p) === 'vault.json'));
    const vault = JSON.parse(await readFile(vaultPath, 'utf8'));
    const reader = spawnSync('python', ['-B', path.join(root,'test-fixtures/vault-history/fixture.py'),
      'read', path.dirname(vaultPath), 'P2'], {encoding:'utf8'});
    if (reader.error) throw reader.error;
    trial.snapshots[id] = {p3: vault.items.P3, p2Listed: Object.hasOwn(vault.items,'P2'),
      p2Tombstone: vault.tombstones.P2, p2Lookup: {exit: reader.status, stdout: reader.stdout, stderr: reader.stderr.trim()}};
  }
}

function checkReads(trial, answers) {
  const {ac01, ac02} = trial.browser;
  for (const [i,id] of cases.entries()) {
    const expected = answers.stages[id];
    const [version,value] = expected.live.P3;
    const observed = trial.snapshots[id];
    assert.equal(observed.p3.version, version);
    assert.equal(observed.p3.fields.password, value);
    assert.equal(observed.p2Listed,false);
    assert.equal(observed.p2Tombstone, expected.tombstones.P2);
    assert.equal(observed.p2Lookup.exit,1);
    assert.equal(observed.p2Lookup.stdout,'');
    assert.match(observed.p2Lookup.stderr,/'P2'/);
    assert.deepEqual(ac01.reads[id].receipt, {itemId:'P3',version,field:'label',value,count:i+1});
  }
  const {baseline,locked,recovered} = ac02.steps;
  const [version,value] = answers.stages.S1.live.P3;
  const expectedReceipt = {itemId:'P3',version,field:'label',value};
  assert.deepEqual(baseline.after.lastReceipt,{...expectedReceipt,count:1});
  assert.deepEqual(recovered.after.lastReceipt,{...expectedReceipt,count:2});
  assert.equal(locked.delta,0);
  assert.deepEqual(locked.before,locked.after);
  assert.equal(baseline.after.receiverId,locked.after.receiverId);
  assert.equal(locked.after.receiverId,recovered.after.receiverId);
}

try {
  const clean = report.trials.original = {};
  const originalDir = path.join(scratch, 'original');
  await exercise(originalDir, await stage(originalDir), clean);
  assert.equal(clean.verification.accepted,true);
  const answersFile = await readFile(path.join(root,'test-fixtures/vault-history/review/answers.json'));
  report.independentAnswersSha256 = sha256(answersFile);
  checkReads(clean,JSON.parse(answersFile));
  const changed = report.trials.changed = {};
  const changedDir = path.join(scratch, 'changed');
  const fresh = await stage(changedDir);
  changed.replaced = await replaceS1(fresh);
  await exercise(changedDir,fresh,changed);
  assert.deepEqual(changed.metadata,clean.metadata);
  assert.equal(changed.verification.accepted,false);
  assert.equal(changed.verification.code,'DIGEST_MISMATCH');
  assert.match(changed.verification.message,/rescue\/S1\//);
  for (const trial of [clean,changed]) {
    trial.counts = Object.fromEntries(['browser-start','delivery'].map(type =>
      [type,trial.events.filter(event => event.type === type).length]));
  }
  assert.deepEqual(clean.counts,{'browser-start':1,delivery:4});
  assert.deepEqual(changed.events.map(e => e.type),['verify-start','verify-rejected']);
  assert.deepEqual(changed.counts,{'browser-start':0,delivery:0});
  report.verdict = {AC01:'pass',AC02:'pass',AC03:'pass',AC04:'not run',AC05:'not run'};
} catch (error) {
  report.error = error.message;
  process.exitCode = 1;
} finally {
  report.finishedAt = new Date().toISOString();
  if (path.dirname(scratch) === path.resolve(tmpdir()) && path.basename(scratch).startsWith('kagishiro-sp01-int-')) {
    await rm(scratch,{recursive:true,force:true,maxRetries:6,retryDelay:250});
  }
  await writeFile(path.resolve(options.output), JSON.stringify(report,null,2)+'\n',{flag:'wx'});
  console.log(report.verdict ?? report.error);
}
