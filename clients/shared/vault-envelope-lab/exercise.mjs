import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdir,mkdtemp,readFile,readdir,rm,writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {read,Refusal} from './reader.mjs';
import {deviceCapabilities} from './holders.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here,'../../..');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const sample = label => createHash('sha256').update('kagishiro/sp02-01/public-fixture/'+label,'utf8').digest();
const pass = sample('correct-input').toString('hex');
const wrong = sample('incorrect-input').toString('hex');
const answerText = await readFile(path.join(root,'test-fixtures/vault-history/review/answers.json'),'utf8');
const answerFile = Buffer.from(answerText.replace(/\r\n/g,'\n'),'utf8');
assert.equal(digest(answerFile),'f2a2251e13251829dc995c2a06b58a95ec9f1049dea1ee53f779d0f9168093e4',
  'Independent SP01-02 answer file diverges from the reviewed LF text');
const answers = JSON.parse(answerFile);
if (process.argv.length !== 3) throw new Error('Usage: node exercise.mjs NEW_RESULT_DIRECTORY');
const output = path.resolve(process.argv[2]);
await mkdir(output);
const directory = path.join(output,'vectors');
const original = await mkdtemp(path.join(os.tmpdir(),'kagishiro-sp02-01-'));
const evidence = {story:'SP02-01',startedAt:new Date().toISOString(),os:[os.platform(),os.release(),os.arch()],
  node:process.version,nodeOpenSSL:process.versions.openssl,
  python:execFileSync('python',['-B','-c','import sys,cryptography; print(sys.version.split()[0],cryptography.__version__)'],{encoding:'utf8'}).trim(),
  answerSha256:digest(answerFile),vectorDigests:{},observations:[]};

try {
  for (const dest of [directory,path.join(original,'vectors')]) {
    execFileSync('python',['-B',path.join(here,'writer.py'),dest]);
  }
  const names = (await readdir(directory)).sort();
  assert.deepEqual(names,(await readdir(path.join(original,'vectors'))).sort());
  assert.equal(names.length,10);
  const nonceContexts = new Map();
  for (const name of names) {
    const built = await readFile(path.join(directory,name));
    assert.deepEqual(built,await readFile(path.join(original,'vectors',name)));
    evidence.vectorDigests[name] = digest(built);
    const v = JSON.parse(built);
    const all = [...Object.values(v.daily),...Object.values(v.objects)];
    if (v.recovery) all.push(v.recovery);
    for (const entry of all) {
      // The complete, routine-only and rotated samples can share the exact
      // same sealed packet. No distinct test context may reuse its nonce.
      const value = JSON.stringify([v.candidate,v.snapshot,entry]);
      if (nonceContexts.has(entry.nonce)) assert.equal(nonceContexts.get(entry.nonce),value);
      nonceContexts.set(entry.nonce,value);
    }
  }
  evidence.distinctNonceContexts = nonceContexts.size;
  evidence.deviceCapabilities = await deviceCapabilities();
  for (const candidate of ['A','B']) {
    for (const snapshot of ['S1','L']) {
      const get = async subset => JSON.parse(await readFile(path.join(directory,candidate+'-'+snapshot+'-'+subset+'.json'),'utf8'));
      const complete = await get('complete'), dailyOnly = await get('daily');
      assert(!Object.hasOwn(dailyOnly,'recovery'));
      const {recovery,...otherFields} = complete;
      assert.ok(recovery);
      assert.deepEqual(otherFields,dailyOnly);
      const [revision,expectedPassword] = answers.stages[snapshot].live.P3;
      const p3 = answers.logins.P3;
      const expectedRecord = ['login',p3.title,p3.username,expectedPassword,p3.url];
      const expected = {candidate, deployment:'deploy-fixture',owner:answers.fixed.ownerId,
        vault:answers.fixed.vaultId,snapshot,vaultGeneration:1,record:{purpose:'record',id:'P3',revision},
        attachment:{purpose:'attachment',id:'att-01',revision:1}};
      const daily = (device, materialRevision = 1, slotRevision = 1) => {
        const slot = candidate === 'A' ? 'owner' : device;
        return {route:'daily',slot,slotRevision,password:pass,material:sample(candidate+'/'+slot+'/'+materialRevision)};
      };
      const recover = {route:'recovery',password:pass};
      const observe = (ac, test, vector, capability, wanted = 'accepted', trusted = expected) => {
        let result = 'accepted', delivered = 0, matches;
        try {
          read(vector,trusted,capability,payload => {
            delivered++;
            assert.deepEqual(JSON.parse(payload.record),expectedRecord);
            assert.deepEqual(payload.attachment,Buffer.from(answers.attachmentHex,'hex'));
            matches = {recordSha256:digest(payload.record),attachmentSha256:digest(payload.attachment),p3Revision:revision};
          });
        } catch (err) {
          if (!(err instanceof Refusal)) throw err;
          result = err.code;
        }
        assert.equal(result,wanted,test);
        assert.equal(delivered,wanted === 'accepted' ? 1 : 0,test);
        evidence.observations.push({ac,candidate,snapshot,test,result,delivered,...matches});
      };
      for (const id of ['device-a','device-b']) observe('AC01',id+'-own-material',dailyOnly,daily(id));
      if (candidate === 'B') {
        observe('AC01','A-material-for-B-envelope',dailyOnly,{...daily('device-a'),slot:'device-b'},'authentication-failed');
      }
      for (const actor of ['backend','backup','pre-code-verifier']) {
        observe('AC01',actor+'-without-master-input',complete,{route:'recovery'},'missing-master-input');
      }
      observe('AC01','session-key-substituted-for-material',dailyOnly,
        {...daily('device-a'),material:sample('session-placeholder')},'authentication-failed');
      observe('AC02','independent-read',complete,daily('device-a'));
      observe('AC02','unknown-version',{...complete,version:2},daily('device-a'),'unsupported-format');
      observe('AC02','wrong-object-purpose',complete,daily('device-a'),'unexpected-purpose-or-object',
        {...expected,record:{...expected.record,purpose:'attachment'}});
      const retagged = structuredClone(complete);
      retagged.objects.attachment = {...complete.objects.record,...expected.attachment};
      observe('AC02','relabelled-record-as-attachment',retagged,daily('device-a'),'authentication-failed');
      const damaged = structuredClone(complete);
      const tag = Buffer.from(damaged.objects.attachment.tag,'base64url');
      tag[0] ^= 1;
      damaged.objects.attachment.tag = tag.toString('base64url');
      observe('AC02','damaged-attachment-tag',damaged,daily('device-a'),'authentication-failed');
      observe('AC02','unexpected-vault',complete,daily('device-a'),'wrong-context',{...expected,vault:'other-vault'});
      observe('AC02','unrecognized-kdf-cost',{...complete,kdf:{...complete.kdf,N:65536}},
        daily('device-a'),'unsupported-kdf');
      observe('AC03','daily-only-plus-password-no-device',dailyOnly,{...daily('device-a'),material:null},'missing-local-material');
      observe('AC03','daily-only-clean-recovery',dailyOnly,recover,'no-recovery-envelope');
      observe('AC03','daily-only-wrong-master-with-device',dailyOnly,{...daily('device-a'),password:wrong},'authentication-failed');
      observe('AC03','complete-correct-master-clean-device',complete,recover);
      observe('AC03','complete-wrong-master-clean-device',complete,{...recover,password:wrong},'authentication-failed');
      if (snapshot === 'L') {
        const rotated = await get('rotated');
        for (const device of ['device-a','device-b']) {
          const affected = candidate === 'A' || device === 'device-a';
          const newRevision = affected ? 2 : 1;
          observe('AC01',device+'-old-material-after-rotation',rotated,daily(device,1,newRevision),
            affected ? 'authentication-failed' : 'accepted');
          observe('AC01',device+'-current-material-after-rotation',rotated,daily(device,newRevision,newRevision));
        }
        assert.deepEqual(rotated.objects,complete.objects);
        assert.deepEqual(rotated.recovery,complete.recovery);
        if (candidate === 'B') assert.deepEqual(rotated.daily['device-b'],complete.daily['device-b']);
      }
    }
  }
  evidence.verdict = {AC01:'pass',AC02:'pass',AC03:'pass'};
} finally {
  if (path.dirname(original) === path.resolve(os.tmpdir()) && path.basename(original).startsWith('kagishiro-sp02-01-')) {
    await rm(original,{recursive:true,force:true});
  }
  evidence.finishedAt = new Date().toISOString();
  await writeFile(path.join(output,'evidence.json'),JSON.stringify(evidence,null,2)+'\n',{flag:'wx'});
}
console.log(JSON.stringify({verdict:evidence.verdict,vectorCount:Object.keys(evidence.vectorDigests).length,
  cases:evidence.observations.length,results:path.basename(output)}));
