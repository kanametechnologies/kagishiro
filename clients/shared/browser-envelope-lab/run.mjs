import assert from 'node:assert/strict';
import {open} from 'node:fs/promises';
import os from 'node:os';
import {withBrowsers,digest} from './session.mjs';

if (process.argv.length !== 3) throw new Error('Usage: node run.mjs NEW_EVIDENCE_JSON');
const out = await open(process.argv[2],'wx');
const result = {story:'SP02-02',startedAt:new Date().toISOString(),platform:[os.platform(),os.release(),os.arch()],
  node:process.version,answerSha256:'f2a2251e13251829dc995c2a06b58a95ec9f1049dea1ee53f779d0f9168093e4',cases:[]};
const digestObject = obj => digest(JSON.stringify(obj));
try {
  await withBrowsers(async ({chrome,firefox,fixtures}) => {
    const browsers = {chrome,firefox};
    result.browsers = [chrome.environment,firefox.environment];
    const salts = new Set(), nonces = new Set();
    for (const [writerName,readerName] of [['chrome','firefox'],['firefox','chrome']]) {
      const writer = browsers[writerName], reader = browsers[readerName];
      for (const candidate of ['A','B']) {
        for (const snapshot of ['S1','L']) {
          const {seed,vectorSha256,expectedItem} = fixtures[candidate+'-'+snapshot];
          const row = {candidate,snapshot,writer:writerName,reader:readerName,vectorSha256,expectedItem,observations:[]};
          result.cases.push(row);
          async function check(name, v, expected, fault='') {
            const receipt = await reader.read(candidate,v,{snapshot,fault});
            row.observations.push({name,...receipt});
            assert.equal(receipt.result,expected,name);
            if (expected === 'accepted') {
              assert.deepEqual(receipt.item,expectedItem);
              assert.equal(receipt.delivered,1);
            } else {
              assert.equal(receipt.delivered,0);
              assert.deepEqual(receipt.after,receipt.before);
              assert.equal(receipt.after.revision,expectedItem.revision);
              assert(!Object.hasOwn(receipt,'item'));
            }
          }
          await check('fixed-python-vector',seed,'accepted');
          const fresh = await writer.write(candidate,snapshot);
          assert(!salts.has(fresh.kdf.salt) && fresh.kdf.salt !== seed.kdf.salt);
          salts.add(fresh.kdf.salt);
          const packets = [...Object.values(fresh.daily),...Object.values(fresh.objects)];
          const oldNonces = new Set([...Object.values(seed.daily),...Object.values(seed.objects)].map(x=>x.nonce));
          for (const packet of packets) {
            assert(!nonces.has(packet.nonce) && !oldNonces.has(packet.nonce));
            nonces.add(packet.nonce);
          }
          for (const key of ['record','attachment']) assert.notEqual(fresh.objects[key].ciphertext,seed.objects[key].ciphertext);
          row.freshEnvelopeSha256 = digestObject(fresh);
          row.freshEnvelope = fresh;
          row.freshSalt = fresh.kdf.salt;
          row.freshNonces = packets.map(x => x.nonce);
          await check('fresh-peer-write',fresh,'accepted');
          await check('wrong-daily-key',fresh,'daily-vault-key-authentication','wrong-key');
          await check('restored-after-key',fresh,'accepted');
          await check('wrong-vault',fresh,'vault-context','wrong-vault');
          await check('restored-after-vault',fresh,'accepted');
          const damaged = structuredClone(fresh);
          const bytes = Buffer.from(damaged.objects.attachment.ciphertext,'base64url');
          bytes[0] ^= 1;
          damaged.objects.attachment.ciphertext = bytes.toString('base64url');
          await check('changed-attachment-ciphertext',damaged,'attachment-authentication');
          assert.equal(row.freshEnvelopeSha256,digestObject(fresh));
          await check('restored-original',fresh,'accepted');
          console.log(writerName+' → '+readerName, candidate, snapshot, row.observations.length+' observations');
        }
      }
    }
    result.distinctFreshSalts = salts.size;
    result.distinctFreshNonces = nonces.size;
  });
  result.verdict = {AC01:'pass',AC02:'pass'};
} catch (error) {
  result.error = error.message.split('\n')[0];
  throw error;
} finally {
  result.finishedAt = new Date().toISOString();
  try { await out.writeFile(JSON.stringify(result,null,2)+'\n'); } finally { await out.close(); }
}
console.log(JSON.stringify({verdict:result.verdict,cases:result.cases.length,
  observations:result.cases.reduce((n,c)=>n+c.observations.length,0)}));
