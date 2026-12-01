// Offline review of the eight recorded PUBLIC browser outputs using SP02-01's
// independent Node reader. This runs after the two-browser exercise.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {read} from '../vault-envelope-lab/reader.mjs';
import {loadFixtures,digest} from './session.mjs';

if (process.argv.length !== 3) throw new Error('Usage: node verify.mjs BROWSER_RUN_JSON');
const run = JSON.parse(await readFile(process.argv[2],'utf8'));
const fixtures = await loadFixtures();
const sample = label => createHash('sha256').update('kagishiro/sp02-01/public-fixture/'+label).digest();
assert.deepEqual(run.verdict,{AC01:'pass',AC02:'pass'});
const combinations = new Set(), salts = new Set(), nonces = new Set();
const decisions = {'fixed-python-vector':'accepted','fresh-peer-write':'accepted',
  'wrong-daily-key':'daily-vault-key-authentication','restored-after-key':'accepted',
  'wrong-vault':'vault-context','restored-after-vault':'accepted',
  'changed-attachment-ciphertext':'attachment-authentication','restored-original':'accepted'};
for (const row of run.cases) {
  const {candidate,snapshot,writer,reader,freshEnvelope} = row;
  assert(['chrome','firefox'].includes(writer) && ['chrome','firefox'].includes(reader) && writer !== reader);
  assert(['A','B'].includes(candidate) && ['S1','L'].includes(snapshot));
  const combination = [candidate,snapshot,writer,reader].join('/');
  assert(!combinations.has(combination)); combinations.add(combination);
  const {expected,expectedItem,seed,vectorSha256} = fixtures[candidate+'-'+snapshot];
  assert.equal(row.vectorSha256,vectorSha256);
  assert.deepEqual(row.expectedItem,expectedItem);
  assert.deepEqual(row.observations.map(x=>x.name),Object.keys(decisions));
  for (const item of row.observations) {
    assert.equal(item.result,decisions[item.name]);
    if (item.result === 'accepted') {
      assert.equal(item.delivered,1);
      assert.equal(item.after.count,item.before.count+1);
      assert.deepEqual(item.item,expectedItem);
    } else {
      assert.equal(item.delivered,0);
      assert.deepEqual(item.after,item.before);
      assert.equal(item.after.revision,expectedItem.revision);
      assert(!Object.hasOwn(item,'item'));
    }
  }
  assert.equal(digest(JSON.stringify(freshEnvelope)),row.freshEnvelopeSha256);
  assert.equal(row.freshSalt,freshEnvelope.kdf.salt);
  assert.notEqual(row.freshSalt,seed.kdf.salt);
  salts.add(row.freshSalt);
  const packets = [...Object.values(freshEnvelope.daily),...Object.values(freshEnvelope.objects)];
  assert.deepEqual(row.freshNonces,packets.map(x=>x.nonce));
  for (const packet of packets) nonces.add(packet.nonce);
  const slot = candidate === 'A' ? 'owner' : (reader === 'chrome' ? 'device-a' : 'device-b');
  const capability = {route:'daily',password:sample('correct-input').toString('hex'),slot,slotRevision:1,
    material:sample(candidate+'/'+slot+'/1')};
  let delivered = 0;
  read(freshEnvelope,{...expected,record:{purpose:'record',id:'P3',revision:expected.revision},
    attachment:{purpose:'attachment',id:'att-01',revision:1}},capability,({record,attachment}) => {
    assert.equal(digest(record),expectedItem.recordSha256);
    assert.equal(digest(attachment),expectedItem.attachmentSha256);
    delivered++;
  });
  assert.equal(delivered,1);
}
assert.equal(combinations.size,8);
assert.equal(salts.size,8);
assert.equal(nonces.size,28);
console.log('8 browser ciphertexts opened independently; 64 receipts matched; 8 salts and 28 distinct nonces.');
