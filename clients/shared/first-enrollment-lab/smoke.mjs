import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {createPublicKey,verify} from 'node:crypto';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {withEnrollmentBrowsers} from './session.mjs';

const lab = [
  "import json, sys",
  "from pathlib import Path",
  "sys.path.insert(0,'core/auth/device-proof-lab')",
  "from device_stack import DeviceStack",
  "vector=Path('docs/reports/sp02-01/run-01/vectors/A-L-daily.json')",
  "with DeviceStack(json.loads(vector.read_text())) as stack:",
  " print(json.dumps({'origin':stack.url,'ca':stack.ca_pem}),flush=True)",
  " sys.stdin.readline()",
].join('\n');
const p=spawn('python',['-B','-c',lab],{windowsHide:true,stdio:['pipe','pipe','inherit']});
const exited=once(p,'exit');
try {
  const lines=createInterface({input:p.stdout})[Symbol.asyncIterator]();
  const first=await lines.next();
  assert(!first.done);
  const {origin,ca}=JSON.parse(first.value);
  await withEnrollmentBrowsers(async ({chrome,firefox,fixtures}) => {
    for (const browser of [chrome,firefox]) {
      const main=await browser.publicDevice(), other=await browser.publicDevice(true);
      assert(!main.extractable && !other.extractable && main.jkt !== other.jkt);
      const proof=await browser.dpop('GET',origin+'/item','synthetic-token');
      const parts=proof.split('.');
      assert(verify('sha256',Buffer.from(parts.slice(0,2).join('.')),
        {key:createPublicKey({key:main.jwk,format:'jwk'}),dsaEncoding:'ieee-p1363'},Buffer.from(parts[2],'base64url')));
      browser.trustTransport(origin,ca);
      const reply=await browser.request(origin+'/item',{headers:{'X-Lab-Run':'sp03-client-smoke'}});
      assert.equal(reply.status,403); assert.equal(reply.ciphertextReceived,0); assert(reply.tls.authorized);
      const v=await browser.initialize();
      assert.equal((await browser.receive(v)).delivered,0);
      assert.equal((await browser.unlock(v,{wrongPassword:true})).unlocked,false);
      assert.equal((await browser.unlock(v)).unlocked,true);
      assert.deepEqual((await browser.receive(v)).item,fixtures['A-L'].expectedItem);
      await browser.lock(); assert.equal((await browser.receive(v)).delivered,0);
      console.log(browser.environment.browser,browser.environment.version,'nonextractable device, HTTPS, unlock, lock passed');
    }
  });
} finally { p.stdin.end(); await exited; }
