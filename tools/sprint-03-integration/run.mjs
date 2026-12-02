import assert from 'node:assert/strict';
import {createHash,randomUUID} from 'node:crypto';
import {readFile,readdir,writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {withEnrollmentBrowsers} from '../../clients/shared/first-enrollment-lab/session.mjs';
import {withLocalProcess} from '../local-stack-process.mjs';

const root=fileURLToPath(new URL('../../',import.meta.url));
const server=new URL('../../core/enrollment/browser-stack-lab/serve.py',import.meta.url);
const hash=data=>createHash('sha256').update(data).digest('hex');
const fullCounts=[1,1,1,1];
const zeroCounts=[0,0,0,0];
const [story,out,baselineFile]=process.argv.slice(2);
if (!['SP03-04','SP03-INT'].includes(story) || !out || !baselineFile) {
  throw Error('Usage: node run.mjs SP03-04|SP03-INT NEW_REPORT UPSTREAM_REPORT');
}
const integration=story==='SP03-INT';
const fileHash=async file=>hash((await readFile(path.join(root,file),'utf8')).replace(/\r\n/g,'\n'));
async function versions() {
  const files=['tools/sprint-03-integration/run.mjs','tools/local-stack-process.mjs',
    'core/enrollment/approval-lab/approval.py','core/enrollment/approval-lab/exercise.py',
    'core/enrollment/commit-lab/enrollment.py','core/enrollment/retry-lab/verify_retries.py',
    'core/auth/device-proof-lab/device_stack.py','core/auth/device-proof-lab/protocol.py',
    'core/auth/device-proof-lab/local_tls.py','core/infra/local/ingress-lab/local_ingress.py',
    'core/infra/local/ingress-lab/stack.json','core/enrollment/browser-stack-lab/enrollment-routes.json',
    'clients/shared/browser-envelope-lab/session.mjs','test-fixtures/vault-history/review/answers.json',
    'docs/stories/sprint-03/'+story.toLowerCase()+'.md'];
  for (const dir of ['clients/shared/local-transport','clients/shared/first-enrollment-lab','core/enrollment/browser-stack-lab']) {
    for (const f of await readdir(path.join(root,dir),{withFileTypes:true})) {
      if (f.isFile() && /\.(?:py|m?js|html)$/.test(f.name)) files.push(dir+'/'+f.name);
    }
  }
  return Object.fromEntries(await Promise.all(files.sort().map(async f=>[f,await fileHash(f)])));
}

async function trial(browser,expectedItem,call) {
  const deployment=await call('setup');
  assert.deepEqual(deployment.state,{counts:zeroCounts,linked:[]});
  assert.equal(deployment.runtime.configurationSha256,await fileHash('core/infra/local/ingress-lab/stack.json'));
  await browser.trustTransport(deployment.portal,deployment.portalCaPem);
  await browser.trustTransport(deployment.gateway,deployment.caPem);
  const key=await browser.publicDevice(), other=await browser.publicDevice(true);
  assert.equal(key.extractable,false); assert.notEqual(other.jkt,key.jkt);
  const prefix=browser.environment.browser+'-'+randomUUID();
  const enroll=prefix+'-enroll';
  const envelope=await browser.initialize();
  const digest=hash(JSON.stringify(envelope));
  const proposal=await call('begin',{key:key.jwk,operation:enroll});
  const req=proposal.request.request;
  const proof=await browser.enrolProof(proposal.request,proposal.challenge,proposal.portal);
  const attached=await browser.request(proposal.portal+'/device',{method:'POST',headers:{'X-Lab-Run':enroll},
    body:{request:req,key:key.jwk,proof}});
  assert.equal(attached.status,200); assert.equal(attached.body.fingerprint,key.jkt);
  const approved=await call('approve',{key:key.jwk,observedKey:key.jkt,observedRequest:req,operation:enroll});
  assert.equal(approved.approval.device,key.jkt); assert.deepEqual(approved.state.counts,zeroCounts);
  async function signed(action,operation) {
    const c=await call('challenge',{action,digest,operation});
    const signature=await browser.deviceProof(c.identity,c.action,c.request,c.challenge,c.payloadDigest);
    return {challenge:c.challenge,signature};
  }
  const committed=await call('commit',{...await signed('first-device',enroll),envelope,dropReply:integration,operation:enroll});
  if (integration) {
    assert.equal(committed.connectionClosed,true); assert.equal(committed.received,0); assert.equal(committed.body,null);
  } else { assert.equal(committed.status,200); assert.equal(committed.received,1); }
  const afterCommit=(await call('audit')).state;
  assert.deepEqual(afterCommit.counts,fullCounts); assert.equal(afterCommit.linked.length,1);
  const [row]=afterCommit.linked;
  assert.equal(row.publicKeyJkt,key.jkt); assert.equal(row.envelopeSha256,digest);
  assert.equal(row.request,req); assert.equal(row.key_version,1);
  const lookup=await call('lookup',{...await signed('first-device-result',enroll),digest,operation:enroll});
  assert.deepEqual(lookup.body,{result:row.result,vault:row.vault,key_version:row.key_version});
  if (!integration) assert.equal(committed.body.result,row.result);
  const {grant}=await call('grant',{operation:enroll});
  const tokenUrl=deployment.gateway+'/token', itemUrl=deployment.gateway+'/item';
  const exchange=await browser.request(tokenUrl,{method:'POST',headers:{'X-Lab-Run':enroll,
    DPoP:await browser.dpop('POST',tokenUrl)},body:{grant}});
  assert.equal(exchange.status,200); const token=exchange.body.access_token; assert(token);
  const observations=[];
  async function readCase(label,{wrongDevice=false,missingProof=false,locked=false,denied=false,unlock=false,
                                beforeRead}={}) {
    const operation=prefix+'-'+label;
    const c=await signed('vault-read',operation);
    const headers={'Authorization':'DPoP '+token,'X-Lab-Run':operation,'X-Vault-Nonce':c.challenge,'X-Vault-Proof':c.signature};
    if (!missingProof) headers.DPoP=await browser.dpop('GET',itemUrl,token,wrongDevice);
    if (beforeRead) await beforeRead();
    const wire=await browser.request(itemUrl,{method:'GET',headers});
    const a=await call('audit');
    const route=a.deviceEvents.filter(e=>e.op===operation);
    const reads=a.events.filter(e=>e.op===operation && e.decision==='authorized-vault-read');
    const delivered=route.filter(e=>e.decision==='ciphertext-delivered').length;
    assert.deepEqual(a.state,afterCommit);
    const result={label,operation,http:wire.status,ciphertextReceived:wire.ciphertextReceived,
      backendDeliveries:delivered,storageReads:reads.length,requestSent:true,tls:wire.tls,
      stageDecisions:route.map(e=>[e.layer,e.decision])};
    if (denied) {
      assert.equal(wire.status,403); assert.equal(wire.ciphertextReceived,0);
      assert.equal(delivered,0); assert.equal(reads.length,0); assert(wire.body.denied);
      result.denial=wire.body.denied;
      const reasons={'other-device':'session-device-binding','no-network':'network-admission',
        'no-session':'expired-session','no-proof':'missing-device-proof'};
      assert.equal(result.denial,reasons[label]); assert.equal(route.at(-1).decision,result.denial);
    } else {
      assert.equal(wire.status,200); assert.equal(wire.ciphertextReceived,1); assert.equal(delivered,1);
      assert.equal(reads.length,1); assert.equal(reads[0].envelopeSha256,digest); assert.deepEqual(wire.body,envelope);
      if (unlock) assert.equal((await browser.unlock(wire.body)).unlocked,true);
      const opened=await browser.receive(wire.body);
      assert.equal(opened.delivered,locked ? 0 : 1);
      if (locked) {assert.equal(opened.result,'locked');assert.equal(opened.after.count,opened.before.count);}
      else {assert.deepEqual(opened.item,expectedItem);assert.equal(opened.after.count,opened.before.count+1);}
      result.receiver=opened;
    }
    observations.push(result);
  }
  await readCase('authorized',{unlock:true});
  if (integration) {
    await readCase('no-network',{denied:true,beforeRead:()=>call('admission',{allowed:false})});
    await call('admission',{allowed:true}); await readCase('network-restored');
    await readCase('no-session',{denied:true,beforeRead:()=>call('session',{active:false})});
    await call('session',{active:true}); await readCase('session-restored');
    await readCase('no-proof',{missingProof:true,denied:true}); await readCase('proof-restored');
  } else { await readCase('other-device',{wrongDevice:true,denied:true}); }
  assert.equal((await browser.lock()).unlocked,false);
  await readCase('locked',{locked:true});
  const wrong=await browser.unlock(envelope,{wrongPassword:true}); assert.equal(wrong.unlocked,false);
  await readCase('restored',{unlock:true});
  const audit=await call('audit');
  assert(audit.deviceEvents.some(e=>e.op===enroll && e.decision==='verified-owner-handoff' && e.route==='POST /enroll/commit'));
  assert(audit.events.some(e=>e.op===enroll && e.decision==='first-device-committed' && e.result===lookup.body.result));
  for (const names of Object.values(audit.fields)) for (const field of names) {
    assert(!/(^|\.)(password|master.?password|vault.?key|private.?key|d|plaintext)$/i.test(field),field);
  }
  for (const layer of ['portal','gateway','backend']) assert(audit.fields[layer]?.length,layer);
  return {browser:browser.environment,operation:enroll,initial:deployment.state,configuration:deployment.runtime,
    publicKeyJkt:key.jkt,otherKeyJkt:other.jkt,request:req,trust:proposal.trust,approved:approved.approval,
    commit:committed,lookup:lookup.body,afterCommit,originalCiphertextSha256:digest,wrongPasswordUnlocked:wrong.unlocked,
    expectedItem,observations,audit};
}

const upstream=JSON.parse(await readFile(baselineFile,'utf8'));
assert.equal(upstream.story,integration ? 'SP02-INT' : 'SP02-07');
for (const ac of (integration ? ['AC01','AC02','AC03'] : ['AC01','AC02'])) assert.equal(upstream.verdict[ac],'pass');
const sources=await versions();
const report={story,startedUTC:new Date().toISOString(),platform:os.release(),node:process.version,sourceSha256LF:sources,
  upstream:{story:upstream.story,file:path.basename(baselineFile),sha256:hash(await readFile(baselineFile))},browsers:[]};
await withEnrollmentBrowsers(async ({chrome,firefox,fixtures})=>{
  for (const b of [chrome,firefox]) {
    report.browsers.push(await withLocalProcess(server,[],call=>trial(b,fixtures['A-L'].expectedItem,call)));
  }
});
assert.notEqual(report.browsers[0].publicKeyJkt,report.browsers[1].publicKeyJkt);
assert.deepEqual(sources,await versions(),'sources changed during acceptance');
report.finishedUTC=new Date().toISOString();
report.verdict={AC01:'pass',AC02:'pass'};
await writeFile(out,JSON.stringify(report,null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify({story,verdict:report.verdict,browsers:report.browsers.map(b=>b.browser.version)}));
