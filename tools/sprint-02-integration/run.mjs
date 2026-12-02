import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtemp, open, readFile, realpath, rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {withBrowsers} from '../../clients/shared/browser-envelope-lab/session.mjs';
import {withLocalProcess} from '../local-stack-process.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const proofLab = path.join(root, 'core/recovery/proof-lab');
const driver = new URL('./baseline.py', import.meta.url);
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const sourceGroups = {
  'SP02-01': ['clients/shared/vault-envelope-lab/FORMAT.md','docs/reports/sp02-01/holders.md','docs/reports/sp02-01/run-01/vectors/A-L-daily.json'],
  'SP02-02': ['clients/shared/browser-envelope-lab/session.mjs','clients/shared/browser-envelope-lab/build.py','clients/shared/browser-envelope-lab/envelope.js','clients/shared/browser-envelope-lab/ingress.js'],
  'SP02-03': ['core/recovery/proof-lab/proof.go','core/recovery/proof-lab/go.sum','core/recovery/proof-lab/integration_wire_test.go'],
  'SP02-04': ['core/recovery/proof-lab/notifications.go','test-fixtures/vault-history/snapshots/contact-authority.json'],
  'SP02-05': ['core/infra/aws/ingress-lab/plan.py','docs/reports/sp02-05/plans.json','docs/reports/sp02-05/results.json'],
  'SP02-06': ['core/auth/device-proof-lab/local_tls.py','core/auth/device-proof-lab/protocol.py','core/auth/device-proof-lab/device_stack.py'],
  'SP02-07': ['core/infra/local/ingress-lab/stack.json','core/infra/local/ingress-lab/local_ingress.py','core/infra/local/ingress-lab/verify.py'],
  'SP02-INT': ['tools/sprint-02-integration/run.mjs','tools/sprint-02-integration/baseline.py','tools/local-stack-process.mjs','clients/shared/local-transport/page.js','clients/shared/local-transport/transport.mjs','test-fixtures/vault-history/review/answers.json'],
};

async function versions() {
  const result = {};
  for (const [story, files] of Object.entries(sourceGroups)) {
    result[story] = {};
    for (const name of files) {
      const source = await readFile(path.join(root, name), 'utf8');
      result[story][name] = hash(source.replaceAll('\r\n','\n'));
    }
  }
  return result;
}

async function integratedReadAndRecovery(exe, {chrome,firefox,fixtures}) {
  const envelope = await chrome.write('A','L');
  const expected = fixtures['A-L'].expectedItem;
  const wireHash = hash(JSON.stringify(envelope));
  assert.notDeepEqual(envelope.objects,fixtures['A-L'].seed.objects);
  return withLocalProcess(driver, [exe], async call => {
    const {gateway,caPem,config} = await call('setup',{envelope});
    assert.equal(config.profile,'rest-waf'); assert.equal(config.mode,'A');
    firefox.ingress.trust(gateway,caPem);
    const device = await firefox.ingress.identity();
    assert.equal(device.extractable,false);
    const grant = await call('grant',{key:device.jwk});
    const issue = await firefox.ingress.request(gateway+'/token',{
      method:'POST',headers:{'X-Lab-Run':'firefox-issuer',DPoP:await firefox.ingress.dpop('POST',gateway+'/token')},
      body:{grant},
    });
    assert.equal(issue.status,200); assert.equal(issue.tls.authorized,true);
    const token = issue.body.access_token;
    assert.equal(issue.body.token_type,'DPoP'); assert.equal(typeof token,'string');
    const reads=[], flows=[];

    async function read(op,{omitProof=false,wrongVault=false,denial}={}) {
      const before=await call('audit');
      const headers={'X-Lab-Run':op, Authorization:'DPoP '+token};
      if (!omitProof) headers.DPoP=await firefox.ingress.dpop('GET',gateway+'/item',token);
      const reply=await firefox.ingress.request(gateway+'/item',{method:'GET',headers});
      const after=await call('audit');
      const events=after.events.slice(before.events.length);
      assert(events.length && events.every(e=>e.op===op));
      assert.deepEqual(before.counts,after.counts);
      assert.equal(after.version,2); assert.equal(after.registeredDevices,1);
      const row={op,status:reply.status,tls:reply.tls,transport:reply.transport,events,
        countsBefore:before.counts,countsAfter:after.counts,version:after.version,registeredDevices:after.registeredDevices,
        ciphertextReceived:reply.ciphertextReceived,backendDeliveries:events.filter(e=>e.decision==='ciphertext-delivered').length};
      if (denial) {
        assert.equal(reply.status,403); assert.equal(reply.body.denied,denial);
        assert.equal(row.ciphertextReceived,0); assert.equal(row.backendDeliveries,0);
        assert.equal(events.at(-1).decision,denial); row.denial=denial;
      } else {
        assert.equal(reply.status,200); assert.equal(reply.tls.authorized,true);
        assert.equal(row.ciphertextReceived,1); assert.equal(row.backendDeliveries,1);
        assert.deepEqual(reply.body,envelope);
        row.receivedSha256=hash(JSON.stringify(reply.body)); assert.equal(row.receivedSha256,wireHash);
        const received=await firefox.read('A',reply.body,wrongVault?{fault:'wrong-vault'}:{});
        row.plaintextReceipt=received;
        if (wrongVault) {
          assert.equal(received.result,'vault-context'); assert.equal(received.delivered,0);
          assert.deepEqual(received.before,received.after); assert(!Object.hasOwn(received,'item'));
        } else {
          assert.equal(received.delivered,1); assert.deepEqual(received.item,expected);
        }
      }
      reads.push(row);
    }
    async function recover(op,expectedOutcome,wrong=false) {
      const before=await call('audit');
      const flow=await call('flow',{operation:op,wrong});
      const after=await call('audit');
      const events=after.events.slice(before.events.length);
      assert(events.length && events.every(e=>e.op===op || e.op===op+'-read'));
      assert.deepEqual(before.counts,flow.before); assert.deepEqual(after.counts,flow.after);
      const delta={};
      for (const key of ['sms','email','continued','permits']) delta[key]=flow.after[key]-flow.before[key];
      assert.equal(flow.cleanDeviceReadStatus,403); assert.equal(flow.registeredDevices,1); assert.equal(flow.version,2);
      assert(!events.some(e=>e.decision==='ciphertext-delivered'));
      const ok=expectedOutcome==='accepted';
      for (const count of Object.values(delta)) assert.equal(count,ok?1:0);
      if (ok) {
        assert.equal(flow.status,200); assert.equal(flow.singleChannelContinue,403); assert(flow.sameRequest);
        assert(events.some(e=>e.layer==='verifier' && e.decision==='continue'));
      } else {
        assert.equal(flow.status,403); assert.equal(flow.reason,expectedOutcome);
        if (expectedOutcome==='network-admission') assert(!events.some(e=>e.layer==='verifier'));
      }
      flows.push({op,events,delta,...flow});
    }
    await read('positive-read');
    await recover('successful-recovery','accepted');
    await recover('wrong-password','client-authentication-failed',true);
    await recover('password-restored','accepted');
    await call('admission',{allowed:false});
    try {
      await read('network-denied-read',{denial:'network-admission'});
      await recover('network-denied-recovery','network-admission');
    } finally {await call('admission',{allowed:true});}
    await read('network-restored-read');
    await recover('network-restored-recovery','accepted');
    await read('missing-device',{omitProof:true,denial:'missing-device-proof'});
    await read('device-restored');
    await read('wrong-vault',{wrongVault:true});
    await read('vault-restored');
    return {browsers:[chrome.environment,firefox.environment],freshWireSha256:wireHash,
      expected,config,deviceKeyThumbprint:device.jkt,issue:{status:issue.status,tls:issue.tls,transport:issue.transport},
      reads,flows,final:await call('audit')};
  });
}

async function main() {
  if (process.argv.length!==3) throw Error('Usage: node tools/sprint-02-integration/run.mjs NEW_EVIDENCE.json');
  const startedUTC=new Date().toISOString(), inputs=await versions();
  const base=await realpath(os.tmpdir());
  const temp=await mkdtemp(path.join(base,'sp02-integration-'));
  try {
    const exe=path.join(temp,process.platform==='win32'?'wire.exe':'wire');
    const env={...process.env,GOPROXY:'off',GOTOOLCHAIN:'go1.26.5'};
    execFileSync('go',['test','-mod=readonly','-c','-o',exe,'.'],{cwd:proofLab,env,windowsHide:true,timeout:120000});
    const goVersion=execFileSync('go',['version'],{encoding:'utf8',env,windowsHide:true}).trim();
    const result=await withBrowsers(endpoints=>integratedReadAndRecovery(exe,endpoints),{localIngress:true});
    assert.deepEqual(await versions(),inputs);
    const evidence={story:'SP02-INT',startedUTC,finishedUTC:new Date().toISOString(),node:process.version,
      platform:[os.platform(),os.release(),os.arch()],goVersion,sourceSha256LF:inputs,...result,
      runVerdict:{AC01:'pass',AC02:'pass'}};
    const out=await open(process.argv[2],'wx');
    try {await out.writeFile(JSON.stringify(evidence,null,2)+'\n');} finally {await out.close();}
    console.log(JSON.stringify({story:evidence.story,readCases:result.reads.length,recoveryCases:result.flows.length,runVerdict:evidence.runVerdict}));
  } finally {
    const owned=await realpath(temp);
    if (path.dirname(owned)!==base || !path.basename(owned).startsWith('sp02-integration-')) throw Error('unexpected work directory');
    await rm(owned,{recursive:true,force:true,maxRetries:4,retryDelay:300});
  }
}

await main();
