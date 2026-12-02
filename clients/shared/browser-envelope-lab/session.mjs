// Launch the two real extensions in fresh profiles using the SP01 browser harness.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash,randomUUID} from 'node:crypto';
import {access,mkdir,mkdtemp,readFile,realpath,rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {open,until} from '../lifecycle/browser.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here,'../../..');
export const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const json = async name => JSON.parse(await readFile(name,'utf8'));
const expectedAnswers = 'f2a2251e13251829dc995c2a06b58a95ec9f1049dea1ee53f779d0f9168093e4';

export async function loadFixtures() {
  const history = path.join(repo,'test-fixtures/vault-history');
  const evidence = path.join(repo,'docs/reports/sp02-01/run-01');
  const published = await json(path.join(evidence,'evidence.json'));
  const text = (await readFile(path.join(history,'review/answers.json'),'utf8')).replace(/\r\n/g,'\n');
  assert.equal(digest(text),expectedAnswers);
  const answers = JSON.parse(text);
  const cases = {};
  for (const snapshot of ['S1','L']) {
    const original = path.join(history,'snapshots',snapshot);
    const state = await json(path.join(original,'vault.json'));
    const attachment = await readFile(path.join(original,'attachment.bin'));
    const record = state.items.P3;
    const source = {fields:[record.type,record.title,record.fields.username,record.fields.password,record.fields.url],
      attachment:[...attachment]};
    const [revision,answerPassword] = answers.stages[snapshot].live.P3;
    const login = answers.logins.P3;
    const expectedItem = {id:'P3',revision,attachmentId:'att-01',attachmentLength:answers.fixed.attachments['att-01'].length,
      recordSha256:digest(JSON.stringify(['login',login.title,login.username,answerPassword,login.url])),
      attachmentSha256:digest(Buffer.from(answers.attachmentHex,'hex')),title:login.title,username:login.username};
    for (const candidate of ['A','B']) {
      const name = candidate+'-'+snapshot+'-daily.json';
      const vectorText = (await readFile(path.join(evidence,'vectors',name),'utf8')).replace(/\r\n/g,'\n');
      const vectorSha256 = digest(vectorText);
      assert.equal(vectorSha256,published.vectorDigests[name]);
      const expected = {candidate,snapshot,revision,deployment:'deploy-fixture',owner:answers.fixed.ownerId,
        vault:answers.fixed.vaultId,vaultGeneration:1};
      cases[candidate+'-'+snapshot] = {seed:JSON.parse(vectorText),source,expected,expectedItem,vectorSha256};
    }
  }
  return cases;
}

// Export a narrowly scoped asynchronous call from a real installed extension page.
// The older Firefox harness JSON-serializes a synchronous page evaluation. Poll
// settled results by unique task ID so simultaneous calls cannot replace each other.
async function call(browser, method, args, namespace='envelopeLab') {
  const id = JSON.stringify(randomUUID());
  const literal = JSON.stringify(args);
  await browser.evaluate('(() => { const tasks = globalThis.envelopeTasks ??= new Map();' +
    'Promise.resolve(globalThis['+JSON.stringify(namespace)+']['+JSON.stringify(method)+'](...'+literal+')).then(value => tasks.set('+id+', {value}),' +
    'error => tasks.set('+id+', {error:String(error.stack || error)})); return true; })()');
  try {
    const reply = await until(() => browser.evaluate('globalThis.envelopeTasks.get('+id+') ?? null'),method,60000);
    if (reply.error) throw new Error(reply.error);
    return reply.value;
  } finally { await browser.evaluate('globalThis.envelopeTasks.delete('+id+')'); }
}

export async function withBrowsers(run, {localIngress=false}={}) {
  const binaries = {
    chrome:process.env.KAGISHIRO_CHROME || 'C:/Program Files/Google/Chrome/Application/chrome.exe',
    firefox:process.env.KAGISHIRO_FIREFOX || 'C:/Program Files/Mozilla Firefox/firefox.exe',
  };
  for (const binary of Object.values(binaries)) await access(binary);
  const fixtures = await loadFixtures();
  const tempParent = await realpath(os.tmpdir());
  const temp = await mkdtemp(path.join(tempParent,'kagishiro-envelope-'));
  const build = path.join(temp,'build');
  const drivers = {};
  const transports = [];
  try {
    execFileSync('python',['-B',path.join(here,'build.py'),build,...(localIngress ? ['--local-ingress'] : [])],{windowsHide:true});
    const endpoints = {};
    for (const [name, binary] of Object.entries(binaries)) {
      const profile = path.join(temp,name+'-profile');
      await mkdir(profile);
      const b = drivers[name] = await open({browser:name,binary,build},profile);
      await until(() => b.evaluate('Boolean(globalThis.envelopeLab)'),name+' extension module');
      const identity = await b.evaluate('({id:(globalThis.browser ?? chrome).runtime.id, origin:location.origin,' +
        'version:(globalThis.browser ?? chrome).runtime.getManifest().version,brands:navigator.userAgentData?.brands ?? [],ua:navigator.userAgent})');
      assert.equal(identity.id,b.id);
      assert.equal(identity.origin,b.origin);
      assert.equal(identity.version,'0.2.0');
      if (name === 'chrome') assert(identity.brands.some(x => x.brand === 'Google Chrome'));
      else assert(identity.ua.includes('Firefox/'));
      const device = name === 'chrome' ? 'device-a' : 'device-b';
      const peer = name === 'chrome' ? 'firefox' : 'chrome';
      const peerDevice = name === 'chrome' ? 'device-b' : 'device-a';
      const archive = path.join(build,(name === 'chrome' ? 'chromium' : 'firefox')+'.zip');
      endpoints[name] = {
        environment:{browser:name,version:b.version,device,originScheme:new URL(b.origin).protocol,
          packageVersion:identity.version,packageSha256:digest(await readFile(archive)),install:b.install,isolatedProfile:true},
        async write(candidate,snapshot='L') {
          const {seed,expected,source} = fixtures[candidate+'-'+snapshot];
          const v = await call(b,'write',[seed,expected,device,source]);
          if (candidate === 'B') {
            // Both previously authorized devices refresh their OWN wrapping slot.
            // The writer never receives the other device's material.
            v.daily[peerDevice] = await call(drivers[peer],'wrapForReader',[seed,expected,peerDevice,v]);
          }
          return v;
        },
        async read(candidate,v,{snapshot='L',fault=''}={}) {
          if (!['','wrong-vault','wrong-key'].includes(fault)) throw new Error('Unknown fixture fault');
          return call(b,'read',[v,fixtures[candidate+'-'+snapshot].expected,device,fault]);
        },
      };
      if (localIngress) {
        await until(() => b.evaluate('Boolean(globalThis.interopIngress)'),name+' ingress module');
        const {openTransport} = await import('../local-transport/transport.mjs');
        const transport = await openTransport(identity.origin);
        transports.push(transport);
        const invoke = (method,...args) => call(b,method,args,'interopIngress');
        await invoke('connect',transport.url,transport.proof);
        endpoints[name].ingress = {
          trust: (origin,caPem) => transport.trust(origin,caPem),
          identity: () => invoke('identity'),
          dpop: (...args) => invoke('dpop',...args),
          request: (...args) => invoke('request',...args),
        };
      }
    }
    return await run({...endpoints,fixtures});
  } finally {
    try { await Promise.all([...Object.values(drivers).map(browser => browser.close()), ...transports.map(t => t.close())]); }
    finally {
      const owned = await realpath(temp);
      if (path.dirname(owned) !== tempParent || !path.basename(owned).startsWith('kagishiro-envelope-')) {
        throw new Error('Unexpected temporary profile root');
      }
      await rm(owned,{recursive:true,force:true,maxRetries:5,retryDelay:300});
    }
  }
}
