import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {randomBytes,randomUUID} from 'node:crypto';
import {mkdir,mkdtemp,readFile,realpath,rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {open,until} from '../lifecycle/browser.mjs';
import {loadFixtures,digest} from '../browser-envelope-lab/session.mjs';
import {openTransport} from '../local-transport/transport.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const binaries = {
  chrome:process.env.KAGISHIRO_CHROME || 'C:/Program Files/Google/Chrome/Application/chrome.exe',
  firefox:process.env.KAGISHIRO_FIREFOX || 'C:/Program Files/Mozilla Firefox/firefox.exe',
};
async function endpoint(name,driver,build,fixture,transport) {
  const ext = await until(() => driver.evaluate('globalThis.firstDevice ? ({id:(globalThis.browser ?? chrome).runtime.id,'+
    'origin:location.origin,version:(globalThis.browser ?? chrome).runtime.getManifest().version}) : null'),name+' enrollment extension');
  assert.equal(ext.origin,driver.origin);
  assert.equal(ext.id,driver.id); assert.equal(ext.version,'0.3.0');
  const archive = path.join(build,(name === 'chrome' ? 'chromium' : 'firefox')+'.zip');
  const environment = {browser:name,version:driver.version,originScheme:new URL(driver.origin).protocol,
    packageVersion:ext.version,packageSha256:digest(await readFile(archive)),install:driver.install,isolatedProfile:true};
  const password = randomBytes(32).toString('base64url'); // synthetic input kept by the test user
  async function call(method,...args) {
    const id = JSON.stringify(randomUUID());
    await driver.evaluate('(() => { const tasks = globalThis.enrollmentTasks ??= new Map();'+
      'Promise.resolve().then(() => firstDevice['+JSON.stringify(method)+'](...'+JSON.stringify(args)+')).then('+
      'value => tasks.set('+id+',{value}),error => tasks.set('+id+',{error:error.name+" "+error.message})); return true; })()');
    try {
      const reply=await until(() => driver.evaluate('globalThis.enrollmentTasks.get('+id+') ?? null'),method,60000);
      if (reply.error) throw Error(reply.error);
      return reply.value;
    } finally { await driver.evaluate('globalThis.enrollmentTasks.delete('+id+')'); }
  }
  async function input(wrong=false) {
    const text = wrong ? randomBytes(32).toString('base64url') : password;
    await driver.evaluate('(() => { const field=document.getElementById("master");field.focus();field.value='+
      JSON.stringify(text)+';field.dispatchEvent(new Event("input",{bubbles:true}));return true;})()');
  }
  await call('connectBridge',transport.url,transport.proof);
  return {environment,trustTransport:(origin,ca) => transport.trust(origin,ca),
    publicDevice:(alt=false) => call('publicDevice',alt),
    enrolProof:(context,challenge,portal,alt=false) => call('enrolProof',context,challenge,portal,alt),
    dpop:(method,uri,token=null,alt=false) => call('dpop',method,uri,token,alt),
    deviceProof:(identity,action,request,challenge,payloadDigest,alt=false) =>
      call('deviceProof',identity,action,request,challenge,payloadDigest,alt),
    request:(url,options={}) => call('request',url,options),
    async initialize() { await input(); return call('initialize',fixture.source); },
    async unlock(envelope,{wrongPassword=false}={}) { await input(wrongPassword); return call('unlock',envelope); },
    lock:() => call('lock'),receive:envelope => call('receive',envelope)};
}

export async function withEnrollmentBrowsers(run) {
  const fixtures = await loadFixtures();
  const parent = await realpath(os.tmpdir());
  const temp = await mkdtemp(path.join(parent,'kagishiro-first-enrollment-'));
  const build=path.join(temp,'build'), drivers=[], transports=[], peers={};
  try {
    execFileSync('python',['-B',path.join(here,'build.py'),build],{windowsHide:true});
    for (const [name,binary] of Object.entries(binaries)) {
      const profile = path.join(temp,name+'-profile'); await mkdir(profile);
      const b = await open({browser:name,binary,build},profile); drivers.push(b);
      const transport = await openTransport(b.origin); transports.push(transport);
      peers[name] = await endpoint(name,b,build,fixtures['A-L'],transport);
    }
    return await run({...peers,fixtures});
  } finally {
    try {
      await Promise.all(drivers.map(b => b.close()));
    } finally {
      await Promise.all(transports.map(t => t.close()));
      const own = await realpath(temp);
      if (path.dirname(own) !== parent || !path.basename(own).startsWith('kagishiro-first-enrollment-')) {
        throw Error('unexpected-profile-root');
      }
      await rm(own,{recursive:true,force:true,maxRetries:5,retryDelay:300});
    }
  }
}
