import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { verifyTranscript } from '../../clients/shared/device-proof/verification/verify.mjs';
import { until, now } from '../../clients/shared/lifecycle/browser.mjs';

// Use a private CDP pipe so the browser has no public debugging listener.
function connect(proc) {
  const pending = new Map();
  let sequence = 0;
  let buffer = '';
  let closed = false;
  function disconnect() {
    closed = true;
    for (const finish of pending.values()) finish({error:{message:'Chrome disconnected'}});
  }
  proc.once('error', disconnect);
  proc.stdio[3].on('error', disconnect);
  proc.stdio[4].on('close', disconnect);
  proc.stdio[4].setEncoding('utf8');
  proc.stdio[4].on('data', chunk => {
    buffer += chunk;
    for (let end; (end = buffer.indexOf('\0')) !== -1;) {
      const msg = JSON.parse(buffer.slice(0, end));
      buffer = buffer.slice(end + 1);
      pending.get(msg.id)?.(msg);
    }
  });
  return (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    if (closed) { reject(new Error('Chrome pipe closed')); return; }
    const id = ++sequence;
    const finish = msg => {
      clearTimeout(timer);
      pending.delete(id);
      if (msg.error) reject(new Error(method + ': ' + msg.error.message));
      else resolve(msg.result);
    };
    const timer = setTimeout(() => finish({error:{message:'CDP timeout'}}), 15000);
    pending.set(id, finish);
    proc.stdio[3].write(JSON.stringify({id,method,params,sessionId}) + '\0');
  });
}

async function install(call, extension, version, product) {
  const { id } = await call('Extensions.loadUnpacked', {path:extension});
  const url = 'chrome-extension://' + id + '/index.html';
  const { targetId } = await call('Target.createTarget', {url});
  const { sessionId } = await call('Target.attachToTarget', {targetId,flatten:true});
  const command = (method, params) => call(method, params, sessionId);
  async function evaluate(expression) {
    const response = await command('Runtime.evaluate', {expression,awaitPromise:true,returnByValue:true});
    if (response.exceptionDetails) throw new Error('Extension evaluation failed: ' + response.exceptionDetails.text);
    return response.result.value;
  }
  await until(() => evaluate('document.readyState === "complete" && Boolean(document.querySelector("#deliver"))'), 'package UI');
  const environment = await evaluate(`({url:location.href,id:chrome.runtime.id,packageName:chrome.runtime.getManifest().name,
    packageVersion:chrome.runtime.getManifest().version,brands:navigator.userAgentData?.brands})`);
  assert.equal(environment.url, url);
  assert.equal(environment.id, id);
  assert.equal(environment.packageVersion, version);
  assert.equal(environment.packageName, version === '0.1.0' ? 'Kagishiro Device Proof Lab' : 'Kagishiro Lifecycle Lab');
  assert.ok(environment.brands?.some(x => x.brand === 'Google Chrome'), 'Expected Google Chrome runtime');
  return {evaluate, command, evidence:{...environment,product,targetId,installMethod:'Extensions.loadUnpacked',at:now()}};
}

const element = id => 'document.getElementById(' + JSON.stringify(id) + ')';
async function action(page, button, output) {
  const requestedAt = now();
  await page.evaluate('(() => {' + element(output) + '.textContent="";' + element(button) + '.click()})()');
  const response = await until(async () => {
    const text = await page.evaluate(element(output) + '.textContent');
    return text && JSON.parse(text);
  }, button + ' response');
  if (response.error) throw new Error(button + ': ' + response.error);
  return {requestedAt,observedAt:now(),response};
}

async function verifySource(page) {
  const issuedChallenges = [];
  const observed = [];
  const proofs = [];
  for (let i = 0; i < 2; i++) {
    const value = randomBytes(32).toString('base64url');
    issuedChallenges.push(value);
    await page.evaluate(element('challenge') + '.value=' + JSON.stringify(value));
    const {response,requestedAt,observedAt} = await action(page, 'prove', 'proof');
    assert.equal(response.challengeSource, 'verifier-input');
    proofs.push(response);
    observed.push({requestedAt,observedAt});
  }
  const transcript = {issuedChallenges,firstProof:proofs[0],proof:proofs[1]};
  const verification = (await verifyTranscript(transcript)).AC01;
  assert.equal(verification.passed, true, 'Fresh source proof failed the 01A verifier');
  return {...transcript,verification,observed,at:now()};
}

async function selectFile(page, file, workDir) {
  const requestedAt = now();
  const {root} = await page.command('DOM.getDocument', {});
  const {nodeId} = await page.command('DOM.querySelector', {nodeId:root.nodeId,selector:'#fixture'});
  assert.ok(nodeId, 'Expected file input');
  await page.command('DOM.setFileInputFiles', {nodeId,files:[file]});
  // Compute the digest from the browser's actual File, including when S1 and L share a basename.
  const selection = await until(() => page.evaluate(`(async () => {
    const file = document.querySelector('#fixture').files[0];
    if (!file || document.querySelector('#deliver').disabled) return false;
    const field = document.querySelector('#field');
    if (![...field.options].some(option => option.value === 'label')) return false;
    field.value = 'label';
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', await file.arrayBuffer()));
    return {name:file.name,size:file.size,field:field.value,sha256:[...digest].map(byte => byte.toString(16).padStart(2,'0')).join('')};
  })()`), 'selected P3 input');
  assert.equal(selection.name, path.basename(file));
  assert.equal(selection.field, 'label');
  const bytes = await readFile(file);
  assert.equal(selection.size, bytes.length);
  assert.equal(selection.sha256, createHash('sha256').update(bytes).digest('hex'));
  return {method:'DOM.setFileInputFiles',path:path.relative(workDir,file).split(path.sep).join('/'),
    requestedAt,observedAt:now(),...selection};
}

async function readA(page, file, workDir, snapshot, onEvent) {
  const fileInput = await selectFile(page, file, workDir);
  const beforeCount = Number(await page.evaluate(element('count') + '.value'));
  const {requestedAt,observedAt,response:receipt} = await action(page,'deliver','receipt');
  const afterCount = Number(await page.evaluate(element('count') + '.value'));
  // Emit an observed delivery before assertions so the execution counter also sees an unexpected receipt.
  if (Number.isSafeInteger(receipt.count)) await onEvent({type:'delivery',at:observedAt,caseId:'AC01',snapshot,receipt});
  assert.equal(receipt.count, beforeCount + 1);
  assert.equal(afterCount, receipt.count);
  assert.equal(receipt.itemId, 'P3');
  assert.equal(receipt.field, 'label');
  return {fileInput,requestedAt,observedAt,receipt,beforeCount,afterCount};
}

async function gate(page, button) {
  if (button === 'unlock') await page.evaluate(element('phrase') + '.value="sample-unlock"');
  const result = await action(page, button, 'gate');
  assert.equal(result.response.action, button);
  assert.equal(result.response.allowed, button === 'unlock');
  assert.ok(result.response.instance);
  return result;
}

async function readD(page, stage, onEvent) {
  const before = (await action(page,'inspect','snapshot')).response;
  const {requestedAt,observedAt,response:receipt} = await action(page,'deliver','receipt');
  const gate = JSON.parse(await page.evaluate(element('gate') + '.textContent'));
  const after = (await action(page,'inspect','snapshot')).response;
  const delta = after.count - before.count;
  if (delta > 0) await onEvent({type:'delivery',at:observedAt,caseId:'AC02',stage,receipt:after.lastReceipt});
  assert.ok(before.receiverId);
  assert.equal(before.receiverId, after.receiverId);
  assert.equal(gate.action, 'permit');
  assert.ok(!gate.error && gate.instance);
  if (stage === 'locked') {
    assert.equal(delta, 0);
    assert.equal(gate.allowed, false);
    assert.equal(receipt.denied, true);
    assert.equal(Object.hasOwn(receipt,'value'), false);
    assert.deepEqual(before.lastReceipt, after.lastReceipt);
  } else {
    assert.equal(delta, 1);
    assert.equal(gate.allowed, true);
    assert.deepEqual(after.lastReceipt, receipt);
    assert.equal(receipt.itemId, 'P3');
    assert.equal(receipt.field, 'label');
  }
  return {before,after,requestedAt,observedAt,receipt,gate,delta};
}

// The caller verifies the signed artifact set and isolates the source before invoking this entry point.
export async function runAcceptance({binary,workDir,aExtension,dExtension,s1File,latestFile,onEvent = () => {}}) {
  for (const entry of [binary,workDir,aExtension,dExtension,s1File,latestFile]) {
    assert.ok(path.isAbsolute(entry), 'Expected absolute browser, work directory, package and snapshot paths');
  }
  const profile = await mkdtemp(path.join(workDir,'int-chrome-'));
  const proc = spawn(binary, ['--headless=new','--remote-debugging-pipe','--enable-unsafe-extension-debugging',
    '--disable-background-networking','--disable-sync','--no-first-run','--no-default-browser-check',
    '--user-data-dir=' + profile,'about:blank'], {windowsHide:true,stdio:['ignore','ignore','ignore','pipe','pipe']});
  const spawned = new Promise((resolve,reject) => { proc.once('spawn',resolve); proc.once('error',reject); });
  const exited = new Promise(resolve => { proc.once('exit',resolve); proc.once('error',resolve); });
  const call = connect(proc);
  try {
    await spawned;
    await onEvent({type:'browser-start',at:now(),caseId:'AC01',pid:proc.pid});
    const {product} = await call('Browser.getVersion');
    const a = await install(call, aExtension, '0.1.0', product);
    const proof = await verifySource(a);
    const S1 = await readA(a, s1File, workDir, 'S1', onEvent);
    const L = await readA(a, latestFile, workDir, 'L', onEvent);
    assert.equal(S1.beforeCount, 0);
    assert.equal(S1.afterCount, L.beforeCount);
    const ac01 = {browser:a.evidence,proof,reads:{S1,L}};

    const d = await install(call, dExtension, '0.1.1', product);
    const fileInput = await selectFile(d, s1File, workDir);
    const unlock = await gate(d,'unlock');
    const baseline = await readD(d,'baseline',onEvent);
    const lock = await gate(d,'lock');
    const locked = await readD(d,'locked',onEvent);
    const reunlock = await gate(d,'unlock');
    const recovered = await readD(d,'recovered',onEvent);
    assert.equal(baseline.before.count, 0);
    assert.deepEqual(baseline.after, locked.before);
    assert.deepEqual(locked.after, recovered.before);
    assert.ok([lock.response,reunlock.response,baseline.gate,locked.gate,recovered.gate].every(x => x.instance === unlock.response.instance));
    const ac02 = {browser:d.evidence,fileInput,controls:{unlock,lock,reunlock},steps:{baseline,locked,recovered}};
    return {ac01,ac02};
  } finally {
    if (proc.pid && proc.exitCode === null && !proc.signalCode) {
      await call('Browser.close').catch(() => {});
      const ended = await Promise.race([exited.then(() => true),delay(5000,false,{ref:false})]);
      if (!ended) proc.kill();
    }
    await exited;
    if (path.dirname(profile) !== path.resolve(workDir) || !path.basename(profile).startsWith('int-chrome-')) throw new Error('Unexpected browser profile');
    await rm(profile, {recursive:true,force:true,maxRetries:8,retryDelay:250});
  }
}
