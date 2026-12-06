import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {randomBytes,createHash} from 'node:crypto';
import {mkdir,mkdtemp,readFile,rm,writeFile,realpath} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {open,until} from '../../clients/shared/lifecycle/browser.mjs';
import {actions,inspectBrowser} from '../../clients/shared/vault-editor/ui-test.mjs';

const root=fileURLToPath(new URL('../../',import.meta.url));
const [name,output,buildArg,portArg='18443',image='kagishiro-sp04-local:ef40a320eef61e95']=process.argv.slice(2);
const binaries={chrome:'C:/Program Files/Google/Chrome/Application/chrome.exe',firefox:'C:/Program Files/Mozilla Firefox/firefox.exe'};
if (!binaries[name] || !output || !buildArg) throw Error('verify.mjs chrome|firefox NEW_EVIDENCE PACKAGE_DIRECTORY [PORT] [LOCAL_IMAGE]');
const build=path.resolve(buildArg), origin='https://127.0.0.1:'+portArg;
const hex=data=>createHash('sha256').update(data).digest('hex');
const rand=()=>randomBytes(18).toString('hex');
const project='kg-int1-'+randomBytes(8).toString('hex');
function stack(op,input) {
  return JSON.parse(execFileSync('python',['-B',path.join(root,'tools/sprint04-trial/stack.py'),image,portArg,project,op],
    {encoding:'utf8',input:JSON.stringify(input??null),windowsHide:true,maxBuffer:8*1024*1024}));
}
const profile=await mkdtemp(path.join(await realpath(os.tmpdir()),'kagishiro-int1-'));
const report={story:'SP04-INT1',project,image,browser:name,origin,startedUTC:new Date().toISOString(),
  packageSha256:hex(await readFile(path.join(build,(name==='chrome'?'chromium':'firefox')+'.zip'))),
  pages:[],logins:[],views:[],epochs:[],browserTraffic:[],negative:[]};
const master=rand(),nonce=rand();
const v1={title:'測試-'+nonce,site:'https://'+nonce+'.invalid',username:'帳號-'+nonce,password:rand()};
const v2={...v1,password:rand()}, v3={...v1,password:rand()}, stale=rand();
const markers=[master,...Object.values(v1),v2.password,v3.password,stale];
report.expectedFieldsSha256=Object.fromEntries(Object.entries({v1,v2,v3}).map(([k,v])=>[k,hex(JSON.stringify(v))]));
let browser,ui,trust;

// Observation is local to this disposable extension page. Return counts, digests, public IDs and status only.
function instrument(markers,target=window) {
  const events=[], keys=[];
  const original=target.fetch.bind(target), importKey=target.crypto.subtle.importKey.bind(target.crypto.subtle);
  let lastToken, mutation;
  target.crypto.subtle.importKey=async function(format,bytes,alg,extractable,...rest) {
    if(format==='raw' && (alg==='HKDF'||alg?.name==='HKDF')) {
      if(extractable) throw Error('extractable wrapper');
      const raw=new Uint8Array(bytes);
      const b64=btoa(String.fromCharCode(...raw));
      keys.push([b64,b64.replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_'),Array.from(raw,b=>b.toString(16).padStart(2,'0')).join('')]);
    }
    return importKey(format,bytes,alg,extractable,...rest);
  };
  target.fetch=async function(url,options) {
    const headers=new Headers(options.headers), route=new URL(url).pathname;
    // INT1 counts owner item reads/writes. SP04-09 polls a separately authenticated status endpoint.
    if (options.method === 'GET' && /^\/items\/[A-Za-z0-9_-]+\/backup$/.test(route)) return original(url,options);
    if(route.startsWith('/items/') && !mutation) lastToken=headers.get('Authorization')?.slice(5);
    if(mutation==='session') headers.delete('Authorization');
    if(mutation==='proof') headers.delete('DPoP');
    const surfaces=[url,JSON.stringify([...headers]),options.body||''];
    const r=await original(url,{...options,headers});
    const body=await r.clone().json();
    surfaces.push(JSON.stringify(body));
    const e={path:route,method:options.method,status:r.status,op:headers.get('X-Lab-Run'),
      inputFields:Object.keys(JSON.parse(options.body||'{}')),replyFields:Object.keys(body),
      version:body.version,sha256:body.ciphertextSha256,ciphertextReceived:Number(typeof body.ciphertext==='string'),
      markerHits:markers.filter(m=>surfaces.some(s=>s.includes(m))).length,
      rawKeyEncodingHits:keys.filter(enc=>enc.some(m=>surfaces.some(s=>s.includes(m)))).length};
    events.push(e);
    return r;
  };
  target.intEvidence=()=>({events,nonExtractableHkdfImports:keys.length});
  target.intNegative=async function(kind,id) {
    const {requestItem}=await import('./api.js'),{loadProfile}=await import('./profile.js');
    const {device}=await loadProfile();
    if(!lastToken) throw Error('missing positive reference');
    mutation=kind;
    try {
      for(const body of [undefined,{operationId:crypto.randomUUID(),expectedVersion:2,ciphertext:btoa('negative-test')}])
        await requestItem(device,lastToken,id,body);
      return events.slice(-2);
    } finally {mutation=null;}
  };
}
async function pageCall(expr) {
  // Firefox BiDi serializes synchronous JSON values. Poll for the settled result.
  await browser.evaluate('(()=>{delete window.intReturn;('+expr+').then(value=>window.intReturn={value},()=>window.intReturn={failed:true});return true})()');
  const r=await until(()=>browser.evaluate('window.intReturn??null'),'browser operation');
  if(r.failed) throw Error('browser operation failed');
  return r.value;
}
async function start() {
  browser=await open({browser:name,binary:binaries[name],build,pinnedSpki:trust.leafSpki},profile);
  ui=actions(browser);
  await until(()=>ui.read('!doc.getElementById("unlock")?.disabled && !!doc.getElementById("device")?.textContent'),'extension ready');
  await browser.evaluate('('+instrument+')('+JSON.stringify(markers)+')');
  const page={pid:browser.pid,version:browser.version,extensionId:browser.id,origin:browser.origin,
    initial:await ui.snapshot('opened locked'),deviceJkt:await ui.text('device')};
  assert.equal(page.initial.unlocked,false); assert.deepEqual(page.initial.populated,[]);
  report.pages.push(page);
}
async function stop() {
  const traffic=await browser.evaluate('window.intEvidence()');
  assert(traffic.nonExtractableHkdfImports>0);
  assert(traffic.events.every(e=>e.markerHits===0 && e.rawKeyEncodingHits===0));
  report.browserTraffic.push(traffic);
  const process=await browser.close(); browser=null;
  assert.equal(process.exit.code,0); assert(!process.forcedByRunner);
  report.pages.at(-1).exit=process.exit;
}
async function login(invalid=false) {
  const codes=stack('codes'),device=await ui.text('device');
  const values={ownerCode:codes.ownerCode,mfaCode:invalid?'invalid':codes.mfaCode,device};
  return browser.formPage(origin+'/',async evaluate=>{
    await until(()=>evaluate('document.querySelector("form")?.action'),'Portal form');
    assert(await evaluate('document.body.textContent.includes('+JSON.stringify(trust.deployment)+')'));
    await evaluate('(()=>{const f=document.querySelector("form");for(const [k,v] of Object.entries('+JSON.stringify(values)+'))f.elements[k].value=v;f.requestSubmit();return true})()');
    const body=await until(async()=>{
      try {return JSON.parse(await evaluate('document.getElementById("portal-result")?.textContent'));} catch {return null;}
    },'Portal response');
    if(invalid) {assert(body.error);report.logins.push({wrongMfaRejected:true});return;}
    assert.equal(body.mfaVerified,true);assert.equal(body.device,device);assert(body.connectionCode);
    report.logins.push({owner:body.owner,mfaVerified:true,device});
    return body.connectionCode;
  });
}
async function view(label,expected) {
  const v=await ui.snapshot(label);
  assert.equal(v.fieldsSha256,hex(JSON.stringify(expected)),label);
  report.views.push(v); return v;
}
async function pull(label,fields) {
  const count=await browser.evaluate('window.intEvidence().events.length');
  await ui.click('pull');
  await until(async()=>await browser.evaluate('window.intEvidence().events.length')>count,'fresh GET response');
  await until(()=>ui.read('!doc.getElementById("pull").disabled'),'decrypt finished');
  await ui.wait('primary','已從主庫拉取');
  const traffic=await browser.evaluate('window.intEvidence().events');
  assert.equal(traffic.length,count+1);assert.equal(traffic.at(-1).method,'GET');assert.equal(traffic.at(-1).status,200);
  return view(label,fields);
}
function snapshot() {
  const data=stack('evidence',markers);
  assert(!markers.some(v=>JSON.stringify(data).includes(v)));
  return data;
}
try {
  trust=stack('start'); const {caPem,...deployment}=trust;
  assert.deepEqual(trust.state.counts,[0,0,0,0]);
  assert.equal(trust.topology.backend.mode,'none');
  assert.deepEqual(trust.topology.gateway.bindings,{'8443/tcp':[{HostIp:'127.0.0.1',HostPort:portArg}]});
  report.epochs.push(deployment);
  if(name==='firefox') execFileSync('python',['-B',path.join(root,'tools/sprint04-trial/firefox_trust.py'),profile,binaries.firefox],
    {input:caPem,windowsHide:true});
  await start();await login(true);await ui.unlock(master,await login());
  await ui.enter(v1);await ui.click('save');await ui.wait('version','v1');await ui.wait('primary','主庫已保存');
  const id=await ui.text('item-id');report.itemId=id;
  await pull('v1 read',v1);
  await ui.enter({password:v2.password});await ui.click('save');await ui.wait('version','v2');await pull('v2 read',v2);
  const identity=await inspectBrowser(browser);
  assert(!identity.devicePrivateExtractable && !identity.ownerKey.extractable);
  report.deviceBefore=identity;
  await stop();
  report.before=snapshot();
  console.log(name,'v1 and v2 verified, browser closed');
  assert.deepEqual(report.before.rows.map(r=>r.slice(0,2)),[[id,1],[id,2]]);
  const recreated=stack('rebuild');
  assert.equal(recreated.caPem,caPem);assert.equal(recreated.deployment,trust.deployment);
  delete recreated.caPem; report.epochs.push(recreated);
  for(const role of ['backend','gateway']) {
    assert.notEqual(trust.topology[role].container,recreated.topology[role].container);
    const byPath=mounts=>Object.fromEntries(mounts.map(m=>[m.path,m]));
    assert.deepEqual(byPath(trust.topology[role].mounts),byPath(recreated.topology[role].mounts));
  }
  await start();const code=await login();
  const beforeWrong=await browser.evaluate('window.intEvidence().events.length');
  await ui.unlock(master+'!',code,false);const wrong=await ui.snapshot('wrong master after rebuild');
  wrong.requestsSent=(await browser.evaluate('window.intEvidence().events.length'))-beforeWrong;
  assert.equal(wrong.requestsSent,0);
  assert(!wrong.unlocked);assert.deepEqual(wrong.populated,[]);report.views.push(wrong);
  await ui.unlock(master,code);assert.equal((await pull('recreated v2',v2))['item-id'],id);
  report.deviceAfter=await inspectBrowser(browser);assert.deepEqual(report.deviceAfter,identity);
  console.log(name,'original device and v2 verified after rebuild');
  for(const kind of ['session','proof','admission']) {
    if(kind==='admission') stack('close-admission');
    try {
      const pair=await pageCall('window.intNegative('+JSON.stringify(kind)+','+JSON.stringify(id)+')');
      assert.deepEqual(pair.map(e=>[e.method,e.status,e.ciphertextReceived]),[['GET',403,0],['PUT',403,0]]);
      assert.deepEqual(snapshot().rows,report.before.rows);
      report.negative.push({kind,pair,rowsUnchanged:true});
    } finally {if(kind==='admission')stack('open-admission');}
    await pull('restored '+kind,v2);
  }
  await browser.evaluate('(()=>{(globalThis.browser??chrome).tabs.create({url:location.href.split("#")[0]+"#peer"});return true})()');
  const peer=actions(browser,true);
  await until(()=>peer.read('doc.getElementById("device")?.textContent'),'peer ready');
  await peer.action('('+instrument+')('+JSON.stringify(markers)+',doc.defaultView)');
  await peer.unlock(master,await login());
  await peer.click('pull');await peer.wait('primary','已從主庫拉取');
  await peer.enter({password:v3.password});await peer.click('save');await peer.wait('version','v3');
  await ui.enter({password:stale});await ui.click('save');
  await until(async()=>['儲存失敗：版本衝突，請重新拉取','未儲存 · 前版衝突，請重新拉取'].includes(await ui.text('primary')),'stale predecessor rejected');
  report.conflictUi=await ui.text('primary');await pull('winner v3',v3);
  const peerTraffic=await peer.read('doc.defaultView.intEvidence()');
  assert(peerTraffic.events.every(e=>e.markerHits===0 && e.rawKeyEncodingHits===0));
  report.browserTraffic.push(peerTraffic);
  report.after=snapshot();
  assert.deepEqual(report.after.rows.slice(0,2),report.before.rows);assert.equal(report.after.rows.length,3);
  assert.equal(report.after.rows[2][1],3);
  assert.equal(report.after.receipts.filter(e=>e.status===409&&e.reason==='version-conflict').length,1);
  for(const period of [report.before,report.after]) {
    for(const receipt of period.receipts.filter(e=>e.status===200 && e.method==='PUT'))
      assert(period.rows.some(([id,v,op,sha])=>id===receipt.id && v===receipt.version && op===receipt.op && sha===receipt.ciphertextSha256));
  }
  await stop();
  for(const {events} of report.browserTraffic) for(const e of events.filter(e=>e.path.startsWith('/items/'))) {
    const receipts=[...report.before.receipts,...report.after.receipts];
    assert(receipts.some(r=>r.op===e.op && r.status===e.status && r.ciphertextSha256===e.sha256),'browser-to-storage correlation');
  }
} finally {
  try {if(browser) await browser.close();} finally {
    report.cleanup=stack('end');
    if(path.dirname(profile)!==await realpath(os.tmpdir()) || !path.basename(profile).startsWith('kagishiro-int1-')) throw Error('profile ownership');
    await rm(profile,{recursive:true,force:true,maxRetries:4,retryDelay:250});
  }
}
report.finishedUTC=new Date().toISOString();
await writeFile(output,JSON.stringify(report,null,2)+'\n',{flag:'wx'});
console.log(name,'PASS',project,report.itemId);
