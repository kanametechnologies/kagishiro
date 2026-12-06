import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash,randomBytes} from 'node:crypto';
import {mkdtemp,readFile,rm,writeFile,access} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';
import {open,until} from '../../clients/shared/lifecycle/browser.mjs';
import {actions} from '../../clients/shared/vault-editor/ui-test.mjs';

const root=fileURLToPath(new URL('../../',import.meta.url));
const [name,output,port]=process.argv.slice(2);
const binaries={chrome:'C:/Program Files/Google/Chrome/Application/chrome.exe',firefox:'C:/Program Files/Mozilla Firefox/firefox.exe'};
if (!binaries[name] || !output || !/^\d{4,5}$/.test(port)) throw Error('verify.mjs chrome|firefox NEW_FILE LOOPBACK_PORT');
await access(output).then(()=>{throw Error('evidence file exists')},()=>{});
const rand=()=>randomBytes(18).toString('hex');
const sha=data=>createHash('sha256').update(data).digest('hex');
const project='kg-daily-'+randomBytes(8).toString('hex'), origin='https://127.0.0.1:'+port;
const image='kagishiro-sp04-local:ef40a320eef61e95';
const temp=await mkdtemp(path.join(os.tmpdir(),'kg-daily-'));
const build=path.join(temp,'editor'), profile=path.join(temp,'profile');
const master=rand(),known={title:'SP05-03 fixture',site:'https://fixture.invalid',username:rand(),password:rand()};
const evidence={story:'SP05-03',browser:name,project,origin,image,started:new Date().toISOString(),profiles:[],operations:[],controls:[],mfa:[],source:{}};
const T=2_000_000_000, day=86400;
let browser,ui,trust,device,item;
async function inputs() {
  const files=['core/auth/daily-policy/service.py','core/auth/daily-policy/policy.py','core/auth/daily-policy/compose.yaml','tools/daily-policy/build.py','tools/daily-policy/stack.py','tools/daily-policy/verify.mjs'];
  return Object.fromEntries(await Promise.all(files.map(async f=>[f,sha((await readFile(path.join(root,f),'utf8')).replaceAll('\r\n','\n'))])));
}
function stack(op,body={}) {
  return JSON.parse(execFileSync('python',['-B',path.join(root,'tools/daily-policy/stack.py'),image,port,project,op],
    {input:JSON.stringify(body),encoding:'utf8',windowsHide:true,maxBuffer:8*1024*1024}));
}
function control(body) {
  stack('daily-config',{device,...body});
  evidence.controls.push(body);
}
// Secrets remain within the ephemeral browser. Only the HTTP result, digest and
// receipt count leave the browser when replaying a legitimately issued session.
function instrument() {
  const oldFetch=window.fetch.bind(window); let current,probe=false,lastRead;
  window.fetch=async function(url,opts) {
    if(probe && opts?.headers) {
      const headers=new Headers(opts.headers);
      headers.set('X-Client-Clock','0');headers.set('X-Timezone','Pacific/Honolulu');headers.set('X-Boot-ID','self-asserted');
      opts={...opts,headers};
    }
    const reply=await oldFetch(url,opts);
    if(opts?.method==='GET' && /^\/items\/[^/]+$/.test(new URL(url).pathname))lastRead=new Headers(opts.headers).get('X-Lab-Run');
    if(new URL(url).pathname==='/token' && reply.ok) current=(await reply.clone().json()).access_token;
    return reply;
  };
  window.dailyRead=async function(id,spoof=false) {
    const {loadProfile}=await import('./profile.js'),{requestItem}=await import('./api.js');
    const p=await loadProfile();
    probe=spoof;
    try {
      const r=await requestItem(p.device,current,id);
      return {status:r.status,operation:lastRead,version:r.data.version??null,ciphertexts:Number(!!r.data.ciphertext),reason:r.data.error??null};
    } finally {probe=false;}
  };
  window.dailyAction=async function(route,body) {
    const {loadProfile}=await import('./profile.js'),{publicIdentity,signedJwt}=await import('./identity.js');
    const {b64,sha}=await import('./base.js'),{origin}=await import('./endpoint.js');
    const p=await loadProfile(),url=origin+route;
    const {jwk}=await publicIdentity(p.device);
    const proof=await signedJwt(p.device,{alg:'ES256',typ:'dpop+jwt',jwk},
      {htm:'POST',htu:url,jti:crypto.randomUUID(),iat:Math.floor(Date.now()/1000),ath:b64(await sha(new TextEncoder().encode(current)))});
    const r=await fetch(url,{method:'POST',headers:{Authorization:'DPoP '+current,DPoP:proof,'Content-Type':'application/json'},body:JSON.stringify(body)});
    return {status:r.status,result:await r.json()};
  };
  window.dailyPut=async function(id,password) {
    const {loadProfile}=await import('./profile.js'),{requestItem}=await import('./api.js');
    const {unlockVault,encryptItem}=await import('./keys.js');
    const p=await loadProfile(),key=await unlockVault(password,p);
    const fields={title:'second write',site:'https://fixture.invalid',username:'owner',password:'synthetic'};
    const ciphertext=await encryptItem(p,key,id,2,fields);
    const r=await requestItem(p.device,current,id,{operationId:crypto.randomUUID(),expectedVersion:1,ciphertext});
    return {status:r.status,reason:r.data.error??null,receiptVersion:r.data.version??null};
  };
}
async function invoke(expr) {
  await browser.evaluate('(()=>{delete window.dailyReturn;('+expr+').then(value=>window.dailyReturn={value},e=>window.dailyReturn={error:String(e)});return true})()');
  const r=await until(()=>browser.evaluate('window.dailyReturn??null'),'daily browser result');
  if(r.error)throw Error(r.error);return r.value;
}
async function launch() {
  browser=await open({browser:name,binary:binaries[name],build,pinnedSpki:trust.spki},profile);
  ui=actions(browser);
  await until(()=>ui.read('!doc.getElementById("unlock")?.disabled && doc.getElementById("device")?.textContent'),'device');
  const key=await ui.text('device'); if(device)assert.equal(key,device);else device=key;
  const snap=await ui.snapshot('browser-open');
  assert(!snap.unlocked && !snap.populated.length);
  evidence.profiles.push({device,extension:browser.origin,pid:browser.pid,version:browser.version,locked:true});
  await browser.evaluate('('+instrument+')()');
}
async function portal(label,method='GET',target='',invalid=false) {
  const codes=stack('codes');
  const values={...codes,device,intentMethod:method,intentItem:target};
  delete values.until;
  if(invalid)values.mfaCode='invalid-test';
  return browser.formPage(origin+'/',async evaluate=>{
    await until(()=>evaluate('document.querySelector("form")?.action'),'daily portal');
    assert(await evaluate('document.body.textContent.includes('+JSON.stringify(trust.deployment)+')'));
    await evaluate('(()=>{const f=document.querySelector("form");for(const [k,v] of Object.entries('+JSON.stringify(values)+'))f.elements[k].value=v;f.requestSubmit();return true})()');
    const data=await until(async()=>{try{return JSON.parse(await evaluate('document.getElementById("portal-result")?.textContent'));}catch{return null}},'MFA result');
    evidence.mfa.push({label,verified:data.mfaVerified===true,deviceMatched:data.device===device,intentMethod:method});
    if(invalid){assert(!data.connectionCode);return;}
    assert(data.mfaVerified && data.device===device && data.connectionCode);
    return data.connectionCode;
  });
}
async function login(label,method='GET',target='') {
  if(await ui.read('!doc.getElementById("workspace").hidden'))await ui.click('lock');
  await ui.unlock(master,await portal(label,method,target));
}
async function read(label,want,spoof=false,target=item) {
  const r=await invoke('window.dailyRead('+JSON.stringify(target)+','+spoof+')');
  evidence.operations.push({label,...r,clientHintsSent:spoof});
  assert.equal(r.status,want,label+': '+JSON.stringify(r));assert.equal(r.ciphertexts,Number(want===200),label);
  if(want===200)assert.equal(r.version,1);
}
async function action(label,route,want,body={}) {
  const r=await invoke('window.dailyAction('+JSON.stringify(route)+','+JSON.stringify(body)+')');
  evidence.operations.push({label,...r});assert.equal(r.status,want,label);
}
async function clockCase(mode,offset) {
  control({mode,clock:T,bootEvidence:null});
  await login(mode+'-login-'+offset);
  control({clock:T+offset});
  await read(mode+'-'+offset,offset<day?200:403,true);
}
async function epoch() {
  return invoke('(globalThis.browser??chrome).runtime.sendMessage("daily-background-witness")');
}
async function run() {
  evidence.source=await inputs();
  const {mkdir}=await import('node:fs/promises');
  await mkdir(profile);
  execFileSync('python',['-B',path.join(root,'tools/daily-policy/build.py'),build,origin],{windowsHide:true});
  trust=stack('start');
  assert.equal(trust.topology.backend.mode,'none');
  assert.equal(trust.topology.backend.image,'sha256:ef40a320eef61e95796a92d90d285003e19c53d81ac7dff1276a2fdbb5a19d1b');
  assert.deepEqual(trust.topology.gateway.bindings['8443/tcp'],[{HostIp:'127.0.0.1',HostPort:port}]);
  evidence.environment={deployment:trust.deployment,docker:trust.docker,topology:trust.topology,
    os:os.version(),testClock:'private Rancher management socket, seconds',bootProvider:'no OS attestation in extension',
    hostBootUtc:execFileSync('powershell.exe',['-NoProfile','-NonInteractive','-Command','(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString("o")'],{encoding:'utf8',windowsHide:true}).trim()};
  if(name==='firefox') execFileSync('python',['-B',path.join(root,'tools/sprint04-trial/firefox_trust.py'),profile,binaries.firefox],{input:trust.caPem,windowsHide:true});
  await launch();stack('daily-provision',{device,mode:'24h'});
  await login('initial-known-item');await ui.enter(known);await ui.click('save');await ui.wait('version','v1');
  item=await ui.text('item-id');evidence.item=item;await read('initial-actual-v1',200);
  control({mode:'boot',clock:T,bootEvidence:null});await login('unknown-bound-get','GET',item);
  await read('wrong-bound-item',403,false,'another-item');
  await read('unknown-fresh-one-read',200,true);await read('unknown-repeat',403,true);
  await login('unknown-bound-put','PUT');
  await ui.click('add');await ui.enter({...known,title:'scoped write fixture'});await ui.click('save');await ui.wait('version','v1');
  const newItem=await ui.text('item-id');assert.notEqual(item,newItem);
  evidence.operations.push({label:'unknown-fresh-one-write',version:1,item:newItem});
  const retryWrite=await invoke('window.dailyPut('+JSON.stringify(newItem)+','+JSON.stringify(master)+')');
  evidence.operations.push({label:'unknown-repeat-write',...retryWrite});assert.equal(retryWrite.status,403);assert.equal(retryWrite.receiptVersion,null);
  await read('unknown-write-cannot-read',403,true);

  // Independently track a test-controlled boot identifier, never supplied to the
  // web API. Keep this distinct from proof of the client operating system's boot.
  control({mode:'boot',clock:T,bootEvidence:'controlled-cycle-A'});await login('controlled-boot-A');
  await read('controlled-same-boot-first',200);await read('controlled-same-boot-second',200);
  const first=await epoch();
  await delay(75000);
  const second=await epoch();
  evidence.background={first,second,recreated:first!==second,method:'runtime challenge before and after 75s idle'};
  await read('background-witness-policy',200);
  control({bootEvidence:'controlled-cycle-B'});await read('controlled-new-boot-old-session',403,true);
  await login('controlled-boot-B');await read('controlled-new-boot-fresh',200);
  control({bootEvidence:null});await read('missing-boot-requests-new-mfa',403,true);
  const stopped=await browser.close();browser=null;
  assert.equal(stopped.exit.code,0);assert(!stopped.forcedByRunner);evidence.exit=stopped.exit;
  await launch();await portal('reopened-without-mfa','GET',item,true);
  const code=await portal('reopened-new-mfa','GET',item);
  await ui.unlock(master+'wrong',code,false);
  const wrong=await ui.snapshot('wrong-master-after-reopen');assert(!wrong.unlocked && !wrong.populated.length);
  await ui.unlock(master,code);await read('reopened-fresh-mfa-and-original-unlock',200);
  for(const mode of ['24h','per-use'])for(const offset of [day-1,day,day+1])await clockCase(mode,offset);
  for(const mode of ['24h','per-use']) {
    control({mode,clock:T});await login(mode+'-before-extra-events');
    control({clock:T+day-10});
    await action(mode+'-authorized-renew-check','/daily/renew-check',200);
    await action(mode+'-other-purpose-interactive-mfa','/daily/step-up',200,stack('codes'));
    // Unlock the existing wrapper locally; no Portal request or login can extend T.
    const wrapper=await invoke('(async()=>{const p=await (await import("./profile.js")).loadProfile();const key=await (await import("./keys.js")).unlockVault('+JSON.stringify(master)+',p);return {type:key.type,extractable:key.extractable}})()');
    evidence.operations.push({label:mode+'-local-wrapper-reopened',...wrapper});assert(!wrapper.extractable);
    stack('disconnect');
    const disconnected=await invoke('window.dailyRead('+JSON.stringify(item)+').then(()=>false,()=>true)');
    assert(disconnected);evidence.operations.push({label:mode+'-loopback-gateway-offline',connectionFailed:disconnected});
    control({clock:T+day});stack('reconnect');await read(mode+'-same-deadline-after-extra-events',403,true);
    await action(mode+'-expiry-renew-check','/daily/renew-check',403);
    await login(mode+'-genuinely-new-mfa');await read(mode+'-new-session-after-expiry',200);
  }
  control({mode:'24h',clock:T});await login('missing-time-before');control({clock:null});await read('missing-authority-time',403);
  control({clock:T+1});await read('missing-time-old-session-retired',403);await login('time-restored');await read('time-restored-fresh-login',200);
  control({clock:T});await read('authority-clock-rollback',403);
  control({mode:'per-use',clock:T+60});await login('early-logout-before');await action('early-logout','/daily/logout',200);
  await read('old-session-after-early-logout',403);await portal('immediate-new-login-without-mfa','GET',item,true);
  await login('immediate-new-login-fresh-mfa');await read('after-early-new-login',200);
  evidence.authority=stack('daily-evidence').events;
  for(const r of evidence.operations.filter(row=>row.operation)) {
    const match=evidence.authority.filter(e=>e.operation===r.operation);
    assert.equal(match.length,1,r.label+' unique authority decision');
    assert.equal(match[0].result.startsWith('allow'),r.status===200,r.label);
  }
  assert.equal(evidence.authority.filter(x=>x.event==='interactive-mfa').length,evidence.mfa.filter(x=>x.verified).length);
  const sessions=evidence.authority.filter(x=>x.event==='session-opened');
  assert.equal(new Set(sessions.map(x=>x.session)).size,sessions.length);
  evidence.factors={successfulDaily:evidence.mfa.filter(x=>x.verified).length,rejectedDaily:evidence.mfa.filter(x=>!x.verified).length,
    otherPurpose:evidence.authority.filter(x=>x.event==='other-purpose-mfa').length,sessions:sessions.length};
  assert.deepEqual(await inputs(),evidence.source,'source changed while running');
  evidence.packageSha256=sha(await readFile(path.join(build,name==='chrome'?'chromium.zip':'firefox.zip')));
  evidence.limits={physicalReboot:'not observed',sleepWake:'not observed',poweroffWallClock:'authority-gap simulation',
    background:evidence.background.recreated?'actual background instance changed':'not proven',refresh:'policy eligibility only'};
}
try {await run();} finally {
  try {if(browser)await browser.close();} finally {
    try {if(trust)evidence.cleanup=stack('end');} finally {
      if(path.dirname(temp)!==os.tmpdir() || !path.basename(temp).startsWith('kg-daily-'))throw Error('temporary path ownership');
      await rm(temp,{recursive:true,force:true,maxRetries:4,retryDelay:300});
    }
  }
}
evidence.finished=new Date().toISOString();
await writeFile(output,JSON.stringify(evidence,null,2)+'\n',{flag:'wx'});
console.log(name,project,evidence.factors,evidence.background.recreated);
