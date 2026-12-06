import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {randomBytes,createHash} from 'node:crypto';
import {mkdtemp,mkdir,readFile,writeFile,rm,access} from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {fileURLToPath} from 'node:url';
import {open,until} from '../../clients/shared/lifecycle/browser.mjs';
import {actions} from '../../clients/shared/vault-editor/ui-test.mjs';

const [name,output,port] = process.argv.slice(2);
const binaries={chrome:'C:/Program Files/Google/Chrome/Application/chrome.exe',firefox:'C:/Program Files/Mozilla Firefox/firefox.exe'};
assert(binaries[name] && /^\d{4,5}$/.test(port) && output);
await access(output).then(()=>{throw Error('output exists');},()=>{});
const root=fileURLToPath(new URL('../../',import.meta.url)), origin='https://127.0.0.1:'+port;
const temp=await mkdtemp(path.join(os.tmpdir(),'kg-handoff-')), build=path.join(temp,'packages');
const random=()=>randomBytes(20).toString('hex'), sha=v=>createHash('sha256').update(v).digest('hex');
const project='kg-handoff-'+randomBytes(8).toString('hex'), image='kagishiro-sp04-local:ef40a320eef61e95';
const master=random(),password=random(),T=2000000000;
const evidence={story:'SP05-04',project,image,origin,os:os.version(),started:new Date().toISOString(),dailyLogins:0,cases:[],source:{}};
const sourceFiles=['tools/daily-policy/handoff.mjs','tools/daily-policy/stack.py','core/auth/daily-policy/controls.yaml',
  'core/auth/daily-policy/controls_service.py','core/auth/daily-policy/service.py','core/auth/daily-policy/policy.py',
  ...['controls.js','controls.html','receiver.js','receiver.html'].map(s=>'clients/shared/daily-controls/'+s),
  ...['editor.js','build.py','connect.js','keys.js','profile.js'].map(s=>'clients/shared/vault-editor/'+s)];
async function sources(){return Object.fromEntries(await Promise.all(sourceFiles.map(async f=>[f,sha((await readFile(path.join(root,f),'utf8')).replaceAll('\r\n','\n'))])));}
function python(script,args,stdin='') {
  return execFileSync('python',['-B',path.resolve(root,script),...args],{input:stdin,encoding:'utf8',windowsHide:true,maxBuffer:8*1024*1024});
}
const stack=(op,body={})=>JSON.parse(python('tools/daily-policy/stack.py',[image,port,project,op],JSON.stringify(body)));
let trust,first,peer,ui,device,peerKey,item;
async function startBrowser(browser,dir,packageDir=build,reopen=false) {
  const profile=path.join(temp,dir);
  if(!reopen)await mkdir(profile);
  if(browser==='firefox' && !reopen) python('tools/sprint04-trial/firefox_trust.py',[profile,binaries.firefox],trust.caPem);
  const b=await open({browser,binary:binaries[browser],build:packageDir,pinnedSpki:trust.spki},profile);
  await until(()=>actions(b).text('device'),'ready device');return b;
}
function observer(){
  const actual=window.fetch.bind(window);
  const observations=window.observedRequests=[];
  window.fetch=async function(url,options) {
    const result=await actual(url,options),route=new URL(url).pathname;
    if(route==='/token' && result.ok) window.localTestToken=(await result.clone().json()).access_token;
    if(route.startsWith('/policy/')) {
      const req=JSON.parse(options.body), reply=await result.clone().json();
      observations.push({route,status:result.status,operation:reply.id??req.id??reply.operation??null,reason:reply.error??null});
    }
    return result;
  };
  // Local control uses the already-issued sender-bound token and a genuine device signature.
  window.policyPOST=async function(route,body,device) {
    const {publicIdentity,signedJwt}=await import('./identity.js');
    const {b64,sha}=await import('./base.js'),{origin}=await import('./endpoint.js');
    const {jwk}=await publicIdentity(device),url=origin+'/policy/'+route;
    const proof=await signedJwt(device,{alg:'ES256',typ:'dpop+jwt',jwk},{
      htm:'POST',htu:url,jti:crypto.randomUUID(),iat:Math.floor(Date.now()/1000),ath:b64(await sha(new TextEncoder().encode(window.localTestToken)))});
    const r=await fetch(url,{method:'POST',headers:{Authorization:'DPoP '+window.localTestToken,DPoP:proof,'Content-Type':'application/json'},body:JSON.stringify(body)});
    return {status:r.status,...await r.json()};
  };
}
async function evalAsync(b,expr) {
  await b.evaluate('(()=>{delete window.taskResult;('+expr+').then(value=>window.taskResult={value},e=>window.taskResult={err:String(e)});return true;})()');
  const r=await until(()=>b.evaluate('window.taskResult??null'),'extension result');
  if(r.err)throw Error(r.err);return r.value;
}
async function raw(route,body={}) {
  return evalAsync(first,'(async()=>{const p=await (await import("./profile.js")).loadProfile();return policyPOST('+JSON.stringify(route)+','+JSON.stringify(body)+',p.device)})()');
}
async function peerStatus() {
  return (await evalAsync(peer,'(async()=>policyPOST("status",{},await (await import("./profile.js")).pendingDevice()))()')).mode;
}
async function login(expected=true) {
  if(await ui.read('!doc.getElementById("workspace").hidden')) await ui.click('lock');
  const codes=stack('codes'), values={ownerCode:codes.ownerCode,mfaCode:codes.mfaCode,device};
  const code=await first.formPage(origin+'/',async evaluate=>{
    await until(()=>evaluate('document.querySelector("form")?.action'),'Portal');
    await evaluate('(()=>{const f=document.querySelector("form");for(const [k,v] of Object.entries('+JSON.stringify(values)+'))f.elements[k].value=v;f.requestSubmit();return true;})()');
    return until(async()=>{try{return JSON.parse(await evaluate('document.getElementById("portal-result")?.textContent')).connectionCode;}catch{return null;}},'login code');
  });
  await ui.unlock(master,code,expected);
  evidence.dailyLogins++;
  if(!expected)return;
  if(item){await ui.click('pull');await ui.wait('primary','已從主庫拉取');}
}
async function seen(){
  return ui.read('(()=>{const frame=doc.getElementById("daily-receiver").contentDocument;return {reveal:doc.getElementById("daily-visible").value,copy:Number(frame?.getElementById("copy")?.value??0),fill:Number(frame?.getElementById("fill")?.value??0),copied:frame?.getElementById("copy")?.dataset.sha256??null,filled:frame?.getElementById("fill")?.dataset.sha256??null,editorEmpty:doc.getElementById("password").value===""}})()');
}
const result=expected=>ui.wait('daily-result',expected);
async function begin(kind,target,prompt=true){
  await ui.action('get("daily-result").textContent=""');
  if(target)await ui.enter({'daily-next':target});
  await ui.click('daily-'+(kind==='switch'?'change':kind));
  if(prompt) {
    try { await result(prompt===true?'請重新輸入主密碼':prompt); }
    catch (error) {
      const env=await first.evaluate('({hidden:document.hidden,version:document.getElementById("version").textContent,receiver:!!document.getElementById("daily-receiver").contentDocument?.getElementById("copy"),last:observedRequests.slice(-3)})');
      throw Error(kind+' '+target+' '+error.message+' '+JSON.stringify(env));
    }
  }
}
async function confirm(value){
  if(value!==undefined)await ui.enter({'daily-password':value});
  await ui.click('daily-confirm');
}
async function opId() {return first.evaluate('window.observedRequests.filter(r=>r.route==="/policy/begin" && r.status===200).at(-1)?.operation');}
async function change(target){
  const before=await ui.text('daily-mode');
  await begin('switch',target,target==='per-use'?'檔位已套用':true);
  if(target!=='per-use'){
    await confirm(master);await result('請完成本次 MFA');
    const factors=stack('policy-inbox',{device});
    await ui.enter({'daily-owner':factors.ownerCode,'daily-factor':factors.mfaCode});
    await confirm();await result('檔位已套用');
  }
  assert.equal(await ui.text('daily-mode'),target);
  const other=await peerStatus();assert.equal(other,'24h');
  evidence.cases.push({case:'change',before,target,peer:other,operation:await opId()});
}
async function run(){
  evidence.source=await sources();
  python('clients/shared/vault-editor/build.py',[build,'--origin',origin,'--integrated','--daily-controls']);
  const legacy=name==='firefox',previousBuild=path.join(temp,'prior');
  if(legacy){
    const baseline='46b860e8ac54a8c74e64fd63e7794d740a34ef96';
    const archive=path.join(temp,'baseline.zip'),source=path.join(temp,'baseline');
    execFileSync('git',['-C',root,'archive','--format=zip','--output',archive,baseline,'--','clients'],{windowsHide:true});
    execFileSync('python',['-B','-m','zipfile','-e',archive,source],{windowsHide:true});
    python(path.join(source,'clients/shared/vault-editor/build.py'),[previousBuild,'--origin',origin,'--integrated']);
    evidence.priorEditor={sourceCommit:baseline,packageSha256:sha(await readFile(path.join(previousBuild,'firefox.zip')))};
  }
  trust=stack('start');
  assert.equal(trust.topology.backend.mode,'none');
  assert.deepEqual(trust.topology.gateway.bindings['8443/tcp'],[{HostIp:'127.0.0.1',HostPort:port}]);
  evidence.environment={engine:trust.docker,deployment:trust.deployment,topology:trust.topology};
  first=await startBrowser(name,'primary',legacy?previousBuild:build);
  const second=name==='chrome'?'firefox':'chrome';
  peer=await startBrowser(second,'peer');
  ui=actions(first);device=await ui.text('device');peerKey=await actions(peer).text('device');
  assert.notEqual(device,peerKey);
  evidence.browsers={primary:[name,first.version,device],peer:[second,peer.version,peerKey]};
  stack('daily-config',{device,clock:T,bootEvidence:'controlled-boot'});
  stack('daily-provision',{device,mode:'per-use'});stack('daily-provision',{device:peerKey,mode:'24h'});
  await first.evaluate('('+observer+')()');await peer.evaluate('('+observer+')()');
  await login();
  await ui.enter({title:'SP05 local fixture',site:'https://sample.invalid',username:'owner',password});await ui.click('save');await ui.wait('version','v1');
  item=await ui.text('item-id');evidence.item=item;
  if(legacy){
    await first.close();first=null;
    first=await startBrowser(name,'primary',build,true);ui=actions(first);
    assert.equal(await ui.text('device'),device);
    await first.evaluate('('+observer+')()');await login();
    const notice=await ui.text('daily-upgrade'),fingerprint=notice.match(/[A-Za-z0-9_-]{43}$/)?.[0];
    assert(fingerprint);assert.equal((await raw('status')).verifierReady,false);
    await begin('reveal');await confirm(master);await result('已拒絕');
    const bound=stack('policy-authorize-upgrade',{device,fingerprint});assert(bound.bound);
    const closed=await evalAsync(first,'(async()=>{const p=await (await import("./profile.js")).loadProfile();const r=await (await import("./api.js")).requestItem(p.device,window.localTestToken,'+JSON.stringify(item)+');return {status:r.status,delivered:!!r.data.ciphertext};})()');
    assert.deepEqual(closed,{status:403,delivered:false});
    await first.close();first=null;
    first=await startBrowser(name,'primary',previousBuild,true);ui=actions(first);
    await first.evaluate('('+observer+')()');await login(false);
    assert(!(await ui.snapshot('prior-client-refused')).unlocked);
    await first.close();first=null;
    first=await startBrowser(name,'primary',build,true);ui=actions(first);
    await first.evaluate('('+observer+')()');await login();
    assert((await raw('status')).verifierReady);
    evidence.cases.push({case:'existing-device-upgrade',sameDevice:true,originalItem:item,revision:1,
      cannotReleaseBeforeOwnerApproval:true,registeredPublicFingerprint:fingerprint,sessionBeforeUpgrade:closed,
      originalEditorAfterBinding:'locked following correct Portal login and Master Password',newEditorReadOriginal:true});
  }
  const grant=stack('policy-fixture',{device:peerKey,control:'seed-peer'});
  const exchange='(async()=>{const device=await (await import("./profile.js")).pendingDevice();const url='+JSON.stringify(origin+'/token')+';const proof=await (await import("./identity.js")).dpopProof(device,"POST",url);return (await fetch(url,{method:"POST",headers:{DPoP:proof,"Content-Type":"application/json"},body:'+JSON.stringify(JSON.stringify(grant))+'})).status;})()';
  assert.equal(await evalAsync(peer,exchange),200);assert.equal(await peerStatus(),'24h');
  await ui.click('pull');await ui.wait('primary','已從主庫拉取');assert((await seen()).editorEmpty);
  for(const kind of ['reveal','copy','fill']){
    for(const pass of [1,2]){
      await begin(kind);
      const before=await seen();assert(!before.reveal);
      await confirm(master);await result('已交付一次');
      const observed=await seen();assert(observed.editorEmpty);
      if(kind==='reveal') assert.equal(observed.reveal,password);
      else{assert.equal(observed[kind]-before[kind],1);assert.equal(observed[kind==='copy'?'copied':'filled'],sha(password));}
      const other=kind==='copy'?'fill':'copy';
      assert.equal(before[other],observed[other]);
      evidence.cases.push({case:kind,pass,operation:await opId(),recipientMatched:true,copy:observed.copy,fill:observed.fill,editorPasswordEmpty:true});
    }
  }
  for(const outcome of ['wrong-master','cancel','switch-tab','change-origin','expired']){
    console.log('Checking',outcome);
    await begin('copy');const op=await opId();
    if(outcome==='wrong-master'){await confirm(master+'wrong');await result('已拒絕');}
    if(outcome==='cancel'){await ui.click('daily-cancel');await result('已取消');}
    if(outcome==='switch-tab'){
      await first.formPage(origin+'/',async()=>{await until(()=>ui.read('doc.hidden'),'real tab switch');});
      await result('已取消');
      await evalAsync(first,'(async()=>{const tabs=(globalThis.browser??chrome).tabs;const t=await tabs.getCurrent();await tabs.update(t.id,{active:true});return true})()');
      await until(()=>ui.read('!doc.hidden'),'original trusted tab active');
    }
    if(outcome==='change-origin'){
      await ui.action('get("daily-receiver").src='+JSON.stringify(origin+'/health'));
      await result('已拒絕');
      assert(await ui.read('!doc.getElementById("daily-receiver").contentDocument?.getElementById("copy")'));
      await ui.action('get("daily-receiver").src="receiver.html"');
      await until(()=>ui.read('!!doc.getElementById("daily-receiver").contentDocument?.getElementById("copy")'),'new receiver');
    }
    if(outcome==='expired'){stack('daily-config',{clock:T+86400});await confirm(master);await result('已拒絕');}
    evidence.cases.push({case:outcome,operation:op,copy:(await seen()).copy,noneReleased:true});
  }
  stack('daily-config',{clock:T+86401});await login();
  await begin('switch','24h');
  let op=await opId();
  const missingMP=await raw('commit',{id:op});assert.equal(missingMP.status,403);
  await confirm(master);await result('請完成本次 MFA');
  const missingMFA=await raw('commit',{id:op});assert.equal(missingMFA.status,403);
  await ui.click('daily-cancel');assert.equal((await raw('status')).mode,'per-use');
  evidence.cases.push({case:'missing-master-then-missing-factor',operation:op,missingMaster:missingMP.status,missingFactor:missingMFA.status});
  await begin('switch','24h');await confirm(master);await result('請完成本次 MFA');op=await opId();
  const old=stack('policy-inbox',{device});await ui.click('daily-cancel');await result('已取消');
  const canceled=await raw('commit',{id:op,...old});assert.equal(canceled.status,403);
  await begin('switch','24h');await confirm(master);await result('請完成本次 MFA');
  const crossed=await raw('commit',{id:await opId(),...old});assert.equal(crossed.status,403);await ui.click('daily-cancel');
  evidence.cases.push({case:'cancel-and-other-operation-factors',canceled:canceled.status,otherOperation:crossed.status,mode:(await raw('status')).mode});
  await begin('switch','24h');await confirm(master);await result('請完成本次 MFA');
  const expired=stack('policy-inbox',{device});stack('daily-config',{clock:T+86462});
  await ui.enter({'daily-owner':expired.ownerCode,'daily-factor':expired.mfaCode});await confirm();await result('已拒絕');
  assert.equal((await raw('status')).mode,'per-use');evidence.cases.push({case:'expired-switch',mode:'per-use'});
  await change('24h');op=await opId();
  const retry=await raw('commit',{id:op});assert.equal(retry.duplicate,true);evidence.cases.push({case:'retry-success',operation:op,duplicate:true});
  await change('boot');await change('24h');
  stack('daily-config',{device,bootEvidence:null});await change('boot');
  await login();
  await begin('reveal',null,'請確認交付');await confirm();await result('已交付一次');
  assert.equal((await seen()).reveal,password);
  await begin('reveal',null,'請確認交付');await confirm();await result('已拒絕');
  evidence.cases.push({case:'unknown-boot-single-handoff',firstMatched:true,secondRefused:true});
  await change('24h');
  evidence.cases.push({case:'unknown-boot-fresh-login-switch',mode:(await raw('status')).mode,osBootEvidence:null});
  stack('daily-config',{device,bootEvidence:'controlled-boot'});
  async function tighten(from){
    // Keep a server-authorized pending handoff to query after another UI operation changes mode.
    const pending=await raw('begin',{kind:'reveal',item,version:1,target:randomBytes(18).toString('hex')+'/reveal'});
    assert.equal(pending.status,200);
    await change('per-use');
    const stale=await raw('release',{id:pending.id});assert.equal(stale.status,403);
    await begin('reveal');await confirm('');await result('已拒絕');
    await begin('reveal');await confirm(master);await result('已交付一次');assert.equal((await seen()).reveal,password);
    evidence.cases.push({case:'tighten-'+from,previousRelease:stale.status,requiresMaster:true});
  }
  await tighten('24h');await change('boot');await tighten('boot');
  for(const condition of ['missing-login-mfa','at-24h']){
    await change('boot');
    if(condition==='missing-login-mfa') stack('policy-fixture',{device,control:condition});
    else stack('daily-config',{clock:T+86462+86400});
    await change('per-use');await begin('reveal',null,'已拒絕');
    await login();await begin('reveal');await confirm(master);await result('已交付一次');
    evidence.cases.push({case:'after-tighten-'+condition,requiredNewLogin:true,deliveredAfterLogin:(await seen()).reveal===password});
  }
  await begin('switch','24h');await confirm(master);await result('請完成本次 MFA');
  const revoked=stack('policy-inbox',{device});stack('policy-fixture',{device,control:'revoke'});
  await ui.enter({'daily-owner':revoked.ownerCode,'daily-factor':revoked.mfaCode});await confirm();await result('已拒絕');
  evidence.cases.push({case:'revoked-before-commit',peerAfter:await peerStatus()});
  const backend=stack('policy-evidence');evidence.authority=backend;
  evidence.requests=await first.evaluate('window.observedRequests');
  assert.equal(backend.modes[device],'per-use');assert.equal(backend.modes[peerKey],'24h');
  const changes=evidence.cases.filter(c=>c.case==='change');assert.equal(backend.changes.length,changes.length);
  const allowed=new Set(backend.events.filter(e=>e.event==='handoff-authorized').map(e=>e.operation));
  for(const c of evidence.cases.filter(x=>x.pass))assert(allowed.has(c.operation));
  for(const c of evidence.cases.filter(x=>x.noneReleased))assert(!allowed.has(c.operation));
  assert.equal(backend.events.filter(e=>e.event==='interactive-mfa' && e.device===device).length,evidence.dailyLogins);
  assert.deepEqual(await sources(),evidence.source);
}
try {await run();}
finally {
  try {await Promise.all([peer?.close(),first?.close()]);}
  finally {
    try {if(trust)evidence.cleanup=stack('end');}
    finally {
      if(path.dirname(temp)!==os.tmpdir() || !path.basename(temp).startsWith('kg-handoff-'))throw Error('unexpected temp directory');
      await rm(temp,{recursive:true,force:true,maxRetries:4,retryDelay:300});
    }
  }
}
evidence.finished=new Date().toISOString();
await writeFile(output,JSON.stringify(evidence,null,2)+'\n',{flag:'wx'});console.log(name,project,evidence.cases.length);
