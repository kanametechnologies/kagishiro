// The write, lookup and backup responses come from the running trial. Only this disposable
// page can withhold a response after the real server returns it or set its pre-dispatch signal.
import assert from 'node:assert/strict';
import {createHash,randomBytes} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {writeFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {open,until} from '../../clients/shared/lifecycle/browser.mjs';

let input='';
for await(const part of process.stdin) input+=part;
const spec=JSON.parse(input);
const ctl=op=>JSON.parse(execFileSync('python',['-B',fileURLToPath(new URL('verify.py',import.meta.url)),'control',spec.stack,op],{encoding:'utf8',windowsHide:true}));
const web=spec.browser==='web', firefox=spec.browser==='firefox';
const binary=firefox?'C:/Program Files/Mozilla Firefox/firefox.exe':'C:/Program Files/Google/Chrome/Application/chrome.exe';
const browser=await open({browser:firefox?'firefox':'chrome',binary,build:spec.build,pinnedSpki:spec.pin,webUrl:web?spec.origin:null},spec.profile);
const j=s=>browser.evaluate(s), quote=JSON.stringify;
const g=id=>'document.getElementById('+quote(id)+')';
const text=id=>j(g(id)+'.textContent');
const click=id=>j('(()=>{const b='+g(id)+';if(b.hidden||b.disabled)throw Error("unavailable '+id+'");b.click();return true})()');
const enter=(id,x)=>j('('+g(id)+'.value='+quote(x)+',true)');
const wait=async(id,s)=>{try{await until(async()=>(await text(id)).includes(s),id+' '+s,40000);}
  catch(e){throw Error(e.message+'; visible '+await text(id));}};
const primary=web?'notice':'primary';
const master=randomBytes(24).toString('hex');
const hash=x=>createHash('sha256').update(x).digest('hex');
const events=[],views=[];
const evidence={browser:spec.browser,version:browser.version,install:browser.install,startedUtc:new Date().toISOString(),views,events};
function transport(){
  const actual=window.fetch.bind(window);
  const control={drop:false,offline:false,hold:null,pending:null,release:null,events:[]};
  const last=new Map();
  let lastPut;
  const nativeOnline=Object.getOwnPropertyDescriptor(Navigator.prototype,'onLine').get;
  Object.defineProperty(navigator,'onLine',{configurable:true,get:()=>control.offline?false:nativeOnline.call(navigator)});
  window.uiFault=control;
  window.fetch=async (url,options={})=>{
    const path=new URL(url,location.href).pathname, method=options.method||'GET';
    const answer=await actual(url,options);
    if(!path.includes('/items/'))return answer;
    const body=await answer.clone().json();
    const event={at:performance.now(),path,method,status:answer.status};
    if(method==='PUT'){
      const request=JSON.parse(options.body);
      Object.assign(event,{op:request.operationId,expected:request.expectedVersion,version:body.version,error:body.error});
      lastPut={id:path.split('/').at(-1),headers:options.headers,request};
      if(control.drop){control.drop=false;control.events.push({...event,delivered:false});throw new TypeError('disposable lost response');}
    }
    if(path.endsWith('/backup')){
      Object.assign(event,{source:body.sourceVersion,current:body.recoverableVersion,observed:body.observed});
      if(body.observed && body.sourceVersion===2 && body.recoverableVersion===1)last.set(body.id,body);
      if(control.hold===body.id && body.sourceVersion===2 && body.recoverableVersion===2){
        if(!control.pending){
          control.pending=true;
          await new Promise(resolve=>{control.release=resolve;});
          control.events.push({...event,delivered:true,delayed:true,deliveredAt:performance.now()});
          return new Response(JSON.stringify(body),{status:answer.status});
        }
        control.events.push({...event,delivered:false,replacedWithEarlierObservation:true});
        return new Response(JSON.stringify(last.get(body.id)),{status:200});
      }
    }
    control.events.push({...event,delivered:true});return answer;
  };
  control.compete=async()=>{
    const {id,request,headers}=lastPut,body={...request,operationId:crypto.randomUUID()};
    const token=new Headers(headers).get('Authorization');
    let code;
    if(token.startsWith('DPoP ')){
      const {requestItem}=await import('./api.js'),{loadProfile}=await import('./profile.js');
      code=(await requestItem((await loadProfile()).device,token.slice(5),id,body)).status;
    }else{
      code=(await fetch('/api/items/'+id,{method:'PUT',headers,body:JSON.stringify(body)})).status;
    }
    return {code,operationId:body.operationId};
  };
}
const instrument=()=>j('(()=>{('+transport.toString()+')();return true})()');
async function asyncBrowser(expr) {
  await j('(()=>{delete window.driverAnswer;('+expr+').then(v=>window.driverAnswer={v},()=>window.driverAnswer={failed:true});return true})()');
  const r=await until(()=>j('window.driverAnswer||null'),'browser result');
  assert(!r.failed);return r.v;
}
async function logIn(first=false){
  if(web){
    await until(()=>j('!'+g('enter')+'?.disabled && !!'+g('enter')),'web login ready');
    await enter('master',master);if(first)await enter('confirm',master);
    await click('enter');await until(()=>j('!'+g('desk')+'.hidden'),'web unlocked');
  }else{
    const device=await until(()=>text('device').catch(()=>null),'original device');
    const {ownerCode,mfaCode}=ctl('codes');
    const fields={ownerCode,mfaCode,device};
    const code=await browser.formPage(spec.origin+'/',async ev=>{
      await until(()=>ev('document.querySelector("form")?.action'),'Portal form');
      await ev('(()=>{const f=document.querySelector("form");for(const [k,v] of Object.entries('+quote(fields)+'))f.elements[k].value=v;f.requestSubmit();return true})()');
      return until(async()=>{
        const raw=await ev('document.getElementById("portal-result")?.textContent');
        if(!raw)return null;
        const reply=JSON.parse(raw);
        assert(reply.mfaVerified && reply.device===device,'Portal refused the test identity');
        return reply.connectionCode;
      },'Portal approved');
    });
    await enter('master',master);await enter('session',code);await click('unlock');await wait('state','已解鎖');
  }
}
async function settled(){await until(()=>j(web?'!'+g('editor')+'.inert':'!'+g('unlock')+'.disabled'),'editor idle');}
async function choose(id,title){
  await settled();
  if(web){
    await j('(()=>{const b=[...document.querySelectorAll(".item")].find(b=>b.firstChild.textContent==='+quote(title)+');b.click();return true})()');
  }else{
    await j('(()=>{const s='+g('items')+';s.value='+quote(id)+';s.dispatchEvent(new Event("change"));return true})()');
    await click('pull');await wait(primary,'已從主庫拉取');
  }
}
async function save(pw,{add=false,title='示範項目'}={}){
  await settled();
  if(add)await click('add');else if(web && await j('!'+g('edit')+'.hidden'))await click('edit');
  if(add){await enter('title',title);await enter('username','測試帳號');await enter('site','https://example.invalid');}
  await enter('password',pw);await click('save');await settled();
}
async function snapshot(label){
  const p=await text(primary), backup=await text('backup');
  views.push({label,primary:p,backup,recordVersion:await text(web?'revision':'version'),atUtc:new Date().toISOString()});
  console.error(spec.browser,label);
}
async function screen(){
  // All visible metadata are synthetic. Keep the application password control masked.
  assert.equal(await j(g('password')+'.type'),'password');
  await j('('+g('backup')+'.scrollIntoView({block:"center"}),true)');
  const raw=Buffer.from(await browser.screenshot(),'base64');
  await writeFile(spec.screen,raw,{flag:'wx'});evidence.screenSha256=hash(raw);
}
async function drain(){events.push(...await j('window.uiFault.events.splice(0)'));}
async function refresh(){
  await drain();
  const timeOrigin=await j('performance.timeOrigin');
  await j('(setTimeout(()=>location.reload(),0),true)');
  await until(async()=>{try{return (await j('performance.timeOrigin'))!==timeOrigin&&await j('document.readyState==="complete"');}catch{return false;}},'new document');
  await instrument();await logIn();
}
try {
  await until(()=>j('document.readyState==="complete" && !!document.getElementById('+quote(web?'enter':'unlock')+')'),'page loaded');
  await instrument();await logIn(true);
  await save(randomBytes(18).toString('hex'),{add:true});await wait(primary,web?'已保存':'主庫已保存');
  const main=ctl('source')[0][0];ctl('start-backup');await wait('backup','已備份 · 可還原 v1');await snapshot('baseline');
  evidence.siteChanges=await browser.formPage(spec.site+'/',async ev=>{
    await until(()=>ev('!!document.querySelector("form")'),'fixture form');
    await ev('(()=>{const f=document.querySelector("form");f.new.value='+quote(spec.sitePassword)+';f.requestSubmit();return true})()');
    await until(()=>ev('document.getElementById("accepted")?.textContent'),'site accepted');return 1;
  });
  ctl('disconnect');await save(spec.sitePassword);await wait('backup','可還原 v1');await wait('backup','主庫 v2');
  const primaryWrite=await j('window.uiFault.events.find(e=>e.method==="PUT"&&e.version===2&&e.delivered)');
  if(web){await click('reload');await wait(primary,'拉取');}else{await click('pull');await wait(primary,'已從主庫拉取');}
  evidence.primaryRead={item:main,version:2,expectedSha256:hash(spec.sitePassword),actualSha256:hash(await j(g('password')+'.value'))};
  assert.equal(evidence.primaryRead.actualSha256,evidence.primaryRead.expectedSha256);
  await wait('backup','超過五秒');
  evidence.riskObservationMsAfterWriteReply=(await j('performance.now()'))-primaryWrite.at;
  assert(evidence.riskObservationMsAfterWriteReply>=5000);
  await snapshot('AC01 pending v2, independently pulled new password');await screen();
  await save(randomBytes(18).toString('hex'),{add:true,title:'第二個項目'});
  await wait('backup','尚無可還原版本');await snapshot('AC01 new item without copy');
  await refresh();await choose(main,'示範項目');await wait('backup','可還原 v1');
  assert((await text('backup')).includes('若主庫遺失，新版本可能無法還原'));
  await snapshot('AC03 fresh login while v2 pending');
  await j('(window.uiFault.hold='+quote(main)+',true)');
  ctl('reconnect');
  await until(()=>j('!!window.uiFault.pending'),'signed v2 completion held at client',60000);
  evidence.readyWhileConfirmationHeld=ctl('reader');
  assert.equal(Object.keys(evidence.readyWhileConfirmationHeld.versions).length,3);
  assert(!(await text('backup')).startsWith('已備份'));await snapshot('AC03 destination has v2, confirmation withheld');
  await save(randomBytes(18).toString('hex'));await wait('backup','已備份 · 可還原 v3');
  await j('(window.uiFault.hold=null,window.uiFault.release(),true)');
  await until(()=>j('window.uiFault.events.some(x=>x.delayed)'),'late v2 delivered');
  assert.equal(await text('backup'),'已備份 · 可還原 v3');await snapshot('AC03 late v2 delivered after v3');
  await refresh();await choose(main,'示範項目');await wait('backup','已備份 · 可還原 v3');await snapshot('AC03 reverified v3 after another login');
  const before=ctl('source');
  evidence.attemptCounts={before:before.length};
  await j('(window.uiFault.offline=true,true)');await save('offline-test');await wait(primary,'未儲存');await snapshot('AC02 disconnected before dispatch');
  evidence.attemptCounts.writesDispatchedWhileOffline=await j('window.uiFault.events.filter(x=>x.method==="PUT").length');
  assert.equal(evidence.attemptCounts.writesDispatchedWhileOffline,0);
  await j('(window.uiFault.offline=false,true)');
  ctl('full');await save('capacity-test');await wait(primary,'未儲存');await snapshot('AC02 confirmed rollback');
  const afterFailure=ctl('source');
  assert.deepEqual(afterFailure,before);evidence.attemptCounts.afterFailedTransaction=afterFailure.length;ctl('normal');
  await j('(window.uiFault.drop=true,true)');
  await save(randomBytes(18).toString('hex'));await wait(primary,'儲存結果待確認');await snapshot('AC02 durable, write response lost');
  await refresh();await wait(primary,'儲存結果待確認');await click('retry');await wait(primary,'已查回原操作');await settled();
  assert.equal(ctl('source').length,before.length+1);await snapshot('AC02 queried original receipt after reload');
  ctl('full');await j('(window.uiFault.drop=true,true)');await save(randomBytes(18).toString('hex'));
  await wait(primary,'儲存結果待確認');ctl('normal');await click('retry');await wait(primary,'可重送原操作');await settled();
  await snapshot('AC02 no receipt and original predecessor remains');
  await click('retry');await wait(primary,web?'已保存':'主庫已保存');await settled();
  assert.equal(ctl('source').length,before.length+2);await snapshot('AC02 exact original retry committed');
  ctl('full');await j('(window.uiFault.drop=true,true)');await save(randomBytes(18).toString('hex'));await wait(primary,'儲存結果待確認');
  ctl('normal');evidence.competing=await asyncBrowser('window.uiFault.compete()');assert.equal(evidence.competing.code,200);
  await click('retry');await wait(primary,'前版衝突');await settled();await snapshot('AC02 previous revision conflict, competing operation owns v6');
  evidence.sourceRows=ctl('source');await drain();
  assert.equal(evidence.sourceRows.length,before.length+3);
  assert.equal(new Set(evidence.sourceRows.map(r=>r[2])).size,evidence.sourceRows.length);
  await until(()=>{const inv=ctl('reader');if(Object.keys(inv.versions).length!==evidence.sourceRows.length)return false;evidence.destination=inv;return true;},'destination catches up',45000);
  for(const [i,r] of evidence.sourceRows.entries())assert.equal(evidence.destination.versions[i+1].operation,r[2]);
  const retried=events.filter(e=>e.method==='PUT'&&e.status===503&&e.delivered===false)
    .find(f=>events.some(e=>e.method==='PUT'&&e.op===f.op&&e.status===200));
  assert(retried && evidence.sourceRows.filter(r=>r[2]===retried.op).length===1);
  evidence.retriedOperation=retried.op;
  const late=events.find(e=>e.delayed);
  assert(late && events.some(e=>e.path===late.path&&e.current===3&&e.at<late.deliveredAt));
  evidence.siteCountAfterRetries=(await (await fetch(spec.site+'/count')).json()).accepted;
  assert.equal(evidence.siteCountAfterRetries,1);
  assert(!JSON.stringify(evidence).includes(spec.sitePassword));
  evidence.checks={AC01:'pass',AC02:'pass',AC03:'pass'};evidence.finishedUtc=new Date().toISOString();
} finally {await browser.close();}
console.log(JSON.stringify(evidence));
