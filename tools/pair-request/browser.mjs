// Drives the visible SP04 editor, local Portal and SP05-01 trusted extension page.
import assert from 'node:assert/strict';
import {createInterface} from 'node:readline';
import {open,until} from '../../clients/shared/lifecycle/browser.mjs';
import {actions} from '../../clients/shared/vault-editor/ui-test.mjs';

let browser,spec,ui,item,master,token,device;
const scanSamples = new Map();
const literal=JSON.stringify;
async function navigatePair(){
 await browser.evaluate("location.href='pair.html'; true");
 await until(()=>browser.evaluate("document.querySelector('#out')?.textContent==='ready'"),'pair-page',35000);
 device=await browser.evaluate("document.querySelector('#identity').textContent");
 await browser.evaluate('(()=>{const base='+literal(spec.origin)+';const send=window.fetch;window.pairScan=[];window.fetch=(url,opts)=>{'+
  'if(typeof url==="string"&&url.startsWith(base+"/pair/")&&opts){const h=opts.headers||{},b=JSON.parse(opts.body||"{}"),r=b.response||{};'+
  'for(const [group,v] of Object.entries({proof:h.DPoP,token:h.Authorization?.split(" ")[1],ke3:r.ke3,transactionMAC:r.transactionMAC,deviceSignature:r.deviceSignature,pairBinding:b.binding}))'+
  'if(typeof v==="string"&&v.length>24)window.pairScan.push([group,v]);}'+
  'const reply=send.call(window,url,opts);if(url!==base+"/token")return reply;'+
  'return reply.then(async r=>{if(r.ok){const b=await r.clone().json();if(b.access_token)window.pairScan.push(["issuedAtTokenEndpoint",b.access_token]);}return r;});};return true})()');
}
async function harvest(){
 for(const [group,v] of await browser.evaluate("window.pairScan||[]")){
  if(!scanSamples.has(group))scanSamples.set(group,new Set());scanSamples.get(group).add(v);
 }
}
async function portalCode(codes) {
 return browser.formPage(spec.origin+'/',async e=>{
  await until(()=>e('document.querySelector("form")?.action'),'portal');
  await e('(()=>{const f=document.querySelector("form");for(const [k,v] of Object.entries('+literal({ownerCode:codes.ownerCode,mfaCode:codes.mfaCode,device})+'))f.elements[k].value=v;f.requestSubmit();return true})()');
  const reply=await until(async()=>{try{return JSON.parse(await e("document.querySelector('#portal-result')?.textContent"));}catch{return null;}},'portal-result');
  assert.equal(reply.device,device);assert(reply.mfaVerified);
  return reply.connectionCode;
 });
}
async function click(id,values={}){
 await browser.evaluate('(()=>{const v='+literal(values)+';for(const k in v)document.getElementById(k).value=v[k];document.getElementById('+literal(id)+').click();return true})()');
 return until(async()=>{const t=await browser.evaluate("document.getElementById('out').textContent");try{return JSON.parse(t);}catch{return null;}},id,40000);
}
async function evaluate(expr){
 return browser.evaluate('(async()=>{const m=await import("./pair.js");try{return {value:await ('+expr+')}}catch(e){return {error:e.message}}})()');
}
async function openRole(role){
 browser=await open({browser:'chrome',binary:spec.chrome,build:spec.build,pinnedSpki:spec.pin},spec[role]);
 ui=actions(browser);
 device=await until(()=>ui.text('device'),'editor-identity');
 return {device,version:browser.version,extension:browser.origin};
}
async function command(c){
 switch(c.op){
 case 'init':
  spec=c;master=c.master;return openRole('owner');
 case 'seed':{
  const code=await portalCode(c.codes);
  await ui.unlock(master,code);
  await ui.enter(c.fields);await ui.click('save');await ui.wait('version','v1');
  await ui.click('pull');await ui.wait('primary','已從主庫拉取');
  const fields=await ui.read('Object.fromEntries(["title","site","username","password"].map(k=>[k,doc.getElementById(k).value]))');
  assert.deepEqual(fields,c.fields);item=await ui.text('item-id');await navigatePair();
  return {item,version:1,matched:Object.keys(fields).length};
 }
 case 'register': return click('register',{master,connection:await portalCode(c.codes)});
 case 'owner-control':{
  const r=await evaluate('m.ownerSession('+literal(master)+','+literal(await portalCode(c.codes))+')');
  assert.equal(typeof r.value,'string');token=r.value;
  // The access credential is held only in this synthetic driver's memory for the device-binding negative control.
  const out=await evaluate('m.post("material",{},true,'+literal(token)+')');
  assert(out.value.envelope.daily.owner.ciphertext);
  return {ownerCanReadWrap:true};
 }
 case 'new':await harvest();await browser.close();await openRole('candidate');await navigatePair();return {device,version:browser.version};
 case 'back-owner':await harvest();await browser.close();await openRole('owner');await navigatePair();return {device};
 case 'final-owner':{
  await harvest();await browser.close();await openRole('owner');
  await ui.unlock(master,await portalCode(c.codes));await ui.click('pull');await ui.wait('primary','已從主庫拉取');
  const fields=await ui.read('Object.fromEntries(["title","site","username","password"].map(k=>[k,doc.getElementById(k).value]))');
  assert.deepEqual(fields,c.fields);assert.equal(await ui.text('item-id'),item);
  return {item,version:await ui.text('version'),matched:Object.keys(fields).length,device};
 }
 case 'list':return click('list',{master,connection:await portalCode(c.codes)});
 case 'start': return click('start',{master:c.wrong?master+'!':master});
 case 'wrong-scope':return evaluate('m.start('+literal(master)+',{...'+literal(c.scope)+',deployment:"other-deployment"})');
 case 'confirm':return click('check-'+c.channel,{request:c.request,[c.channel]:c.code});
 case 'complete':case 'cancel':case 'status':return click(c.op,{request:c.request});
 case 'race':return evaluate('Promise.all([1,2,3,4].map(()=>m.post("complete",'+literal({request:c.request})+')))');
 case 'denials':{
  const selected=literal(item),old=literal(token),handle=literal(c.result);
  const out=await browser.evaluate('(async()=>{const {requestItem}=await import("./api.js");const {pendingDevice}=await import("./profile.js");'+
    'const {generateDevice}=await import("./identity.js");const {post}=await import("./pair.js");const dev=await pendingDevice(generateDevice);let rows=[];'+
    'for(const [kind,t] of [["pending-result",'+handle+'],["owner-token-other-key",'+old+']]){for(const method of ["GET","PUT"]){'+
    'const q=await requestItem(dev,t,'+selected+',method==="GET"?null:{operationId:crypto.randomUUID(),expectedVersion:1,ciphertext:"eA=="});rows.push({kind,method,status:q.status,reason:q.data.error,receivedCiphertext:!!q.data.ciphertext});}'+
    'try{await post("material",{},true,t);rows.push({kind,material:true});}catch(e){rows.push({kind,material:false,reason:e.message});}}return rows})()');
  assert(out.length===6 && out.every(r=>r.status===403&&!r.receivedCiphertext || r.material===false));
  return out;
 }
 case 'daily-only':return evaluate('m.post("complete",'+literal({request:c.request})+',true,'+literal(token)+')');
 case 'scan-samples':return Object.fromEntries([...scanSamples].map(([k,v])=>[k,[...v]]));
 case 'end':await browser.close();browser=null;return {closed:true};
 default:throw Error('unknown-driver-step');
 }
}
for await (const line of createInterface({input:process.stdin})){
 try{const c=JSON.parse(line);const value=await command(c);process.stdout.write(JSON.stringify({value})+'\n');}
 catch(e){process.stdout.write(JSON.stringify({error:e.message,at:e.stack?.split('\n')[1]?.slice(0,200)})+'\n');}
}
if(browser)await browser.close();
