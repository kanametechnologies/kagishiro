// Acceptance driver for native, isolated Chrome profiles. All HTTP calls stay on the trial loopback.
import assert from 'node:assert/strict';
import {writeFile} from 'node:fs/promises';
import {createInterface} from 'node:readline';
import {open,until} from '../../clients/shared/lifecycle/browser.mjs';

const browsers=new Map();
const json=JSON.stringify;
let spec;
function evaluate(role){return browsers.get(role).evaluate;}
async function ready(read){
 await until(()=>read("document.querySelector('#out')?.textContent==='ready'"),'trusted pairing page',40000);
}
async function portal(codes){
 const browser=browsers.get('A');
 const device=await browser.evaluate("document.querySelector('#identity').textContent");
 return browser.formPage(spec.origin+'/',async read=>{
  await until(()=>read('!!document.querySelector("form")'),'local portal');
  await read('(()=>{const f=document.querySelector("form");for(const [k,v] of Object.entries('+json({...codes,device})+
   '))if(f.elements[k])f.elements[k].value=v;f.requestSubmit();return true})()');
  return until(async()=>{const value=await read("document.querySelector('#portal-result')?.textContent");
   return value && JSON.parse(value).connectionCode;},'local login');
 });
}
async function values(read,obj){
 return read('(()=>{for(const [k,v] of Object.entries('+json(obj)+
  ')){const el=document.getElementById(k);el.value=v;el.dispatchEvent(new Event("input",{bubbles:true}));}return true;})()');
}
async function click(read,button,fields={}){
 await values(read,fields);
 const enabled=await read('(()=>{const el=document.getElementById('+json(button)+');if(el.disabled)return false;el.click();return true;})()');
 assert(enabled,button+' disabled');
 return until(async()=>{const text=await read("document.querySelector('#out').textContent");
  return text && JSON.parse(text);},button,30000);
}
async function ownerReview(read,c){
 return click(read,'owner-review',{request:c.request,master:c.wrongPassword?spec.master+'!':spec.master,
  connection:await portal(c.codes)});
}
async function run(c){
 const role=c.role||'A',read=evaluateIfReady(role);
 switch(c.op){
 case 'init':{
  spec=c;
  for(const key of ['A','B','C']){
   const browser=await open({browser:'chrome',binary:c.chrome,build:c.build,pinnedSpki:c.pin},c.paths[key]);
   browsers.set(key,browser);
   await until(()=>browser.evaluate("document.querySelector('#device')?.textContent"),'editor '+key,45000);
   await browser.evaluate("location.href='pair.html';true");await ready(browser.evaluate);
  }
  return Object.fromEntries(await Promise.all([...browsers].map(async([key,browser])=>[key,{
   browser:browser.version,device:await browser.evaluate("document.querySelector('#identity').textContent")}])));}
 case 'start':return click(read,'start',{master:spec.master,'pair-name':c.name});
 case 'channel':return click(read,'check-'+c.channel,{request:c.request,[c.channel]:c.code});
 case 'complete':return click(read,'complete',{request:c.request});
 case 'candidate':return click(read,'candidate-details',{request:c.request});
 case 'review':return ownerReview(read,c);
 case 'intent':return read('(async()=>{const m=await import("./pair.js");return await m.localApproval('+json(c.request)+')})()');
 case 'screen':{
  const contents=await read('({state:document.querySelector("#pair-state").textContent,details:document.querySelector("#pair-details").textContent,approveDisabled:document.querySelector("#owner-approve").disabled})');
  if(c.image){
   const visible=await read('(()=>{const el=document.querySelector("#pair-details");el.scrollIntoView({block:"center",behavior:"instant"});const r=el.getBoundingClientRect();return r.top>=0 && r.bottom<=innerHeight;})()');
   assert(visible,'all comparison fields must be in the capture viewport');
   await writeFile(c.image,Buffer.from(await browsers.get(role).screenshot(),'base64'),{flag:'wx'});
   contents.allComparisonRowsInViewport=true;
  }
  return contents;}
 case 'wrong-code':
  await values(read,{'observed-code':c.code});
  return {disabled:await read('document.querySelector("#owner-approve").disabled')};
 case 'decide':
  return click(read,'owner-'+c.decision,c.decision==='approve'?{'observed-code':c.code}:{});
 case 'locked-tab':
  await read('location.reload();true');await ready(read);
  return {locked:await read('document.querySelector("#owner-approve").disabled')};
 case 'token':
  await read('(async()=>{const m=await import("./pair.js");window.testSession=await m.ownerSession('+json(spec.master)+','+json(await portal(c.codes))+');return true})()');
  return {ownerAuthenticated:true};
 case 'changed':{
  const body={request:c.request,decision:'approve',binding:c.binding};
  return read('(async()=>{const m=await import("./pair.js");try{return await m.post("decide",'+json(body)+
   ',true,window.testSession)}catch(e){return {error:e.message}}})()');}
 case 'portal-only':{
  const code=await portal(c.codes);
  return read('(async()=>{const r=await fetch('+json(spec.origin+'/pair/decide')+
   ',{method:"POST",headers:{"Content-Type":"application/json",Authorization:'+json('Connect '+code)+
   '},body:'+json(json({request:c.request,decision:'approve',binding:c.binding}))+'});return {http:r.status,decision:(await r.json()).error}})()');}
 case 'vault-rights':
  return read('(async()=>{const {requestItem}=await import("./api.js"),{pendingDevice}=await import("./profile.js"),'+
   '{generateDevice}=await import("./identity.js"),{post}=await import("./pair.js");const dev=await pendingDevice(generateDevice),'+
   'h='+json(c.handle)+',id='+json(spec.item)+';const out={};for(const [k,v] of [["read",null],["write",{operationId:crypto.randomUUID(),expectedVersion:1,ciphertext:"eA=="}]]){'+
   'const r=await requestItem(dev,h,id,v);out[k]={http:r.status,received:!!r.data.ciphertext};}try{await post("material",{},true,h);out.material=true;}catch{out.material=false;}return out;})()');
 case 'two-tabs':{
  assert((await read("document.querySelector('#pair-details').textContent")).includes(c.code));
  return browsers.get('A').formPage(browsers.get('A').origin+'/pair.html',async second=>{
   await ready(second);
   const other=await ownerReview(second,{request:c.request,codes:c.otherCodes});
   assert.equal(other.code,c.code);
   return Promise.all([click(read,'owner-approve',{'observed-code':c.code}),
                       click(second,'owner-approve',{'observed-code':c.code})]);});}
 case 'end':
  await Promise.all([...browsers.values()].map(b=>b.close()));browsers.clear();return {closed:true};
 default:throw Error('unknown step');
 }
}
function evaluateIfReady(role){return browsers.has(role)?evaluate(role):null;}
try{
 for await(const line of createInterface({input:process.stdin})){
  try{process.stdout.write(json({value:await run(JSON.parse(line))})+'\n');}
  catch(e){process.stdout.write(json({error:e.message,at:e.stack?.split('\n')[1]})+'\n');}
 }
}finally{await Promise.all([...browsers.values()].map(b=>b.close()));}
