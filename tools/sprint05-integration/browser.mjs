import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {createInterface} from 'node:readline';
import {writeFile} from 'node:fs/promises';
import {command,roles,evaluate,portal,click} from '../pair-delivery/browser.mjs';
import {actions} from '../../clients/shared/vault-editor/ui-test.mjs';
import {until} from '../../clients/shared/lifecycle/browser.mjs';
import {policyStep} from './policy-matrix.mjs';
const lit=JSON.stringify, hash=s=>createHash('sha256').update(s).digest('hex');
let cfg;
function demand(r){if(r?.error)throw Error(r.detail||r.error);return r;}
async function management(c,b){
 const actor=await actions(b).text('device');
 return b.formPage(cfg.origin+'/manage',async (read,screenshot)=>{
  async function wait(phase,fn){
   try{return await until(fn,'Portal '+c.action+' '+phase,25000);}
   catch(e){throw Error(e.message+'; Portal status '+(await read('document.getElementById("status")?.textContent')??'loading'));}
  }
  await wait('page scripts',()=>read('document.readyState==="complete" && typeof document.getElementById("login")?.onsubmit==="function"'));
  await read('(()=>{const e=id=>document.getElementById(id);e("actor").value='+lit(actor)+';e("owner").value='+lit(c.codes.ownerCode)+';e("mfa").value='+lit(c.codes.mfaCode)+';e("login").requestSubmit();return true})()');
  await wait('Owner login',()=>read('!document.getElementById("desk").hidden'));
  async function submit(action,target){
   await wait(action+' challenge',()=>read('!!document.getElementById("challenge").value'));
   const intent=JSON.parse(await read('document.getElementById("challenge").value'));
   assert.equal(intent.device,actor);assert.equal(intent.origin,cfg.origin);assert.equal(intent.deployment,cfg.deployment);
   assert.equal(intent.action,action);assert.equal(intent.target,target);assert(intent.expires>Date.now()/1000);
   const proof=demand(await evaluate(b,'const intent='+lit(intent)+',p=await(await import("./profile.js")).loadProfile(),i=await import("./identity.js"), {jwk,jkt}=await i.publicIdentity(p.device);return i.signedJwt(p.device,{alg:"ES256",typ:"device-management+jwt",jwk},{iss:jkt,aud:intent.origin,iat:Math.floor(Date.now()/1000),exp:intent.expires,intent});'));
   await read('(()=>{document.getElementById("proof").value='+lit(proof)+';document.getElementById("submit").click();return true})()');
   await wait(action+' decision',()=>read('document.getElementById("status").textContent==="已取得權威結果"'));
  }
  await read('document.getElementById("list").click()');await submit('list','');
  if(c.action==='revoke'){
   await read('document.querySelector('+lit('tr[data-id="'+c.target+'"]')+').querySelectorAll("button")[1].click()');
   await read('document.getElementById("confirm").click()');await submit('revoke',c.target);
  }
  const raw=await read('JSON.stringify([...document.querySelectorAll("#events tr")].filter(r=>r.dataset.event).map(r=>({event:r.dataset.event,sequence:Number(r.cells[0].textContent),notification:r.cells[3].textContent,text:r.cells[4].textContent,paths:[...r.querySelectorAll(".paths")].map(e=>e.textContent)})))');
  const row=JSON.parse(raw).findLast(r=>r.paths.length===5);
  if(c.file && row){
   const cell='document.querySelector('+lit('tr[data-event="'+row.event+'"]')+').cells[4]';
   await read(cell+'.scrollIntoView({block:"center",inline:"nearest"})');
   const visible=JSON.parse(await read('JSON.stringify((()=>{const r='+cell+'.getBoundingClientRect();return {x:r.x,y:r.y,width:r.width,height:r.height,viewport:[innerWidth,innerHeight]}})())'));
   assert(visible.x>=0 && visible.y>=0 && visible.x+visible.width<=visible.viewport[0]+1 && visible.y+visible.height<=visible.viewport[1]+1,'Portal route column outside viewport');
   row.visibleRouteColumn=visible;
   await writeFile(c.file,Buffer.from(await screenshot(),'base64'));
  }
  return row||{event:null,text:"",paths:[]};
 });
}
function observe(){
 if(window.intWatcher)return;
 window.intWatcher=true;
 const native=window.fetch.bind(window);
 window.fetch=async(...args)=>{
  const r=await native(...args);
  if(new URL(args[0],location.href).pathname==='/token'&&r.ok)window.intTokens=await r.clone().json();
  return r;
 };
}
async function dispatch(c){
 if(c.op==='init'){cfg=c;return command(c);}
 const b=roles.get(c.role||'A'),a=actions(b);
 switch(c.op){
 case 'pair':{
  await command(c);
  await b.evaluate('(()=>{window.steps=[];const fetch0=window.fetch;window.fetch=async(...args)=>{const path=new URL(args[0],location.href).pathname;window.steps.push([path,"start"]);const r=await fetch0(...args);window.steps.push([path,r.status]);return r};return true})()');
  return true;
 }
 case 'offer':{
  try {return await command(c);}
  catch(e){throw Error(e.message+' network '+JSON.stringify(await b.evaluate('window.steps.slice(-18)')));}
 }
 case 'policy':return policyStep(c,{browser:b,actions:a},cfg);
 case 'revocation':return (await import('./revocation.mjs')).revocationStep(c,{browser:b,actions:a},cfg);
 case 'manage':return management(c,b);
 case 'unlock':
  if(await a.read('!doc.getElementById("workspace").hidden'))await a.click('lock');
  await b.evaluate('('+observe+')()');return command(c);
 case 'upgrade':return until(async()=>{const t=await a.text('daily-upgrade');return t?.match(/[A-Za-z0-9_-]{43}$/)?.[0]??null},'policy public fingerprint');
 case 'portal-denied':{
  const device=await b.evaluate('(document.querySelector("#identity")||document.querySelector("#device")).textContent');
  const denied=await b.formPage(cfg.origin+'/',async read=>{
   await until(()=>read('!!document.querySelector("form")'),'login');
   const inputs={device,ownerCode:c.codes.ownerCode,mfaCode:c.codes.mfaCode};
   await read('(()=>{const f=document.querySelector("form");for(const [k,v] of Object.entries('+lit(inputs)+'))f.elements[k].value=v;f.requestSubmit();return true})()');
   return until(()=>read('document.querySelector("#portal-result")?.textContent'),'decision');
  });
  const response=JSON.parse(denied);return {denied:!!response.error&&!response.connectionCode,device,reason:response.error};
 }
 case 'pending-attempt':return click(b,'complete',{request:c.request});
 case 'reject':{
  const r=demand(await click(b,'owner-review',{request:c.request,master:cfg.master,connection:await portal(b,c.codes)}));
  assert.equal(r.code,c.code);
  return click(b,'owner-reject',{'observed-code':c.code});
 }
 case 'try-receive':return click(b,'receive-key',{request:c.request,master:cfg.master,'delivery-approval':c.approval||'unapproved'},'delivery-out');
 case 'read-ui':{
  await a.action('get("primary").textContent=""');
  const r=await command({...c,op:'pull'});
  const checked=await policyStep({step:'handoff',kind:'reveal',outcome:'ok',withPassword:true,digest:c.expected},{browser:b,actions:a},cfg);
  assert.equal(r.fields.password,hash(''));r.fields.password=c.expected;r.handoff=checked.operation;
  return r;
 }
 case 'race-start':{
  const data=lit({item:c.item,fields:c.fields,op:c.operation});
  return demand(await evaluate(b,'const v='+data+', profile=await(await import("./profile.js")).loadProfile(),k=await import("./keys.js"),api=await import("./api.js");const key=await k.unlockVault('+lit(cfg.master)+',profile);const body={expectedVersion:1,operationId:v.op,ciphertext:await k.encryptItem(profile,key,v.item,2,v.fields)};window.commitRace=()=>api.requestItem(profile.device,window.intTokens.access_token,v.item,body).then(r=>({status:r.status,version:r.data.version,reason:r.data.error,operation:v.op}));return true;'));
 }
 case 'race-go':{
  const result=await Promise.all(['A','B'].map(role=>evaluate(roles.get(role),'return window.commitRace()')));
  return result.map(demand);
 }
 case 'dr-sign':return demand(await evaluate(b,'const p=await(await import("./profile.js")).loadProfile(),i=await import("./identity.js"),{jwk}=await i.publicIdentity(p.device);return i.signedJwt(p.device,{alg:"ES256",typ:"dpop+jwt",jwk},{htm:"GET",htu:'+lit(cfg.origin+c.path)+',iat:Math.floor(Date.now()/1000),jti:crypto.randomUUID()});'));
 case 'dr-open':return demand(await evaluate(b,'const r='+lit(c.row)+',p=await(await import("./profile.js")).loadProfile(),k=await import("./keys.js"),{hex,sha}=await import("./base.js");const key=await k.unlockVault('+lit(cfg.master)+',p);const values=await k.decryptItem(p,key,r.id,r.version,r.ciphertext);const fields={};for(const [name,value] of Object.entries(values))fields[name]=hex(await sha(new TextEncoder().encode(value)));return fields;'));
 default:return command(c);
 }
}
for await(const line of createInterface({input:process.stdin})){
 try{process.stdout.write(JSON.stringify({value:await dispatch(JSON.parse(line))})+'\n');}
 catch(err){process.stdout.write(JSON.stringify({error:err.message,at:err.stack?.split('\n')[1]})+'\n');}
}
for(const b of roles.values())await b.close();
