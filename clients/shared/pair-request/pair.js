import {origin} from './endpoint.js';
import {loadProfile,pendingDevice} from './profile.js';
import {generateDevice,publicIdentity,signedJwt} from './identity.js';
import {portal} from './connect.js';
import {signPolicyChange,unlockVault} from './keys.js';
import {wire,b64,sha,hex} from './base.js';
import {sameBinding,intent} from './approval-intent.js';

const view=id=>document.getElementById(id);
const safeOptions={cache:'no-store',credentials:'omit',redirect:'error',referrerPolicy:'no-referrer'};
const passwordBytes=s=>btoa(String.fromCharCode(...new TextEncoder().encode(s)));
export async function recipientKey(){
 const db=await new Promise((res,rej)=>{const q=indexedDB.open('kagishiro-pair-receiving',1);
  q.onupgradeneeded=()=>q.result.createObjectStore('keys');q.onsuccess=()=>res(q.result);q.onerror=()=>rej(q.error);});
 try{
  const candidate=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},false,['deriveBits']);
  return await new Promise((res,rej)=>{const tx=db.transaction('keys','readwrite'),store=tx.objectStore('keys'),q=store.get('recipient');
   let chosen;q.onsuccess=()=>{chosen=q.result||candidate;if(!q.result)store.add(chosen,'recipient');};
   tx.oncomplete=()=>res(chosen);tx.onabort=()=>rej(tx.error);});
 }finally{db.close();}
}

const trust=await (await fetch('pair-trust.json')).json();
const go=new Go();
const wasm=await WebAssembly.instantiate(await (await fetch('pair.wasm')).arrayBuffer(),go.importObject);
void go.run(wasm.instance);
const device=(await loadProfile())?.device ?? await pendingDevice(generateDevice);
const recipient=await recipientKey();
const signing=await publicIdentity(device),receiving=await publicIdentity(recipient);
const keyDigest=hex(await sha(wire([signing.jkt,receiving.jkt])));
view('deployment').textContent=trust.scope.deployment+' / '+trust.scope.vault;
view('identity').textContent=signing.jkt;
function pake(op,params){
 const reply=JSON.parse(globalThis.pairOpaqueStep(JSON.stringify({op,...params})));
 if(reply.error)throw Error(reply.error);
 return reply.value;
}

export async function post(op,body={},sign=true,access=null) {
 const url=origin+'/pair/'+op;
 const headers={'Content-Type':'application/json'};
 if(sign){
  const claims={htm:'POST',htu:url,jti:crypto.randomUUID(),iat:Math.floor(Date.now()/1000),
                payload:b64(await sha(wire(body)))};
  if(access){claims.ath=b64(await sha(new TextEncoder().encode(access)));headers.Authorization='DPoP '+access;}
  headers.DPoP=await signedJwt(device,{alg:'ES256',typ:'dpop+jwt',jwk:signing.jwk},claims);
 }
 const res=await fetch(url,{...safeOptions,method:'POST',headers,body:JSON.stringify(body)});
 const value=await res.json(); if(!res.ok)throw Error(value.error||'request-refused');
 return value;
}

async function checkedConfig(){
 const cfg=await post('config',{},false);
 if(cfg.public!==trust.public || !cfg.scope || Object.keys(cfg.scope).length!==Object.keys(trust.scope).length ||
    Object.entries(trust.scope).some(([key,value])=>cfg.scope[key]!==value))throw Error('wrong-deployment');
 return cfg;
}
export async function ownerSession(password,code){
 const cfg=await checkedConfig(),profile=await loadProfile();if(!profile)throw Error('first-device-required');
 if(profile.deployment!==cfg.scope.deployment || profile.owner!==cfg.scope.owner || profile.vault!==cfg.scope.vault)throw Error('wrong-deployment');
 const key=await unlockVault(password,profile);
 const session=await portal(code,device);
 const provePolicyLogin=profile.policyKey ? challenge=>signPolicyChange(password,profile,challenge) : null;
 return session.exchange(profile,key,provePolicyLogin);
}
export async function enroll(password,code){
 const cfg=await checkedConfig();
 const token=await ownerSession(password,code);
 const one=pake('register-start',{password:passwordBytes(password)});
 const two=await post('register',{registration:one},true,token);
 const record=pake('register-finish',{scope:cfg.scope,public:cfg.public,registration:two.value});
 return post('install',{registration:record},true,token);
}
export async function start(password,alterScope=null){
 const cfg=await checkedConfig();
 const hello=pake('begin',{password:passwordBytes(password),public:cfg.public,scope:alterScope||cfg.scope,keys:keyDigest});
 const challenge=await post('begin',{hello,signing:signing.jwk,recipient:receiving.jwk,deviceName:view('pair-name').value},false);
 const answer=pake('answer',{challenge});
 const request=challenge.transaction.request;
 await post('finish',{request,...answer});
 return request;
}

function input(id){const value=view(id).value;view(id).value='';return value;}
function act(id,fn){view(id).addEventListener('click',async()=>{
 const button=view(id);button.disabled=true;view('out').textContent='';
 try{view('out').textContent=JSON.stringify(await fn());}
 catch(e){view('out').textContent=JSON.stringify({error:e.message});}
 finally{button.disabled=false;if(id==='owner-approve'||id==='owner-reject')updateControls();}
});}
act('register',()=>enroll(input('master'),input('connection')));
act('list',async()=>post('list',{},true,await ownerSession(input('master'),input('connection'))));
act('start',async()=>{const request=await start(input('master'));view('request').value=request;return {request,state:'channels'};});
for(const channel of ['sms','email'])act('check-'+channel,()=>post('confirm',{request:view('request').value,channel,code:input(channel)}));
for(const op of ['complete','status','cancel'])act(op,()=>post(op,{request:view('request').value}));
const labels={pending:'待批准',approved:'已批准，等待交付',rejected:'已拒絕',expired:'已過期',cancelled:'已取消',withdrawn:'已撤回'};
let currentReview=null;
function clearReview(){
 currentReview=null;
 view('owner-approve').disabled=true;
 view('owner-reject').disabled=true;
 view('observed-code').value='';
 view('pair-state').textContent='';
 view('pair-details').textContent='';
}
function updateControls(){
 view('owner-approve').disabled=!currentReview || currentReview.record.state!=='pending' ||
   view('observed-code').value.trim().toUpperCase()!==currentReview.record.code;
 view('owner-reject').disabled=!currentReview || currentReview.record.state!=='pending';
}
function showPair(record){
 const b=record.binding;
 view('pair-state').textContent=labels[record.state]||record.state;
 view('pair-details').textContent=[
  '設備名稱　'+record.name,'Owner　'+b.owner,'部署　'+b.deployment,'Vault　'+b.vault,'用途　'+b.purpose,
  '請求　'+b.request,'簽署公鑰指紋　'+b.signing,'收件公鑰指紋　'+b.recipient,'核對碼　'+record.code
 ].join('\n');
 return record;
}
async function withCode(record){
 const b=record.binding, scope=trust.scope;
 for(const k of ['owner','deployment','vault','purpose'])if(b[k]!==scope[k])throw Error('wrong-deployment');
 const digest=hex(await sha(wire(['Kagishiro pair approval v1',b.owner,b.deployment,b.vault,b.purpose,b.request,b.signing,b.recipient])));
 return {...record,code:digest.slice(0,24).toUpperCase().match(/.{4}/g).join('-')};
}
export async function reviewRequest(request,access){
 const record=await post('review',{request},true,access);
 if(record.binding.request!==request)throw Error('wrong-request');
 const checked=await withCode(record);
 if(checked.state==='approved')await confirmIntent(checked);
 return checked;
}
const slot=request=>[trust.scope.owner,trust.scope.deployment,trust.scope.vault,signing.jkt,request];
export const localApproval=request=>intent(slot(request));
async function confirmIntent(record){
 if(typeof record.approval!=='string'|| !/^[a-f0-9]{32}$/.test(record.approval))throw Error('invalid-approval-id');
 return intent(slot(record.binding.request),record.binding,record.approval);
}
export async function verifiedLocalApproval(request,access){
 const record=await reviewRequest(request,access);
 const known=await localApproval(request);
 if(record.state!=='approved'||!known?.approval||known.approval!==record.approval ||
    !sameBinding(known.binding,record.binding))throw Error('missing-local-approval');
 return record;
}
export async function recipientStatus(request){
 const record=await post('approval-status',{request});
 if(record.binding.request!==request || record.binding.signing!==signing.jkt ||
    record.binding.recipient!==receiving.jkt)throw Error('candidate-binding');
 return withCode(record);
}
export async function decide(binding,decision,access){
 if(decision==='approve')await intent(slot(binding.request),binding,null,true);
 const record=await withCode(await post('decide',{request:binding.request,binding,decision},true,access));
 if(!sameBinding(binding,record.binding))throw Error('decision-response-mismatch');
 if(decision==='approve'){
  if(record.state!=='approved')throw Error('decision-response-mismatch');
  await confirmIntent(record);
 }
 return record;
}
view('request').addEventListener('input',clearReview);
view('observed-code').addEventListener('input',updateControls);
act('candidate-details',async()=>{clearReview();return showPair(await recipientStatus(view('request').value));});
act('owner-review',async()=>{
 clearReview();
 const request=view('request').value;
 const access=await ownerSession(input('master'),input('connection'));
 const record=await reviewRequest(request,access);
 if(request!==view('request').value)throw Error('request-changed');
 currentReview={record,access};
 updateControls();
 return showPair(record);
});
for(const [id,action] of [['owner-approve','approve'],['owner-reject','reject']]){
 act(id,async()=>{
  const active=currentReview;
  if(!active || active.record.binding.request!==view('request').value ||
    action==='approve' && view('observed-code').value.trim().toUpperCase()!==active.record.code)throw Error('review-required');
  clearReview();
  return showPair(await decide(active.record.binding,action,active.access));
 });
}
view('out').textContent='ready';
