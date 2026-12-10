import './binding.js';
import {origin} from './endpoint.js';
import {request,portal} from './connect.js';
import {loadProfile,installPolicyKey} from './profile.js';
import {unlockVault,createPolicyKey,signPolicyChange} from './keys.js';
import {deviceSignature,publicIdentity} from './identity.js';
import {sha,hex} from './base.js';

const el=id=>document.getElementById(id);
const pins=await (await fetch('./deployment.json')).json();
const requestId=location.hash.slice(1), setup=requestId==='setup';
const publicId=/^[-_a-zA-Z0-9]{43}$/;
const ownTab=await chrome.tabs.getCurrent();
let live=true;
function sorted(v){
  if(Array.isArray(v))return v.map(sorted);
  if(v&&typeof v==='object')return Object.fromEntries(Object.keys(v).sort().map(k=>[k,sorted(v[k])]));
  return v;
}
async function report(state){
  if(!ownTab?.openerTabId||setup)return;
  try{
    await chrome.tabs.sendMessage(ownTab.openerTabId,{type:'kg-management-result',state,request:requestId},{frameId:0});
    await chrome.tabs.update(ownTab.openerTabId,{active:true});
  }catch{el('out').textContent='原管理頁已關閉，請重新發起登入。';}
}
function wipe(){for(const id of ['master','owner-code','daily-mfa'])el(id).value='';}
function finish(message){
  live=false;wipe();el('approval').hidden=true;el('out').textContent=message;
}
el('purpose').textContent=setup?'設定首機管理金鑰':'確認管理登入';
el('action').textContent=setup?'授權本機管理登入':'登入本機管理後臺';
el('deployment').textContent=pins.deployment;el('vault').textContent=pins.vault;
el('approve').textContent=setup?'產生公開授權檔':'確認登入';el('factors').hidden=setup;
if((setup||publicId.test(requestId))&&pins.origin===origin){
  const ready=()=>{if(el('status').dataset.state==='verified'){
    el('approval').hidden=false;el('check').hidden=true;
  }};
  new MutationObserver(ready).observe(el('status'),{attributes:true,attributeFilter:['data-state']});
  if(el('status').dataset.state==='ready')el('check').click();
}
el('cancel').onclick=()=>{finish('已取消。');void report('cancelled');};
el('approve').onclick=async()=>{
  if(!live||el('status').dataset.state!=='verified')return;
  el('approve').disabled=true;
  const password=el('master').value, code=el('owner-code').value;
  el('master').value='';el('owner-code').value='';
  try{
    let profile=await loadProfile();
    if(!profile||profile.deployment!==pins.deployment||profile.vault!==pins.vault)throw Error('profile');
    await unlockVault(password,profile);
    const identity=await publicIdentity(profile.device);
    if(setup){
      if(!profile.policyKey)profile=await installPolicyKey(await createPolicyKey(password,profile));
      const binding={schema:'kg-management-install-v1',deployment:pins.deployment,source:pins.source,
        vault:pins.vault,owner:profile.owner,device:identity.jkt,deviceKey:identity.jwk,policyKey:profile.policyKey.publicKey};
      const deviceSignatureValue=await deviceSignature(profile.device,new TextEncoder().encode(JSON.stringify(sorted(binding))));
      if(!live)return;
      el('download').href=URL.createObjectURL(new Blob([JSON.stringify({binding,deviceSignature:deviceSignatureValue})],
        {type:'application/json'}));
      el('download').hidden=false;finish('請將公開檔交給本機安裝端核對。');return;
    }
    if(!live||!profile.policyKey)throw Error('not-configured');
    const access=await (await portal(code,profile.device)).exchange();
    const {challenge}=await request(profile.device,'POST','/management/challenge',{request:requestId},access);
    const claims=JSON.parse(atob(access.split('.')[1].replaceAll('-','+').replaceAll('_','/')));
    const expected=['kg-management-login-v1',pins.deployment,pins.source,pins.vault,profile.owner,identity.jkt,
      'management-login',requestId];
    const now=Math.floor(Date.now()/1000);
    if(!Array.isArray(challenge)||challenge.length!==12||expected.some((v,i)=>challenge[i]!==v)||
      !/^[a-f0-9]{64}$/.test(challenge[8])||challenge[9]!==hex(await sha(new TextEncoder().encode(claims.sid)))||
      !Number.isInteger(challenge[10])||challenge[10]<=now||challenge[10]>now+60||!publicId.test(challenge[11]))
      throw Error('challenge');
    const proof=await signPolicyChange(password,profile,challenge);
    if(!live)return;
    const confirmed=await request(profile.device,'POST','/management/confirm',{request:requestId,proof},access);
    if(!confirmed.confirmed||!live)return;
    finish('已確認本次管理登入。');await report('confirmed');
  }catch{if(live){finish('未能確認身分，請從管理頁重新開始。');await report('refused');}}
  finally{wipe();}
};
addEventListener('pagehide',()=>{live=false;wipe();});
