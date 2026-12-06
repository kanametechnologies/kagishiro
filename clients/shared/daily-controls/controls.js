import {publicIdentity,signedJwt} from './identity.js';
import {b64,sha} from './base.js';
import {origin} from './endpoint.js';
import {ciphertextHash,decryptItem,signPolicyChange} from './keys.js';
import {requestItem} from './api.js';

const el = id => document.getElementById('daily-'+id);
const documentId = crypto.randomUUID();
const utf8 = new TextEncoder();

export function attach(context) {
  let current, serial = 0;
  const channel = new BroadcastChannel('kagishiro-device-policy');
  async function post(path,body={}) {
    const {profile,token} = context();
    const {jwk} = await publicIdentity(profile.device);
    const url = origin+'/policy/'+path;
    const proof = await signedJwt(profile.device,{alg:'ES256',typ:'dpop+jwt',jwk},{
      htm:'POST',htu:url,jti:crypto.randomUUID(),iat:Math.floor(Date.now()/1000),
      ath:b64(await sha(utf8.encode(token)))});
    const response = await fetch(url,{method:'POST',credentials:'omit',cache:'no-store',redirect:'error',
      headers:{Authorization:'DPoP '+token,DPoP:proof,'Content-Type':'application/json'},body:JSON.stringify(body)});
    const result = await response.json();
    if (!response.ok) throw Error(result.error);
    return result;
  }
  function clear() {
    const previous = current;
    serial++; current = null;
    el('visible').value = ''; el('intent').textContent = '';
    for (const name of ['password','owner','factor']) el(name).value = '';
    for (const name of ['confirm','cancel','password-label','mfa']) el(name).hidden = true;
    if (previous?.id) void post('cancel',{id:previous.id}).catch(()=>{});
  }
  function guard(p) {
    if (current!==p || document.hidden || !context().key || context().token!==p.token) throw Error('context-changed');
    if (p.kind!=='switch' && (context().id!==p.item || context().version!==p.version ||
        (p.receiver && el('receiver').contentDocument!==p.receiver))) throw Error('target-changed');
  }
  async function status() {
    const mode = await post('status');
    el('mode').textContent = mode.mode;
    return mode;
  }
  async function open() {
    const state = await status();
    el('upgrade').hidden = state.verifierReady;
    if (!state.verifierReady) {
      const {profile}=context();
      const {fingerprint}=await post('register',{key:profile.policyKey.publicKey});
      el('upgrade').textContent = '舊設備升級。請在本機部署管理端核對此設備與本次驗證公鑰指紋後核准：'+fingerprint;
    }
  }
  function rejected() { clear(); el('result').textContent = '已拒絕'; }
  function watch(p,task) {
    return task.catch(()=>{if(current===p) rejected();});
  }
  async function begin(kind) {
    clear();
    const mark = serial;
    const {profile,key,token,id:item,version} = context();
    if (!key || !token || !profile) return rejected();
    const receiver = ['copy','fill'].includes(kind) ? el('receiver').contentDocument : null;
    if (['copy','fill'].includes(kind) && (!receiver || receiver.URL!==new URL('receiver.html',location.href).href)) return rejected();
    if (kind!=='switch' && (!item || !version)) return rejected();
    const p = current = {kind,token,item,version,receiver};
    await watch(p,(async()=>{
      const target = kind==='switch' ? el('next').value : documentId+'/'+kind;
      const result = await post('begin',{kind,item,version,target});
      if (mark!==serial || current!==p) {
        if (result.id) await post('cancel',{id:result.id});
        return;
      }
      guard(p);
      if (!result.id) return changed(result);
      Object.assign(p,result);
      el('intent').textContent = kind+' · '+(kind==='switch' ? target : item+' v'+version);
      el('confirm').hidden = el('cancel').hidden = false;
      el('password-label').hidden = !p.passwordRequired;
      el('result').textContent = p.passwordRequired ? '請重新輸入主密碼' : '請確認交付';
    })());
  }
  function changed(result) {
    clear(); el('mode').textContent = result.mode; el('result').textContent = '檔位已套用';
    channel.postMessage('changed');
  }
  async function confirm() {
    const p = current;
    if (!p || p.busy) return;
    p.busy = true;
    try {
      guard(p);
      const {profile,key} = context();
      if (p.kind==='switch' && p.mfa) {
        const factors = {ownerCode:el('owner').value,mfaCode:el('factor').value};
        el('owner').value = el('factor').value = '';
        const result = await post('commit',{id:p.id,...factors});
        if (current===p) changed(result);
        return;
      }
      let signature;
      if (p.passwordRequired) {
        const password = el('password').value; el('password').value = '';
        if (!password) throw Error('missing-password');
        signature = await signPolicyChange(password,profile,p.challenge);
        guard(p);
      }
      if (p.kind==='switch') {
        await post('step',{id:p.id,signature}); guard(p);
        p.mfa = true; el('password-label').hidden = true; el('mfa').hidden = false;
        el('result').textContent = '請完成本次 MFA'; return;
      }
      const previouslyRead = context().loadedCiphertext;
      const row = p.oneBootRead && previouslyRead?.id===p.item && previouslyRead.version===p.version
        ? {status:200,data:previouslyRead} : await requestItem(profile.device,p.token,p.item);
      guard(p);
      if (row.status!==200 || row.data.id!==p.item || row.data.version!==p.version ||
          row.data.ciphertextSha256!==await ciphertextHash(row.data.ciphertext)) throw Error('invalid-item');
      const record = await decryptItem(profile,key,p.item,p.version,row.data.ciphertext);
      guard(p);
      await post('release',{id:p.id,signature});
      guard(p);
      // No await between the last target check and the actual local handoff.
      if (p.kind==='reveal') {
        clear(); el('visible').value = record.password;
      } else {
        const received = p.receiver.defaultView.deliveryWitness(p.kind,record.password);
        clear(); await received;
      }
      el('result').textContent = '已交付一次';
    } catch { if(current===p) rejected(); }
    finally { p.busy=false; }
  }
  for (const kind of ['copy','fill','reveal']) el(kind).onclick = () => begin(kind);
  el('change').onclick = () => begin('switch');
  el('confirm').onclick = confirm;
  el('cancel').onclick = () => {clear(); el('result').textContent='已取消';};
  el('receiver').addEventListener('load',()=>{if (current?.receiver) rejected();});
  document.addEventListener('visibilitychange',()=>{if(document.hidden) {clear(); el('result').textContent='已取消';}});
  channel.onmessage = () => {clear(); if(context().token) status().catch(rejected);};
  return {clear,open};
}
