import assert from 'node:assert/strict';
import {until} from '../../clients/shared/lifecycle/browser.mjs';
import {actions} from '../../clients/shared/vault-editor/ui-test.mjs';

// Runs inside the enrolled extension. Use only its current profile, configured
// loopback origin and the one synthetic item/decision supplied by this round.
async function operation(c, password) {
  const tabs = globalThis.browser ?? chrome;
  const view = c.idle ? tabs.extension.getViews().find(v=>v.location.hash==='#peer') : window;
  if (!view) throw Error('enrolled extension tab unavailable');
  const profile = await (await import('./profile.js')).loadProfile();
  const {origin} = await import('./endpoint.js');
  if (new URL(origin).hostname!=='127.0.0.1') throw Error('loopback required');
  const {publicIdentity,signedJwt} = await import('./identity.js');
  const identity=await publicIdentity(profile.device);
  const {b64,sha,hex}=await import('./base.js'), keys=await import('./keys.js');
  const utf8=new TextEncoder();
  const hash=async text=>hex(await sha(utf8.encode(text)));
  // The acceptance page models the lifetime of an already unlocked editor.
  // Keys stay non-extractable, live only in their owning tab, and disappear
  // when that page closes. Each tab uses its own session credentials.
  async function unlocked() {
    return view.revVaultKey ??= await keys.unlockVault(password,profile);
  }
  const fieldHashes=async row=>{
    const key=await unlocked();
    const fields=await keys.decryptItem(profile,key,row.id,row.version,row.ciphertext);
    return Object.fromEntries(await Promise.all(Object.entries(fields).map(async ([k,v])=>[k,await hash(v)])));
  };
  const session=async()=>{
    const tokens=view.intTokens;
    const claims=JSON.parse(atob(tokens.access_token.split('.')[1].replace(/-/g,'+').replace(/_/g,'/')));
    return {session:await hash(claims.sid),access:await hash(tokens.access_token),refresh:await hash(tokens.refresh_token),
      device:claims.cnf.jkt,owner:claims.sub,vault:claims.vault,deployment:claims.deployment,expires:claims.exp,
      at:Math.floor(Date.now()/1000),tab:c.idle?'idle':'active',remaining:claims.exp-Math.floor(Date.now()/1000)};
  };
  if(c.kind==='session') {
    if(!c.idle) await unlocked();
    return session();
  }
  if(c.kind==='held') return {version:view.revHeld.version,fields:await fieldHashes(view.revHeld),newRequests:0};
  const item='/items/'+c.item;
  const path={list:'/items',read:item,write:item,segment:item+'/segments/'+c.version+'/'+(c.index??0),
    approve:'/pair/decide',refresh:'/session/refresh'}[c.kind];
  if(!path || !/^[A-Za-z0-9_-]{1,128}$/.test(c.item))throw Error('invalid integration operation');
  const material=view.intTokens;
  const token=c.kind==='refresh'?material.refresh_token:material.access_token;
  const method={refresh:'POST',approve:'POST',write:'PUT'}[c.kind]??'GET';
  let body;
  if(c.kind==='write') {
    const key=await unlocked();
    body={expectedVersion:c.version,operationId:c.label,
      ciphertext:await keys.encryptItem(profile,key,c.item,c.version+1,c.fields)};
  } else if(c.kind==='approve') {
    body={request:c.binding.request,decision:'approve',binding:c.binding};
  } else if(c.kind==='refresh') {
    body={refresh_token:token};
  }
  const url=origin+path, claims={htu:url,htm:method,iat:Math.floor(Date.now()/1000),jti:crypto.randomUUID(),
    ath:b64(await sha(utf8.encode(token)))};
  if(body)claims.payload=b64(await sha(utf8.encode(JSON.stringify(body))));
  const proof=await signedJwt(profile.device,{alg:'ES256',typ:'dpop+jwt',jwk:identity.jwk},claims);
  if(c.when)await new Promise(resolve=>view.setTimeout(resolve,Math.max(0,c.when-Date.now())));
  const sent=Date.now();
  const response=await view.fetch(url,{method,credentials:'omit',cache:'no-store',redirect:'error',
    headers:{Authorization:'DPoP '+token,DPoP:proof,'Content-Type':'application/json','X-Lab-Run':c.label},
    body:body?JSON.stringify(body):undefined});
  const data=await response.json();
  const result={label:c.label,status:response.status,reason:data.error??null,kind:c.kind,
    tab:c.idle?'idle':'active',sent,completed:Date.now(),version:data.version??null,
    ciphertextBytes:data.ciphertext?atob(data.ciphertext).length:data.data?atob(data.data).length:0,
    items:Array.isArray(data.items)?data.items:[],issued:Number(!!data.access_token && !!data.refresh_token),
    approved:Number(data.state==='approved'),fields:{}};
  if(c.kind==='refresh' && response.ok) {
    view.intTokens=data;
    result.session=await session();
  }
  if(c.kind==='read' && response.ok) {
    result.fields=await fieldHashes(data);
    if(c.hold) view.revHeld=data;
  }
  return result;
}

const lit=JSON.stringify;
async function evalResult(browser, expression) {
  await browser.evaluate('(()=>{delete window.revResult;('+expression+').then(value=>window.revResult={value},e=>window.revResult={error:String(e)});return true})()');
  const result=await until(()=>browser.evaluate('window.revResult??null'),'revocation tab result',45000);
  if(result.error)throw Error(result.error);return result.value;
}

export async function revocationStep(c,{browser,actions:ui},spec) {
  if(c.step==='idle-login') {
    const twin=actions(browser,true);
    await evalResult(browser,'(async()=>{const api=globalThis.browser??chrome;await api.tabs.create({url:api.runtime.getURL("index.html#peer"),active:false});return true})()');
    await until(()=>twin.text('device'),'second native extension page');
    await browser.evaluate('(()=>{const w=(globalThis.browser??chrome).extension.getViews().find(v=>v.location.hash==="#peer");'+
      'const native=w.fetch.bind(w);w.fetch=async function(url,opts){const r=await native(url,opts);if(new URL(url,w.location).pathname==="/token" && r.ok)w.intTokens=await r.clone().json();return r;};return true})()');
    const device=await twin.text('device');
    const auth=await browser.formPage(spec.origin+'/',async evaluate=>{
      const fields={device,ownerCode:c.codes.ownerCode,mfaCode:c.codes.mfaCode};
      await until(()=>evaluate('!!document.querySelector("form")'),'idle tab Portal login');
      await evaluate('(()=>{const f=document.querySelector("form");for(const [k,v] of Object.entries('+lit(fields)+'))f.elements[k].value=v;f.requestSubmit();return true})()');
      return until(async()=>{try{return JSON.parse(await evaluate('document.getElementById("portal-result")?.textContent'));}catch{return null;}},'idle login');
    });
    assert.equal(auth.device,device);assert(auth.mfaVerified);
    await twin.unlock(spec.master,auth.connectionCode);
    await evalResult(browser,'(async()=>{const t=(globalThis.browser??chrome).tabs,current=await t.getCurrent();await t.update(current.id,{active:true});return true})()');
    await until(()=>ui.read('!doc.hidden'),'active paired owner tab restored');
    await until(()=>twin.read('doc.hidden'),'separate idle tab retained');
    return evalResult(browser,'('+operation+')('+lit({kind:'session',idle:true})+',null)');
  }
  if(c.step==='get') {
    const job=await until(()=>browser.evaluate('window.revJobs?.['+lit(c.label)+']??null'),'pending '+c.label,40000);
    if(job.error)throw Error(job.error);
    return job.value;
  }
  const expression='('+operation+')('+lit(c)+','+lit(spec.master)+')';
  if(c.step==='start') {
    await browser.evaluate('(()=>{window.revJobs??={};('+expression+').then(value=>window.revJobs['+lit(c.label)+']={value},e=>window.revJobs['+lit(c.label)+']={error:String(e)});return true})()');
    return {started:c.label};
  }
  if(c.step==='use')return evalResult(browser,expression);
  throw Error('unknown revocation step');
}
