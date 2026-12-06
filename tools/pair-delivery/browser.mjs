import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {createInterface} from 'node:readline';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {open,until} from '../../clients/shared/lifecycle/browser.mjs';
import {actions} from '../../clients/shared/vault-editor/ui-test.mjs';

const roles = new Map();
const lit = JSON.stringify;
let spec, copiedPacket;
const digest = v => createHash('sha256').update(v).digest('hex');
const demand = r => { if (r?.error) throw Error(r.error); return r; };

async function initialize(role) {
  const b = await open({...(spec.engines?.[role]??{browser:'chrome',binary:spec.binary}),build:spec.build,pinnedSpki:spec.pin},path.join(spec.folder,role));
  roles.set(role,b);
  const a=actions(b);
  const device=await until(()=>a.text('device'),'device');
  return {device,browser:b.version,origin:b.origin};
}
async function page(b,name) {
  await b.evaluate('(location.href='+lit(name+'.html')+',true)');
  if(name==='pair') await until(()=>b.evaluate("document.querySelector('#out')?.textContent==='ready'"),'pair-page',35000);
  else await until(()=>actions(b).text('device'),'editor-page');
}
async function portal(b,codes) {
  const device = await b.evaluate("(document.querySelector('#identity')||document.querySelector('#device')).textContent");
  return b.formPage(spec.origin+'/',async read=>{
    const inputs={device,ownerCode:codes.ownerCode,mfaCode:codes.mfaCode};
    await until(()=>read('!!document.querySelector("form")'),'login-form');
    await read('(()=>{const f=document.querySelector("form");for(const [k,v] of Object.entries('+lit(inputs)+'))f.elements[k].value=v;f.requestSubmit();return true})()');
    const result=await until(async()=>{try{return JSON.parse(await read("document.getElementById('portal-result')?.textContent"));}catch{return null;}},'loopback-login');
    assert.equal(result.device,device);
    return result.connectionCode;
  });
}
async function click(b,id,values={},out='out'){
  await b.evaluate('(()=>{for(const [k,v] of Object.entries('+lit(values)+')){const e=document.getElementById(k);e.value=v;e.dispatchEvent(new Event("input",{bubbles:true}));}'+
    'const button=document.getElementById('+lit(id)+');if(button.disabled)throw Error("disabled "+button.id);document.getElementById('+lit(out)+').textContent="";button.click();return true})()');
  return until(async()=>{try{return JSON.parse(await b.evaluate('document.getElementById('+lit(out)+').textContent'));}catch{return null;}},id,spec.actionTimeout??35000);
}
async function evaluate(b,code) {
  return b.evaluate('(async()=>{try{return await(async()=>{'+code+'})()}catch(e){return {error:e.name,detail:e.message}}})()');
}
async function watchSession(b) {
  await evaluate(b,`const original=window.fetch;window.fetch=async(...args)=>{const res=await original.apply(window,args);
    if(typeof args[0]==='string' && args[0].endsWith('/token') && res.ok){const data=await res.clone().json();
      const {sha,hex}=await import('./base.js');const claims=JSON.parse(atob(data.access_token.split('.')[1].replace(/-/g,'+').replace(/_/g,'/')));
      window.sessionEvidence={device:claims.cnf.jkt,sidHash:hex(await sha(new TextEncoder().encode(claims.sid))),vault:claims.vault};}
    return res;};return true;`);
}
async function command(c){
  if(c.op==='init'){spec=c;return {owner:await initialize('A'),recipient:await initialize('B'),control:await initialize('C')};}
  const b=roles.get(c.role||'A'), a=actions(b);
  switch(c.op){
    case 'editor': await page(b,'index');return true;
    case 'pair': await page(b,'pair');return true;
    case 'restart': await b.close();roles.delete(c.role);await initialize(c.role);await page(roles.get(c.role),'pair');return true;
    case 'unlock': await watchSession(b);await a.unlock(spec.master,await portal(b,c.codes));return b.evaluate('window.sessionEvidence');
    case 'save': await a.enter(c.fields);await a.click('save');await a.wait('version','v'+c.version);return a.text('item-id');
    case 'pull': {
      await a.click('pull');await a.wait('primary','已從主庫拉取');
      const fields=await a.read('Object.fromEntries(["title","site","username","password"].map(k=>[k,doc.getElementById(k).value]))');
      return {item:await a.text('item-id'),version:await a.text('version'),fields:Object.fromEntries(Object.entries(fields).map(([k,v])=>[k,digest(v)]))};
    }
    case 'register':return demand(await click(b,'register',{master:spec.master,connection:await portal(b,c.codes)}));
    case 'start':return demand(await click(b,'start',{master:spec.master,'pair-name':'旅行筆電'}));
    case 'confirm':return demand(await click(b,'check-'+c.ch,{request:c.request,[c.ch]:c.code}));
    case 'pending':return demand(await click(b,'complete',{request:c.request}));
    case 'details':return demand(await click(b,'candidate-details',{request:c.request}));
    case 'approve':{
      const review=demand(await click(b,'owner-review',{request:c.request,master:spec.master,connection:await portal(b,c.codes)}));
      assert.equal(review.code,c.code);
      return demand(await click(b,'owner-approve',{'observed-code':c.code}));
    }
    case 'offer':return demand(await click(b,'offer-key',{request:c.request,master:spec.master,connection:await portal(b,c.codes)},'delivery-out'));
    case 'local-review':return evaluate(b,'const m=await import("./pair.js"),d=await import("./delivery.js"),p=await import("./profile.js");'+
      'const local=await m.localApproval('+lit(c.request)+');if(!local?.approval)throw Error("missing-local-approval");'+
      'const changed='+lit(c.context)+'; await d.assertReviewedTarget({state:"approved",...local},changed,'+lit(c.recipient)+','+lit(c.request)+',await p.loadProfile(),'+lit(c.signer)+');return {accepted:true};');
    case 'receive':return click(b,'receive-key',{request:c.request,master:spec.master,'delivery-approval':c.approval},'delivery-out');
    case 'cancel':return click(b,'cancel',{request:c.request});
    case 'copy':{
      const data=await evaluate(b,'const m=await import("./pair.js");return m.post("delivery-fetch",'+lit(c.binding)+');');
      copiedPacket=demand(data);
      return {ciphertextDigest:digest(copiedPacket.packet.sealed),context:copiedPacket.context};
    }
    case 'keyInfo':return evaluate(b,`const m=await import('./pair.js'),p=await import('./profile.js'),i=await import('./identity.js');
      const dev=(await p.loadProfile())?.device??await p.pendingDevice(i.generateDevice),recv=await m.recipientKey();
      return {signing:await i.publicIdentity(dev),recipient:await i.publicIdentity(recv)};`);
    case 'wrong-recipient':{
      const outcome=await evaluate(b,'const d=await import("./delivery.js"),m=await import("./pair.js");const copied='+lit(copiedPacket)+';'+
        'return d.openPacket(copied.packet,copied.context,'+lit(spec.master)+',await m.recipientKey(),()=>({usable:true}));');
      assert.equal(outcome.error,'OperationError');
      return {ciphertextDigest:digest(copiedPacket.packet.sealed),aeadResult:outcome.error,usable:false};
    }
    case 'wrong-binding':return evaluate(b,'const m=await import("./pair.js");return m.post("delivery-fetch",'+lit(c.binding)+');');
    case 'registry-only': {
      const connectionCode = await portal(b,c.codes);
      // These two password derivations and the HTTPS exchange may outlast one
      // browser-protocol call. Poll only for the redacted result of this same attempt.
      async function readWithoutVaultKey(code, master, item, salt) {
        const {pendingDevice} = await import('./profile.js');
        const {generateDevice} = await import('./identity.js');
        const {portal} = await import('./connect.js');
        const {initializeProfile,unlockVault,decryptItem} = await import('./keys.js');
        const {requestItem} = await import('./api.js');
        const device = await pendingDevice(generateDevice);
        const connection = await portal(code,device);
        const profile = await initializeProfile(master,connection.binding,device);
        const key = await unlockVault(master,profile);
        const token = await connection.exchange(profile,key);
        const r = await requestItem(device,token,item,null);
        if (r.status!==200) throw Error('unexpected item status '+r.status);
        profile.salt = salt;
        try { await decryptItem(profile,key,r.data.id,r.data.version,r.data.ciphertext); }
        catch (e) { return {status:r.status,version:r.data.version,sha:r.data.ciphertextSha256,aeadResult:e.name,usable:false}; }
        return {usable:true};
      }
      const args = [connectionCode,spec.master,c.item,copiedPacket.packet.salt].map(value=>lit(value)).join(',');
      await b.evaluate('delete window.registryObservation;('+readWithoutVaultKey.toString()+')('+args+')'+
        '.then(value=>{window.registryObservation={value}},e=>{window.registryObservation={error:e.name}});true');
      const result = await until(()=>b.evaluate('window.registryObservation'),'registry-only read and decrypt',45000);
      await b.evaluate('delete window.registryObservation');
      if (result.error) throw Error('registry-only observation failed: '+result.error);
      return result.value;
    }
    case 'end':
      for(const role of [...roles.keys()].reverse()){await roles.get(role).close();roles.delete(role);}return true;
    default:throw Error('unknown command');
  }
}
export {command,roles,initialize,evaluate,portal,click};
if(import.meta.url===pathToFileURL(process.argv[1]).href) {
for await(const line of createInterface({input:process.stdin})) {
  try {process.stdout.write(JSON.stringify({value:await command(JSON.parse(line))})+'\n');}
  catch(e){process.stdout.write(JSON.stringify({error:e.message,at:e.stack?.split('\n')[1]})+'\n');}
}
for(const b of roles.values())await b.close();
}
