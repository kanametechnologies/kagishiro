import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {pathToFileURL} from 'node:url';
import {createInterface} from 'node:readline';
import {readFile,writeFile} from 'node:fs/promises';
import {command,roles,initialize,evaluate} from '../pair-delivery/browser.mjs';
import {actions} from '../../clients/shared/vault-editor/ui-test.mjs';
import {until} from '../../clients/shared/lifecycle/browser.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
let config, capture;
function clean(result) {
  if(result?.error) throw Error(result.detail||result.error);
  return result;
}

async function run(c) {
  if(c.op==='init'){config=c;const result=await command(c);result.secondCandidate=await initialize('D');return result;}
  const b=roles.get(c.role??'B');
  const a=b && actions(b);
  if(c.op==='watch'){
    return evaluate(b,`const base=window.fetch;window.flowJobs={};window.observedPuts=0;
      window.fetch=async(...args)=>{const r=await base(...args);
        if(args[0]?.endsWith('/token') && r.ok)window.flowToken=(await r.clone().json()).access_token;
        if(args[1]?.method==='PUT')window.observedPuts++;
        return r};return true`);
  }
  if(c.op==='offline'){
    await b.setOffline(c.value);
    await until(()=>b.evaluate('navigator.onLine==='+String(!c.value)),'native browser offline transition');
    return {online:!c.value};
  }
  if(c.op==='save-copy'){
    capture=await a.read('doc.querySelector("#password").value');assert.equal(hash(capture),c.sha);
    await writeFile(c.file,capture,{flag:'wx'});
    const old=clean(await evaluate(b,`const profile=await(await import('./profile.js')).loadProfile();
      const {requestItem}=await import('./api.js');
      const {status,data}=await requestItem(profile.device,window.flowToken,${JSON.stringify(c.item)});
      if(status!==200)throw Error('capture-status');window.flowOld=data;return {item:data.id,version:data.version,sha:data.ciphertextSha256};`));
    return {displayed:hash(capture),savedFileSha:hash(await readFile(c.file)),old};
  }
  if(c.op==='offline-view'){
    const value=await a.read('doc.querySelector("#password").value');
    const old=clean(await evaluate(b,`const row=window.flowOld,p=await(await import('./profile.js')).loadProfile(),k=await import('./keys.js');
      const key=await k.unlockVault(${JSON.stringify(config.master)},p);
      const fields=await k.decryptItem(p,key,row.id,row.version,row.ciphertext);
      return {version:row.version,password:fields.password};`));
    return {online:await b.evaluate('navigator.onLine'),visibleSha:hash(value),savedFileSha:hash(await readFile(c.file)),
            oldVersion:old.version,oldPasswordSha:hash(old.password)};
  }
  if(c.op==='queue-edit'){
    const start=await b.evaluate('window.observedPuts');await a.enter(c.fields);await a.click('save');
    await a.wait('primary','離線 · 變更僅在本頁等待重新驗證');
    return {status:await a.text('primary'),putsSent:await b.evaluate('window.observedPuts')-start};
  }
  if(c.op==='reconnected'){
    await a.wait('state','已撤銷 · Vault 已鎖定');
    return {state:await a.text('state'),workspaceHidden:await a.read('doc.querySelector("#workspace").hidden'),
      visibleFields:await a.read('["title","site","username","password"].filter(k=>doc.getElementById(k).value).length'),
      puts:await b.evaluate('window.observedPuts'),savedFileSha:hash(await readFile(c.file))};
  }
  if(c.op==='request'){
    const safe={item:c.item,suffix:c.suffix||'',opid:c.opid,fields:c.fields,previous:c.previous};
    return clean(await evaluate(b,`const v=${JSON.stringify(safe)},job=${JSON.stringify(c.label)};
      const go=async()=>{const profile=await(await import('./profile.js')).loadProfile(),k=await import('./keys.js'),
      api=await import('./api.js'),base=await import('./base.js');let body;
      if(v.fields){const key=await k.unlockVault(${JSON.stringify(config.master)},profile);
        body={expectedVersion:v.previous,operationId:v.opid,ciphertext:await k.encryptItem(profile,key,v.item,v.previous+1,v.fields)};
        window.sameBody=body;}
      if(${Boolean(c.duplicate)})body=window.sameBody;
      const result=await api.requestItem(profile.device,window.flowToken,v.item,body,undefined,v.suffix);
      const d=result.data,bytes=d.data??d.ciphertext;
      if(d.data)window.flowParts??={};
      if(d.data)window.flowParts[d.index]=Uint8Array.from(atob(d.data),c=>c.charCodeAt(0));
      return {status:result.status,reason:d.error,version:d.version,operation:d.operationId,index:d.index,
        contentBytes:bytes?atob(bytes).length:0,fullSize:d.size,storeDigest:d.ciphertextSha256};};
      window.flowJobs[job]=go();return true;`));
  }
  if(c.op==='result') return clean(await evaluate(b,'return await window.flowJobs['+JSON.stringify(c.label)+'];'));
  if(c.op==='joined')return clean(await evaluate(b,`const parts=Object.values(window.flowParts);
    const bytes=new Uint8Array(parts.reduce((n,v)=>n+v.length,0));let i=0;
    for(const part of parts){bytes.set(part,i);i+=part.length}
    const {hex,sha}=await import('./base.js');return {bytes:i,sha:hex(await sha(bytes))}`));
  if(c.op==='start-claim'){
    await b.evaluate('document.querySelector("#delivery-out").textContent="";'+
      'document.querySelector("#request").value='+JSON.stringify(c.request)+';'+
      'document.querySelector("#delivery-approval").value='+JSON.stringify(c.approval)+';'+
      'document.querySelector("#master").value='+JSON.stringify(config.master)+';'+
      'document.querySelector("#receive-key").click();true');
    return true;
  }
  if(c.op==='claim-result')return until(async()=>{try{return JSON.parse(await a.text('delivery-out'))}catch{return null}},'receipt result');
  if(c.op==='old-material'){
    return evaluate(b,'const m=await import("./pair.js");return await m.post("delivery-fetch",'+JSON.stringify(c.props)+');');
  }
  return command(c);
}
export {run as inflight};
if(import.meta.url===pathToFileURL(process.argv[1]).href){
for await(const line of createInterface({input:process.stdin})){
  try{process.stdout.write(JSON.stringify({value:await run(JSON.parse(line))})+'\n');}
  catch(e){process.stdout.write(JSON.stringify({error:e.message,at:e.stack?.split('\n')[1]})+'\n');}
}
for(const b of roles.values())await b.close();
}
