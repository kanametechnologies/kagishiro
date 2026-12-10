import {origin} from './endpoint.js';
import {readItem} from './chrome-item-format/item.js';
import {base64} from './archive.js';
import {b64,sha} from './base.js';
import {digest,openArchive,requireMatch,un64,verifySignature,wire as canonical} from './archive.js';
import {approveRead,challengeRead,finishRead,readAuthority} from './read-grant.js';
import {unlockVault} from './keys.js';
import {publicIdentity,signedJwt} from './identity.js';
import {loadProfile} from './profile.js';
import {portal,request} from './connect.js';
import {checkWrap,decodeRecord,maxBytes,prepareVersion,recoverBytes} from './file-format.js';

const el=id=>document.getElementById(id), result=data=>{el('result').textContent=JSON.stringify(data,null,2);};
const bound=await (await fetch('./deployment.json')).json();
const reader=await (await fetch('./reader-trust.json')).json();
let epoch=0, busy=false, loaded=null, active=null;
function reset() {
  epoch++; active?.abort(); active=null; busy=false; loaded=null;
  for(const id of ['master','connection','daily-mfa','selected','archive','title','item','version','seq']) el(id).value='';
}
el('lock').onclick=()=>{reset();result({state:'locked'});};
el('cancel').onclick=()=>{epoch++;active?.abort();active=null;busy=false;el('selected').value='';result({state:'cancelled'});};
el('item').oninput=()=>{loaded=null;el('title').value='';};
el('selected').onchange=()=>{const f=el('selected').files[0]; if(f?.size>maxBytes)result({error:'單檔上限為 100 MiB'});};
addEventListener('pagehide',reset);
function action(id,fn) {
  el(id).onclick=async()=>{
    if(busy)return;
    const ticket=++epoch; busy=true;
    const controller=new AbortController();active=controller;
    const live=()=>requireMatch(epoch===ticket,'已鎖定或已取消');
    try{const out=await fn(live,controller.signal); live();result(out);}
    catch(e){if(ticket===epoch) result({error:e.message||e.name});}
    finally{if(ticket===epoch){busy=false;active=null;}}
  };
}
async function credentials(online,live) {
  if(online)requireMatch(el('status').dataset.state==='verified','請先核對本機部署');
  const pass=el('master').value, code=el('connection').value;el('master').value='';el('connection').value='';
  const p=await loadProfile();
  requireMatch(p && pass && p.deployment===bound.deployment && p.vault===bound.vault &&
    p.device.privateKey.extractable===false,'需要本機授權設備與 Master Password');
  const key=await unlockVault(pass,p); live();
  const token=online?await (await portal(code,p.device)).exchange():null;
  live();return {p,key,token};
}
const target=(item,version)=>({source:bound.source,vault:bound.vault,item,version});
const path=t=>'/files/'+t.item+'/'+t.version;
function idValue() {const id=el('item').value.trim();requireMatch(/^[a-zA-Z0-9_-]{1,128}$/.test(id),'請指定有效的文件 ID');return id;}
async function fileRequest(c,method,tail,signal,body) {
  const url=origin+tail,{jwk}=await publicIdentity(c.p.device);
  const proof=await signedJwt(c.p.device,{alg:'ES256',typ:'dpop+jwt',jwk},{htm:method,htu:url,
    iat:Math.floor(Date.now()/1000),jti:crypto.randomUUID(),ath:b64(await sha(new TextEncoder().encode(c.token)))});
  const headers={Authorization:'DPoP '+c.token,DPoP:proof};
  if(body)headers['Content-Type']=method==='PUT'?'application/octet-stream':'application/json';
  const resp=await fetch(url,{headers,method,body,signal,cache:'no-store',redirect:'error',credentials:'omit',referrerPolicy:'no-referrer'});
  if(!resp.ok)throw Error('文件操作失敗 HTTP '+resp.status);
  return resp;
}
function download(descriptor,plain) {
  const url=URL.createObjectURL(new Blob([plain])), a=document.createElement('a');
  a.href=url;a.download=descriptor.name; a.click();
  setTimeout(()=>URL.revokeObjectURL(url),15000);
}
action('read',async(live,signal)=>{
  const item=idValue(),c=await credentials(true,live);
  const current=await request(c.p.device,'GET','/items/'+item,null,c.token);
  requireMatch(current.id===item && Number.isSafeInteger(current.version),'current-version');
  const t=target(item,current.version), tail=path(t);
  const info=await (await fileRequest(c,'GET',tail,signal)).json();
  requireMatch(info.item===item && info.version===t.version && current.ciphertext===info.packet,'file-item-binding');
  const record=await decodeRecord(c.p,c.key,t,un64(info.packet),info.ref);
  const cipher=new Uint8Array(await (await fileRequest(c,'GET',tail+'/'+info.ref.sha256,signal)).arrayBuffer());
  const plain=await recoverBytes(c.key,t,info.ref,record.attachments[0],cipher);
  try {
    const confirm=await (await fileRequest(c,'GET',tail,signal)).json();
    requireMatch(JSON.stringify(confirm)===JSON.stringify(info),'authorization-changed');live();
    loaded={item,version:t.version,record};el('title').value=record.fields.title;
    download(record.attachments[0],plain);
    return {...t,file:record.attachments[0],fieldsSha256:await digest(canonical(record.fields))};
  } finally {plain.fill(0);}
});
action('save',async(live,signal)=>{
  const file=el('selected').files[0], title=el('title').value;
  requireMatch(file,'請先選檔');requireMatch(file.size<=maxBytes,'單檔上限為 100 MiB');requireMatch(title.trim(),'請輸入文件標題');
  const existing=el('item').value.trim();
  if(existing)requireMatch(loaded?.item===existing,'先拉取當前版本再修改');
  const item=existing||crypto.randomUUID(), t=target(item,(loaded?.version||0)+1),c=await credentials(true,live);
  const prep=await prepareVersion(c.p,c.key,t,loaded?.record,title,file);live();
  const uploaded=await (await fileRequest(c,'PUT',path(t)+'/'+prep.body.attachment.sha256,signal,prep.cipher)).json();
  requireMatch(uploaded.sha256===prep.body.attachment.sha256 && uploaded.size===prep.cipher.length,'upload-integrity');
  live();const saved=await (await fileRequest(c,'POST',path(t),signal,JSON.stringify(prep.body))).json();
  requireMatch(saved.id===item && saved.version===t.version && saved.operationId===prep.body.mutation.operationId &&
    saved.ciphertextSha256===await digest(un64(prep.body.mutation.ciphertext)),'commit-receipt');live();
  loaded={item,version:t.version,record:await decodeRecord(c.p,c.key,t,un64(prep.body.mutation.ciphertext),prep.body.attachment)};
  el('item').value=item;el('selected').value='';return {...saved,file:prep.descriptor};
});
function checkReader(p,jkt) {
  requireMatch(reader && reader.device===jkt && p.device.privateKey.extractable===false && reader.origin===location.origin &&
    reader.source===bound.source && reader.vault===bound.vault && reader.deployment===bound.deployment &&
    /^http:\/\/127\.0\.0\.1:[0-9]+$/.test(reader.authority),'災備讀者尚未配置或不屬於這台設備');
}
action('pin',async(live)=>{
  const c=await credentials(true,live), {jkt}=await publicIdentity(c.p.device);checkReader(c.p,jkt);
  const r=reader.receipt, m=r.manifest;
  await verifySignature(reader.archivePublic,r.signature,m);
  requireMatch(m.schema==='kagishiro-backup-baseline-v1' && m.source===bound.source && m.vault===bound.vault &&
    m.cut===reader.cut && m.versions.length===m.cut && r.sha256===reader.baseline && await digest(canonical(m))===r.sha256,'baseline-pin');
  await challengeRead(readAuthority(reader.authority,reader.verifierPublic),{...target(idValue(),1),seq:1});
  live();await chrome.storage.local.set({fileReadPin:await digest(canonical(reader))});
  return {device:jkt,source:reader.source,vault:reader.vault,cut:reader.cut,baseline:reader.baseline,
    verifierSha256:await digest(un64(reader.verifierPublic)),signerSha256:await digest(un64(reader.archivePublic))};
});
action('restore',async(live)=>{
  const c=await credentials(false,live), {jkt}=await publicIdentity(c.p.device);checkReader(c.p,jkt);
  requireMatch((await chrome.storage.local.get('fileReadPin')).fileReadPin===await digest(canonical(reader)),'缺少災前核對的讀者信任');
  const t={...target(idValue(),Number(el('version').value)),seq:Number(el('seq').value)};
  requireMatch([t.seq,t.version].every(v=>Number.isSafeInteger(v)&&v>0) && t.seq<=reader.cut,'版本超出可信檢查點');
  const auth=readAuthority(reader.authority,reader.verifierPublic),challenge=await challengeRead(auth,t);
  const archive=await openArchive(el('archive').files,reader,t);
  checkWrap(c.p,archive.wrap); requireMatch(archive.attachments.length<=1,'attachment-count');live();
  const grant=await approveRead(auth,challenge,t,archive.manifest,c.p.device.privateKey);
  const packet=await archive.object(archive.item);
  if(!archive.attachments.length){
    const target={id:t.item,version:t.version};
    const session={key:c.key,envelope:archive.wrap,scope:{deployment:c.p.deployment,owner:c.p.owner,vault:t.vault,vaultGeneration:1}};
    const row={...target,ciphertext:base64(packet),ciphertextSha256:archive.item.sha256};
    const {route,record}=await readItem(session,target,row);
    requireMatch(route==='edit','unsupported-restore-item');
    const plain=canonical(record);
    try {
      const finish=await finishRead(auth,grant);live();
      download({name:t.item+'-v'+t.version+'.json'},plain);
      return {...t,device:jkt,extractable:c.p.device.privateKey.extractable,manifest:archive.manifest,
        operationId:archive.operation,recordSha256:await digest(plain),challenge,grant,finish};
    } finally {plain.fill(0);}
  }
  const ref=archive.attachments[0],record=await decodeRecord(c.p,c.key,t,packet,ref);
  const plain=await recoverBytes(c.key,t,ref,record.attachments[0],await archive.object(ref));
  try {
    const finish=await finishRead(auth,grant);live();download(record.attachments[0],plain);
    return {...t,device:jkt,extractable:c.p.device.privateKey.extractable,manifest:archive.manifest,
      operationId:archive.operation,fieldsSha256:await digest(canonical(record.fields)),file:record.attachments[0],challenge,grant,finish};
  } finally {plain.fill(0);}
});
