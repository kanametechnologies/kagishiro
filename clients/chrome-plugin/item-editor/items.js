import {loadProfile} from './profile.js';
import {unlockVault} from './keys.js';
import {portal,request} from './connect.js';
import {readItem} from './chrome-item-format/item.js';
import {base64,checkedEnvelopeHeader,cryptPacket,hex,sha,wire} from './first-enrollment-lab/vault.js';
import {watchBackup} from './backup-status.js';

const el=id=>document.getElementById(id);
const labels={title:'標題',username:'使用者名稱',password:'密碼',site:'網站',notes:'備註',text:'筆記'};
const types={login:['title','username','password','site','notes'],'secure-note':['title','text']};
const take=id=>{const value=el(id).value;el(id).value='';return value;};
const publicScope=(await (await fetch('pair-trust.json')).json()).scope;
let active,selected,pending,busy=false,generation=0;
const backup=watchBackup(el('backup'),id=>api('GET','/items/'+id+'/backup'));
const message=text=>{el('message').textContent=text;};
const same=(a,b)=>['id','version','operationId','ciphertextSha256'].every(k=>a[k]===b[k]);

new MutationObserver(()=>{
  if(el('status').dataset.state==='verified') {el('login').hidden=false;el('check').hidden=true;}
}).observe(el('status'),{attributes:true,attributeFilter:['data-state']});
function check(ticket){
  if(ticket!==generation||!active) throw Error('已鎖定');
}
async function api(method,path,body){
  const ticket=generation;check(ticket);
  try {
    const result=await request(active.profile.device,method,path,body,active.token);
    check(ticket);return result;
  } catch(e) {
    if(ticket===generation && e.message.endsWith(' 403')) lock();
    throw e;
  }
}
function clearDetail(){
  selected=null;el('document').hidden=true;el('standard').replaceChildren();el('custom').replaceChildren();
  el('metadata').textContent='';el('heading').textContent='';take('confirm');el('show-pass').hidden=true;
}
function lock(){
  generation++;active=null;busy=false;el('work').setAttribute('aria-busy','false');clearDetail();backup.stop();
  if(pending)pending={receipt:pending.receipt};
  for(const k of ['master','owner','daily-mfa'])take(k);
  el('receipt').textContent='';el('list').replaceChildren();el('work').hidden=true;
  el('login').hidden=el('status').dataset.state!=='verified';message('已鎖定');
}
window.addEventListener('pagehide',lock);
document.addEventListener('visibilitychange',()=>{if(document.hidden)lock();});
function displayReceipt(r) {
  el('receipt').textContent='主庫已儲存 v'+r.version+' · '+r.operationId+' · SHA-256 '+r.ciphertextSha256;
  backup.show(r.id,r.version);
}
async function unlock(){
  if(el('status').dataset.state!=='verified') throw Error('請先核對部署');
  const ticket=generation, p=await loadProfile(), password=take('master'),code=take('owner');
  const pin=(await chrome.storage.local.get('binding')).binding;
  if(!pin||!p||p.owner!==publicScope.owner||p.deployment!==pin.deployment||p.vault!==pin.vault||
     p.deployment!==publicScope.deployment||p.vault!==publicScope.vault)throw Error('請先在此設定檔授權設備');
  const key=await unlockVault(password,p),token=await (await portal(code,p.device)).exchange();
  if(ticket!==generation)throw Error('登入已取消');
  const envelope={format:'kagishiro-envelope',version:1,suite:'scrypt-hkdf-sha256-aes256gcm-v1',
    candidate:'A',snapshot:'L',deployment:p.deployment,owner:p.owner,vault:p.vault,vaultGeneration:1,
    kdf:{name:'scrypt',N:32768,r:8,p:1,salt:p.salt}};
  active={profile:p,key,token,envelope,scope:{...publicScope,vaultGeneration:1}};
  const intents=await chrome.storage.local.get(null);check(ticket);
  const first=Object.keys(intents).find(k=>k.startsWith('item-intent/'));
  if(first && !pending)pending={receipt:intents[first]};
  el('retry').hidden=!pending;el('login').hidden=true;el('work').hidden=false;
  await list();message(pending?'有一筆操作須核對':'已解鎖');
}
async function fetchRecord(id){
  const ticket=generation,row=await api('GET','/items/'+id+'/record');
  const data=await readItem(active,{id,version:row.version},row);check(ticket);
  if(typeof row.operationId!=='string'||!row.operationId)throw Error('缺少提交回執');
  return {data,row};
}
async function list(){
  clearDetail();el('list').replaceChildren();const ticket=generation;
  const {items}=await api('GET','/items');
  const fragment=document.createDocumentFragment();
  for(const id of items){
    const {data}=await fetchRecord(id);
    if(data.route==='hidden')continue;
    const li=document.createElement('li'),button=document.createElement('button');
    button.textContent=(data.route==='edit'?data.record.fields.title:data.route==='attachment'?'附件項目':'未支援類型')+' · '+id+' · v'+data.version;
    button.dataset.item=id;button.disabled=data.route!=='edit';
    button.onclick=()=>run(()=>open(id));li.append(button);fragment.append(li);
  }
  check(ticket);el('list').append(fragment);
}
function customField(name='',value=''){
  const row=document.createElement('div'),key=document.createElement('input'),val=document.createElement('input');
  key.setAttribute('aria-label','自訂欄位名稱');val.setAttribute('aria-label','自訂欄位值');
  key.value=name;val.value=value;key.autocomplete=val.autocomplete='off';
  const remove=document.createElement('button');remove.textContent='移除欄位';remove.onclick=()=>row.remove();
  row.append(key,val,remove);el('custom').append(row);
}
function render(id,record,row=null) {
  clearDetail();selected={id,row,record};el('document').hidden=false;
  el('heading').textContent=record.type==='login'?'登入項目':'安全筆記';
  el('metadata').textContent=id+(row?' · v'+row.version+' · '+row.operationId+' · '+row.ciphertextSha256:' · 尚未提交');
  for(const k of types[record.type]) {
    const label=document.createElement('label'),input=document.createElement(['notes','text'].includes(k)?'textarea':'input');
    input.id='field-'+k;input.autocomplete='off';if(k==='password')input.type='password';
    if(k==='password' && row){
      input.placeholder='輸入新密碼以取代，或重新驗證以揭示';
      input.oninput=()=>{input.dataset.edited='true';};
    }else{input.value=record.fields[k]??'';}
    label.textContent=labels[k];label.append(input);el('standard').append(label);
  }
  for(const [k,v] of Object.entries(record.custom))customField(k,v);
  el('show-pass').hidden=record.type!=='login';el('pull').disabled=!row;
}
async function open(id){
  clearDetail();backup.stop();el('receipt').textContent='';
  const {data,row}=await fetchRecord(id);
  if(data.route!=='edit')throw Error('此項目無法在一般編輯器開啟');
  render(id,data.record,row);displayReceipt(row);message('已從 Gateway 拉取');
}
function draft(type){
  check(generation);backup.stop();el('receipt').textContent='';
  render(crypto.randomUUID(),{schema:'kagishiro-item-v1',state:'active',type,fields:{},custom:{}});
  message('新項目');
}
async function confirmUse(){
  const ticket=generation;check(ticket);
  const password=take('confirm');
  if(!password)throw Error('請重新輸入本次操作的 Master Password');
  await unlockVault(password,active.profile);check(ticket);
}
async function save(){
  if(pending)throw Error('請先核對上一筆操作');
  const ticket=generation;await confirmUse();
  const {id,row,record}=selected;
  const fields=Object.create(null),custom=Object.create(null);
  for(const k of types[record.type]){
    const input=el('field-'+k);
    const keepOriginal=k==='password'&&row&&!input.dataset.edited;
    const value=keepOriginal?(record.fields.password??''):input.value;
    if(k==='title'||Object.hasOwn(record.fields,k)||value!=='')fields[k]=value;
  }
  for(const group of el('custom').children){
    const [k,v]=group.querySelectorAll('input');
    if(!k.value||Object.hasOwn(custom,k.value))throw Error('請為每個自訂欄位指定不同的名稱');
    custom[k.value]=v.value;
  }
  const version=(row?.version??0)+1, session=active;
  const header=checkedEnvelopeHeader(session.envelope,session.scope);
  const salt=Uint8Array.from(atob(session.profile.salt.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
  const plain=wire({...record,fields,custom});let packet;
  try {packet=wire(await cryptPacket('encrypt',session.key,salt,header,{purpose:'record',id,revision:version},plain));}
  finally{plain.fill(0);}
  const body={expectedVersion:row?.version??null,operationId:crypto.randomUUID(),ciphertext:base64(packet)};
  const receipt={id,version,operationId:body.operationId,ciphertextSha256:hex(await sha(packet))};
  check(ticket);pending={receipt,body};el('retry').hidden=false;
  await chrome.storage.local.set({['item-intent/'+receipt.operationId]:receipt});check(ticket);
  await submit();
}
async function forget(){
  await chrome.storage.local.remove('item-intent/'+pending.receipt.operationId);
  const all=await chrome.storage.local.get(null), next=Object.keys(all).find(k=>k.startsWith('item-intent/'));
  pending=next?{receipt:all[next]}:null;el('retry').hidden=!pending;
}
async function submit(){
  const ticket=generation;check(ticket);
  if(!pending)throw Error('沒有待確認操作');
  const {body,receipt:r}=pending;
  let got;
  try {
    got=body?await api('PUT','/items/'+r.id,body):await api('GET','/items/'+r.id+'/operations/'+r.operationId);
  } catch(e){
    check(ticket);
    if(body && e.message.endsWith(' 409')){
      await forget();check(ticket);message('版本衝突，請從 Gateway 重新拉取後再編輯');return;
    }
    if(!body && e.message.endsWith(' 404')){
      await forget();check(ticket);message('主庫未找到原操作；請重新拉取後核對');return;
    }
    message('尚未取得提交回執，請核對或重試原操作');return;
  }
  if(!same(got,r))throw Error('主庫回執與本次操作不符');
  await forget();check(ticket);displayReceipt(got);clearDetail();
  await list();await open(r.id);
}
async function run(action){
  if(busy)return;
  busy=true;el('work').setAttribute('aria-busy','true');const ticket=generation;
  try {await action();}
  catch(e){
    if(ticket===generation)message(e.name==='OperationError'?'Master Password 驗證失敗':
      /fetch|NetworkError|network/i.test(e.message)?'Gateway 連線失敗':e.message);
  } finally {if(ticket===generation){busy=false;el('work').setAttribute('aria-busy','false');}}
}
for(const [id,fn] of Object.entries({unlock,refresh:list,'new-login':()=>draft('login'),'new-note':()=>draft('secure-note'),
  pull:()=>open(selected.id),close:()=>{clearDetail();message('已關閉詳情');},save,retry:submit,
  'show-pass':async()=>{
    await confirmUse();
    if(selected.row){
      const fresh=await fetchRecord(selected.id);
      if(!same(fresh.row,selected.row)){clearDetail();throw Error('項目版本已變更，請重新選取');}
      if(!el('field-password').dataset.edited)el('field-password').value=fresh.data.record.fields.password??'';
    }else{await api('GET','/items');}
    el('field-password').type='text';message('本次密碼已揭示');
  }}))
  el(id).onclick=()=>run(fn);
el('lock').onclick=lock;
el('add-field').onclick=()=>{if(active && !busy && selected)customField();};
