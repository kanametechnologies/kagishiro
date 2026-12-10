const el=id=>document.getElementById(id);
const bytes=crypto.getRandomValues(new Uint8Array(32));
const tab=btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
let pending=null, expires=0, timer, generation=0;
const protectedPath='/manage/devices';
async function call(action,body) {
  const response=await fetch('/management/'+action,{method:body?'POST':'GET',credentials:'same-origin',
    headers:{'Content-Type':'application/json','X-Kagishiro-Page':tab},body:body?JSON.stringify(body):undefined,
    cache:'no-store',redirect:'error'});
  if(!response.ok)throw Error('管理會話已失效');
  return response.json();
}
function locked(message='使用已授權的 Chrome 設備確認身分。') {
  generation++; pending=null; expires=0; clearTimeout(timer);
  el('scope').replaceChildren(); el('devices').replaceChildren(); el('details').hidden=true;
  el('title').textContent='管理登入'; el('status').textContent=message;
  el('start').hidden=false; el('cancel').hidden=true; el('start').disabled=false;
}
async function read() {
  const current=generation;
  try {
    const data=await call('devices');
    if(current!==generation || !expires || document.hidden)return;
    const dl=el('scope'); dl.replaceChildren();
    for(const [label,key] of [['Owner','owner'],['部署','deployment'],['Vault','vault']]){
      const dt=document.createElement('dt'),dd=document.createElement('dd');
      dt.textContent=label; dd.textContent=data[key]; dd.dataset.field=key; dl.append(dt,dd);
    }
    el('devices').replaceChildren(...data.devices.map(row=>{
      const box=document.createElement('article'), name=document.createElement('strong'), id=document.createElement('code');
      name.textContent=row.name+(row.current?' · 目前設備':''); id.textContent=row.id;
      box.dataset.id=row.id; box.dataset.state=row.state; box.dataset.current=String(row.current);
      box.append(name,document.createElement('br'),id,document.createElement('br'),
        document.createTextNode(row.kind+' · '+row.state)); return box;
    }));
    el('title').textContent='設備管理'; el('status').textContent='已登入'; el('details').hidden=false;
    el('start').hidden=true; el('cancel').hidden=true;
  } catch {if(current===generation)locked('管理會話已結束，請重新登入。');}
}
function abandon(message) {
  const request=pending;
  locked(message);
  if(request)void call('cancel',{request}).catch(()=>{});
}
el('start').onclick=async()=>{
  el('start').disabled=true;
  const current=++generation;
  try {
    const {request}=await call('start',{});
    if(current!==generation)return;
    pending=request; el('start').hidden=true; el('cancel').hidden=false;
    el('status').textContent='請在可信插件頁完成確認。';
    window.postMessage({type:'kg-management-open',request},location.origin);
    timer=setTimeout(()=>abandon('登入請求已過期，請重新開始。'),120000);
  } catch {if(current===generation)locked('無法啟動管理登入。');}
};
el('cancel').onclick=()=>abandon('已取消這次登入。');
window.addEventListener('message',async event=>{
  const data=event.data;
  if(event.source!==window||event.origin!==location.origin||data?.type!=='kg-management-result'
    ||!pending||data.request!==pending)return;
  if(data.state!=='confirmed'){abandon(data.state==='cancelled'?'已取消這次登入。':'未能確認身分，請重新登入。');return;}
  const request=pending,current=generation;
  try {
    const result=await call('claim',{request});
    if(current!==generation)return;
    clearTimeout(timer); pending=null; expires=result.expires;
    timer=setTimeout(()=>locked('管理會話已到期。'),Math.max(0,expires*1000-Date.now()));
    if(location.pathname!==protectedPath)history.pushState(null,'',protectedPath);
    await read();
  } catch {if(current===generation)locked('管理登入未完成或已過期。');}
});
el('refresh').onclick=read;
el('logout').onclick=async()=>{
  const logout=call('logout',{}); locked('正在登出…');
  try{await logout;locked('已登出。');}catch{locked('管理會話無法使用。');}
  if(location.pathname!== '/manage/')history.replaceState(null,'','/manage/');
};
addEventListener('pagehide',()=>locked());
addEventListener('pageshow',e=>{if(e.persisted)locked();});
addEventListener('popstate',()=>locked());
document.addEventListener('visibilitychange',()=>{
  if(!expires)return;
  if(document.hidden){
    el('details').hidden=true;el('scope').replaceChildren();el('devices').replaceChildren();
  }else if(Date.now()>=expires*1000){
    locked('管理會話已到期。');
  }else{
    void read();
  }
});
