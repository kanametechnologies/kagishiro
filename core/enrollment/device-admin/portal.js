const el = id => document.getElementById(id);
const stateNames = {active:'已登錄',pending:'待批准',revoked:'已撤銷'};
let challenge, selected;

async function post(path, body) {
  const r = await fetch(path, {method:'POST',credentials:'same-origin',cache:'no-store',
    headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  if (!r.ok) throw Error('權限或證明遭拒');
  return r.json();
}
function guarded(action) {
  return async e => {
    e?.preventDefault();
    try { await action(); }
    catch (error) { el('status').textContent=error.message; }
  };
}
function cell(row,text) { const td=row.insertCell(); td.textContent=text; return td; }
function button(parent,title,action) {
  const node=document.createElement('button'); node.textContent=title;
  node.onclick=guarded(action); parent.append(node);
}
function detail(parent,cls,text) {
  const node=document.createElement('span');node.className=cls;node.textContent=text;parent.append(node);
}
function timeCell(row,stamp,fallback) {
  const td=cell(row,'');
  detail(td,'time',stamp?stamp.replace('T','\n').replace('+00:00',''):fallback);
}
export function render(view) {
  el('devices').replaceChildren(); el('events').replaceChildren();
  for (const d of view.devices??[]) {
    const row=el('devices').insertRow(); row.dataset.id=d.id; row.dataset.state=d.state;
    cell(row,d.name+(d.current?'（目前設備）':'')); cell(row,d.kind);detail(cell(row,''),'identifier',d.id);
    timeCell(row,d.registered,'尚未登錄');timeCell(row,d.last_used,'尚未使用');cell(row,stateNames[d.state]);
    const actions=cell(row,'');
    if (d.state==='active') for (const [op,label] of [['rename','重新命名'],['revoke','撤銷']]) {
      button(actions,label,()=>{
        selected={op,d}; el('choiceTitle').textContent=label; el('target').textContent=d.name+' · '+d.id;
        el('newName').value=d.name; el('nameLabel').hidden=op!=='rename'; el('choice').hidden=false;
        el('pending').hidden=true;
      });
    }
  }
  for (const e of view.events??[]) {
    const row=el('events').insertRow(); row.dataset.event=e.event_id;
    cell(row,String(e.seq)); const refs=cell(row,'');
    detail(refs,'event-label',e.kind==='paired'?'配對完成':'撤銷權威已提交');
    detail(refs,'identifier','設備 '+e.target);detail(refs,'identifier','事件 '+e.event_id);
    timeCell(row,e.occurred);cell(row,e.delivery==='pending'?'待通知':'已送達');
    const routes=cell(row,e.paths?'':'—');
    if (e.paths) {
      const count=Object.values(e.paths).filter(Boolean).length;
      detail(routes,'event-label',(e.allConfirmed?'各路徑已確認生效':'等待各路徑確認')+' '+count+'/'+Object.keys(e.paths).length);
      const labels={'vault-read':'讀取 Vault','vault-write':'寫入 Vault','session-renewal':'續期會話','pair-approval':'批准設備','disaster-read':'災時唯讀'};
      for (const [k,v] of Object.entries(e.paths)) detail(routes,'paths',labels[k]+' · '+(v?'已確認':'待確認'));
    }
  }
  if (view.receipt) {
    const r=view.receipt;
    el('receipt').textContent='操作 '+r.op+(r.event_id?' · 權威序號 '+r.sequence+' · 事件 '+r.event_id:' · 已重新命名');
  }
}
async function prepare(action,target='',name='',op='') {
  if (action==='rename'||action==='revoke') {
    op=crypto.randomUUID(); sessionStorage.setItem('last-device-operation',op); el('lookup').disabled=false;
  }
  challenge=await post('/prepare',{action,target,name,op});
  el('challenge').value=JSON.stringify(challenge); el('proof').value='';
  el('choice').hidden=true; el('pending').hidden=false; el('status').textContent='等待本設備確認';
}
el('login').onsubmit=guarded(async()=>{
  try { await post('/login',{ownerCode:el('owner').value,mfaCode:el('mfa').value,device:el('actor').value}); }
  finally { el('owner').value=''; el('mfa').value=''; }
  el('login').hidden=true; el('desk').hidden=false;
  el('lookup').disabled=!sessionStorage.getItem('last-device-operation'); el('status').textContent='Owner 已登入';
});
el('list').onclick=guarded(()=>prepare('list'));
el('lookup').onclick=guarded(()=>prepare('lookup','','',sessionStorage.getItem('last-device-operation')));
el('confirm').onclick=guarded(()=>prepare(selected.op,selected.d.id,selected.op==='rename'?el('newName').value:''));
el('cancel').onclick=el('discard').onclick=()=>{
  selected=null; challenge=null; el('choice').hidden=true; el('pending').hidden=true;
  el('challenge').value=''; el('proof').value=''; el('status').textContent='已取消';
};
el('submit').onclick=guarded(async()=>{
  const packet={nonce:challenge.nonce,proof:el('proof').value.trim()};
  el('pending').hidden=true; el('proof').value=''; el('challenge').value=''; challenge=null;
  try { render(await post('/apply',packet)); el('status').textContent='已取得權威結果'; }
  catch (e) { if (e instanceof TypeError) throw Error('回覆中斷。請查回上次操作。'); throw e; }
});
