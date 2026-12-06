import {createHeader, proof, unlock} from './login.js';
import {encryptItem, decryptItem, ciphertextHash} from './keys.js';
import {watchBackup, matchesReceipt, rememberOperation, previousOperation, forgetOperation, definiteRejection} from './endpoint.js';

const $ = id => document.getElementById(id);
const fieldIds = ['title', 'site', 'username', 'password'];
const channel = new BroadcastChannel('kagishiro-web-test-lock');
let header, session, records = [], selected, mode = 'view', generation = 0, busy = false, pending;
const backup = watchBackup($('backup'), id => api('items/' + id + '/backup'));
function resolved() { forgetOperation(header.vault); pending = null; }

function message(id, value = '', error = false) {
  $(id).textContent = value;
  $(id).dataset.error = String(error);
}
async function api(path, method = 'GET', body, token = session?.token) {
  const headers = {};
  if (token) headers.Authorization = 'Bearer ' + token;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch('/api/' + path, {method, headers, body: JSON.stringify(body),
    cache: 'no-store', redirect: 'error', credentials: 'omit', signal: AbortSignal.timeout(10000)});
  const data = await r.json();
  if (!r.ok) throw Object.assign(Error(data.error || 'request-failed'), {status:r.status});
  return data;
}
function controls() {
  $('enter').disabled = busy || header === undefined;
  $('editor').inert = busy;
  $('items').inert = busy || !!pending;
  $('add').disabled = $('reload').disabled = busy || !!pending;
  $('retry').hidden = !pending;
  $('retry').textContent = pending?.allowRetry ? '重送原操作' : '確認上次儲存';
  $('cancel').disabled = $('save').disabled = !!pending;
  if (pending) for (const f of fieldIds) $(f).readOnly = true;
}
function authForm() {
  const creating = header === null;
  $('authTitle').textContent = creating ? '建立測試密碼庫' : '解鎖密碼庫';
  $('hint').textContent = creating ? '首次使用，請自訂一組測試主密碼。' : '輸入 Master Password 查看已保存的項目。';
  $('confirmRow').hidden = !creating;
  $('confirm').required = creating;
  $('enter').textContent = creating ? '建立並解鎖' : '解鎖';
}
function conceal() {
  $('password').type = 'password';
  $('reveal').textContent = '顯示';
  $('reveal').setAttribute('aria-pressed', 'false');
}
function lock(broadcast = false) {
  const token = session?.token;
  generation++;
  backup.stop();
  session = null; records = []; selected = null; pending = null; busy = false; mode = 'view';
  $('items').replaceChildren();
  for (const id of [...fieldIds, 'master', 'confirm']) $(id).value = '';
  $('revision').textContent = $('detailTitle').textContent = $('count').textContent = '';
  $('editor').hidden = $('desk').hidden = $('lock').hidden = true;
  $('entry').hidden = false;
  conceal(); message('notice'); message('authStatus'); controls();
  if (token) api('logout', 'POST', {}, token).catch(() => {});
  if (broadcast) channel.postMessage('lock');
}
channel.onmessage = e => { if (e.data === 'lock') lock(); };
$('lock').onclick = () => { lock(true); $('master').focus(); };
addEventListener('pagehide', () => lock());

const errors = {'wrong-password':'Master Password 不正確，請再試一次。', 'mismatch':'兩次輸入的 Master Password 不一致。',
  'already-created':'密碼庫已在另一個頁面建立，請重新整理後解鎖。', 'save-conflict':'主庫已有新版。你的輸入仍在畫面上，可先記下修改，再按「重新拉取」。',
  'lost-receipt':'儲存結果待確認', 'try-later':'請稍後再試。'};
function run(task, failure) {
  return async event => {
    event.preventDefault();
    if (busy) return;
    const turn = generation;
    const active = () => turn === generation;
    busy = true; controls();
    try { await task(active); }
    catch (e) {
      if (!active()) return;
      if (e.message === 'locked' && session) {
        lock(); message('authStatus', '登入已到期，請重新解鎖。', true);
      } else {
        message(session ? 'notice' : 'authStatus', errors[e.message] || failure, true);
      }
    } finally { if (active()) { busy = false; controls(); } }
  };
}

function dirty() {
  return mode !== 'view' && fieldIds.some(f => $(f).value !== (selected?.fields[f] ?? ''));
}
function mayLeave() { return !dirty() || window.confirm('放棄這次尚未保存的修改？'); }
function drawList() {
  const nodes = records.map(record => {
    const btn = document.createElement('button');
    btn.className = 'item'; btn.type = 'button'; btn.textContent = record.fields.title;
    btn.setAttribute('aria-current', String(selected?.id === record.id));
    const sub = document.createElement('small'); sub.textContent = record.fields.username;
    btn.append(sub);
    btn.onclick = () => { if (mayLeave()) { display(record); message('notice'); } };
    const li = document.createElement('li'); li.append(btn); return li;
  });
  $('items').replaceChildren(...nodes);
  $('count').textContent = String(records.length);
  $('emptyList').hidden = records.length > 0;
}
function display(record, next = 'view') {
  selected = record; mode = next; pending = null;
  const visible = !!record || next === 'create';
  $('empty').hidden = visible; $('editor').hidden = !visible;
  $('detailTitle').textContent = next === 'create' ? '新增項目' : next === 'edit' ? '編輯項目' : (record?.fields.title || '項目詳情');
  $('revision').textContent = record ? '登入項目 · v' + record.version : '登入項目';
  for (const f of fieldIds) { $(f).value = record?.fields[f] || ''; $(f).readOnly = next === 'view'; }
  conceal(); $('edit').hidden = next !== 'view'; $('save').hidden = $('cancel').hidden = next === 'view'; drawList();
  backup.show(record?.id, record?.version);
}
async function list(current) {
  const {items} = await api('items', 'GET', undefined, current.token);
  return Promise.all(items.map(async item => ({id: item.id, version: item.version,
    fields: await decryptItem(current.profile, current.key, item.id, item.version, item.ciphertext)})));
}
$('auth').onsubmit = run(async active => {
  const pw = $('master').value, confirm = $('confirm').value;
  $('master').value = $('confirm').value = '';
  if (!header && pw !== confirm) throw Error('mismatch');
  message('authStatus', '正在解鎖…');
  if (!header) {
    const created = await createHeader(pw);
    if (!active()) return;
    await api('vault', 'POST', created);
    header = created; authForm();
  }
  const keys = await unlock(header, pw);
  if (!active()) return;
  const {challenge} = await api('challenge', 'POST', {});
  const signature = await proof(keys.signer, header.vault, challenge);
  if (!active()) return;
  const {session:token} = await api('login', 'POST', {challenge, signature});
  const current = {key: keys.key, profile: keys.profile, token};
  try {
    const rows = await list(current);
    if (!active()) return;
    session = current; records = rows; display(records[0]);
    const old = previousOperation(header.vault);
    if (old) {
      display(records.find(r=>r.id===old.id), 'edit');
      pending = old;
    }
    $('entry').hidden = true; $('desk').hidden = $('lock').hidden = false;
    message('authStatus'); message('notice', old ? '儲存結果待確認' : '');
  } finally { if (session !== current) api('logout','POST',{},token).catch(() => {}); }
}, '解鎖失敗，請檢查本機服務後重試。');

$('add').onclick = () => { if (mayLeave()) { display(null, 'create'); message('notice'); $('title').focus(); } };
$('edit').onclick = () => { if (selected) { display(selected, 'edit'); message('notice'); $('title').focus(); } };
$('cancel').onclick = () => { if (mayLeave()) { display(selected || records[0]); message('notice'); } };
$('reveal').onclick = () => {
  const show = $('password').type === 'password';
  $('password').type = show ? 'text' : 'password'; $('reveal').textContent = show ? '隱藏' : '顯示';
  $('reveal').setAttribute('aria-pressed', String(show));
};
$('reload').onclick = run(async active => {
  if (!mayLeave()) return;
  const rows = await list(session);
  if (!active()) return;
  records = rows; display(records.find(x => x.id === selected?.id) || rows[0]);
  message('notice', '已從本機主庫拉取。');
}, '無法拉取資料，請檢查本機服務。');
async function submit(active) {
  const op = pending;
  if (!navigator.onLine) {
    if (op.attempted) throw Error('lost-receipt');
    resolved(); message('notice', '未儲存 · 送出前已離線', true); return;
  }
  const replay = op.attempted;
  op.attempted = true;
  let receipt;
  try { receipt = await api('items/' + op.id, 'PUT', op.body); }
  catch (e) {
    if (!active()) return;
    if (definiteRejection(e.status,e.message) && (!replay || e.message === 'version-conflict')) {
      resolved(); for (const f of fieldIds) $(f).readOnly = false;
      message('notice', e.message === 'version-conflict' ? '未儲存 · 前版衝突，主庫已有新版，請重新拉取' : '未儲存 · 主庫拒絕本次操作', true);
      return;
    }
    op.allowRetry = false;
    if (e.message === 'locked') throw e;
    throw Error('lost-receipt');
  }
  if (!active()) return;
  if (!matchesReceipt(op,receipt)) { op.allowRetry = false; throw Error('lost-receipt'); }
  const record = {id: op.id, version:receipt.version, fields:op.fields};
  resolved();
  records = [record, ...records.filter(x => x.id !== op.id)]; display(record);
  message('notice', '已保存至本機主庫 · v' + record.version);
}
$('editor').onsubmit = run(async active => {
  if (mode === 'view' || pending) return;
  const fields = Object.fromEntries(fieldIds.map(f => [f, $(f).value]));
  if (!fields.title.trim()) { message('notice','請填寫項目名稱。',true); return; }
  const id = selected?.id || crypto.randomUUID(), expectedVersion = selected?.version || null;
  const ciphertext = await encryptItem(session.profile, session.key, id, (expectedVersion ?? 0) + 1, fields);
  const digest = await ciphertextHash(ciphertext), operationId = crypto.randomUUID();
  if (!active()) return;
  pending = {id, fields, operationId, expectedVersion, digest, body:{operationId, expectedVersion, ciphertext}};
  rememberOperation(header.vault,pending);
  await submit(active);
}, '保存失敗，請稍後再試。');

$('retry').onclick = run(async active => {
  const op = pending;
  if (!op) return;
  if (op.allowRetry) return submit(active);
  const lookup = async () => {
    try { return await api('items/' + op.id + '/operations/' + op.operationId); }
    catch(e) { if (e.status === 404 && e.message === 'operation-not-found') return null; throw e; }
  };
  let found = await lookup();
  if (!active()) return;
  const rows = await list(session);
  if (!active()) return;
  const current = rows.find(r=>r.id === op.id);
  if (!found && (current?.version ?? null) !== op.expectedVersion) found = await lookup();
  if (!active()) return;
  if (found) {
    if (!matchesReceipt(op,found) || !current || current.version < found.version) throw Error('lost-receipt');
    resolved(); records = rows; display(current); message('notice','主庫已保存 · 已查回原操作'); return;
  }
  if ((current?.version ?? null) !== op.expectedVersion) {
    resolved(); records = rows; display(current); message('notice','未儲存 · 前版衝突，主庫已有新版，請重新拉取',true); return;
  }
  if (!op.body) {
    resolved(); records = rows; display(current); message('notice','原操作尚未查得 · 請重新拉取後輸入修改'); return;
  }
  op.allowRetry = true; message('notice','原操作尚未查得 · 可重送原操作');
}, '儲存結果待確認');

try {
  header = (await api('vault')).header;
  authForm(); controls();
} catch { message('authStatus', '無法連接本機密碼庫，請重新整理頁面。', true); }
