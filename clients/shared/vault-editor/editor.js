import {origin,integrated,dailyControls} from './endpoint.js';
import {loadProfile, addProfile, rememberId, itemIds,pendingDevice,installPolicyKey} from './profile.js';
import {generateDevice,publicIdentity} from './identity.js';
import {portal} from './connect.js';
import {initializeProfile, unlockVault, encryptItem, decryptItem, ciphertextHash,createPolicyKey,signPolicyChange} from './keys.js';
import {requestItem} from './api.js';
import {watchBackup, matchesReceipt, rememberOperation, previousOperation, forgetOperation, definiteRejection} from './backup-status.js';

const el = id => document.getElementById(id);
const recheckOnReconnect = document.documentElement.dataset.reconnect === 'lock';
const fields = ['title', 'site', 'username', 'password'];
const lockChannel = new BroadcastChannel('kagishiro-vault-lock');
let profile, device, key, token, id, version, pending, busy = false, epoch = 0, inFlight;
let loadedCiphertext;
const daily = dailyControls ? (await import('./controls.js')).attach(() => ({profile,key,token,id,version,loadedCiphertext})) : null;
const backup = watchBackup(el('backup'), async item => {
  const {status, data} = await requestItem(profile.device, token, item, undefined, AbortSignal.timeout(8000), 'backup');
  if (status !== 200) throw Error('unverified status');
  return data;
});
function track() { if (integrated) backup.show(id, version); }
function resolved() { if (integrated) forgetOperation(profile.vault); pending = null; }

function showFields(values = {}) {
  for (const name of fields) el(name).value = values[name] ?? '';
}

function controls() {
  el('unlock').disabled = busy;
  el('add').disabled = busy || !!pending;
  el('items').disabled = busy || !!pending;
  el('pull').disabled = busy || !id;
  el('retry').hidden = !pending;
  el('retry').disabled = busy;
  el('retry').textContent = pending?.allowRetry ? '重送原操作' : '確認上次儲存';
  el('save').disabled = busy || !!pending || (!!id && !version);
  if (daily) el('password').required = !id;
  for (const name of fields) el(name).disabled = busy || !!pending || (!!id && !version);
  el('item-id').textContent = id || '—';
  el('version').textContent = version ? 'v' + version : '—';
}

function selectItem(next) {
  daily?.clear();
  loadedCiphertext = null;
  id = next || null; version = null; pending = null;
  el('items').value = id || '';
  showFields(); el('primary').textContent = id ? '請重新拉取' : '尚未儲存';
  track();
}

async function options() {
  const ids = await itemIds();
  el('items').replaceChildren(new Option('新項目', ''), ...ids.map(value => new Option(value, value)));
  return ids;
}

function lock() {
  daily?.clear();
  loadedCiphertext = null;
  epoch++;
  if (integrated) backup.stop();
  inFlight?.abort();
  key = null; token = null; pending = null; busy = false;
  showFields(); el('master').value = ''; el('session').value = '';
  id = null; version = null;
  el('items').replaceChildren(); el('primary').textContent = '';
  el('workspace').hidden = true; el('access').hidden = false; el('lock').hidden = true;
  el('state').textContent = '已鎖定'; controls();
}

function run(task, onFailure) {
  return async event => {
    event.preventDefault();
    if (busy) return;
    const ticket = epoch;
    const active = () => epoch === ticket;
    busy = true; inFlight = new AbortController(); controls();
    try { await task(active, inFlight.signal); }
    catch { if (active()) onFailure(); }
    finally { if (active()) { busy = false; inFlight = null; controls(); } }
  };
}

async function unlock(active, signal) {
  const password = el('master').value, credential = el('session').value;
  el('master').value = ''; el('session').value = '';
  if (!password || !credential || password === credential) throw Error('separate credentials required');
  let unlocked = profile ? await unlockVault(password,profile) : null;
  const connection = integrated ? await portal(credential,device,signal) : null;
  if (connection && profile && Object.entries(connection.binding).some(([k,v])=>profile[k]!==v)) throw Error('wrong deployment');
  if (!profile) {
    if (connection && !connection.first) throw Error('original device profile required');
    const created = await initializeProfile(password,connection?.binding,device);
    if (daily) created.policyKey = await createPolicyKey(password,created);
    if (!active()) return;
    await addProfile(created);
    profile = created;
  }
  unlocked ??= await unlockVault(password, profile);
  const provePolicyLogin = daily ? challenge => signPolicyChange(password,profile,challenge) : null;
  const access = connection ? await connection.exchange(profile,unlocked,provePolicyLogin) : credential;
  if (daily && !profile.policyKey) profile = await installPolicyKey(await createPolicyKey(password,profile));
  if (!active()) return;
  const ids = await options();
  if (!active()) return;
  key = unlocked; token = access; selectItem(ids.at(-1));
  if (daily) await daily.open();
  if (integrated) {
    const original = previousOperation(profile.vault);
    if (original) {
      selectItem(original.id); pending = original;
      el('primary').textContent = '儲存結果待確認';
    }
  }
  el('access').hidden = true; el('workspace').hidden = false; el('lock').hidden = false;
  el('unlock').textContent = '解鎖'; el('state').textContent = '已解鎖';
}

async function submit(active, signal) {
  const op = pending;
  if (!navigator.onLine) {
    if (op.attempted) throw Error('cannot verify');
    if (recheckOnReconnect) {
      op.notSent = true;
      if (integrated) forgetOperation(profile.vault);
      el('primary').textContent = '離線 · 變更僅在本頁等待重新驗證';
      return;
    }
    resolved(); el('primary').textContent = '未儲存 · 送出前已離線'; return;
  }
  const replay = op.attempted;
  op.attempted = true;
  const {status, data} = await requestItem(profile.device, token, op.id, op.body, signal);
  if (!active()) return;
  if (status === 403) {
    // A failed proof on an automatic transport retry cannot exclude a prior durable write.
    el('primary').textContent = integrated ? '儲存結果待確認 · 請重新登入並查證' : '結果待確認：授權遭拒，請重新登入並拉取';
    return;
  }
  if (definiteRejection(status, data.error) && (!replay || data.error === 'version-conflict')) {
    resolved();
    el('primary').textContent = integrated ? (data.error === 'version-conflict' ?
      '未儲存 · 前版衝突，請重新拉取' : '未儲存 · 主庫拒絕本次操作') :
      (data.error === 'version-conflict' ? '儲存失敗：版本衝突，請重新拉取' : '儲存遭拒，請重新登入或拉取');
    return;
  }
  if (status !== 200 || !matchesReceipt(op,data)) throw Error('no matching receipt');
  if (!active()) return;
  version = data.version; resolved(); track();
  el('primary').textContent = '主庫已保存';
}

async function verifyPending(active, signal, maySend = true) {
  if (!integrated || (maySend && pending.allowRetry)) return submit(active, signal);
  const op = pending;
  const read = suffix => requestItem(profile.device, token, op.id, undefined, signal, suffix);
  const found = await read('operations/' + op.operationId);
  if (!active()) return;
  if (found.status === 200 && matchesReceipt(op, found.data)) {
    version = found.data.version; resolved(); track();
    await pull(active, signal);
    if (active()) el('primary').textContent = '主庫已保存 · 已查回原操作';
    return;
  }
  if (found.status !== 404 || found.data.error !== 'operation-not-found') throw Error('uncertain');
  const latest = await read('');
  if (!active()) return;
  if (latest.status !== 200 && !(latest.status === 404 && latest.data.error === 'item-not-found')) throw Error('uncertain');
  if ((latest.status === 404 ? null : latest.data.version) !== op.expectedVersion) {
    // The original request may have committed between the first lookup and the head read.
    const again = await read('operations/' + op.operationId);
    if (!active()) return;
    if (again.status === 200 && matchesReceipt(op,again.data)) {
      version = again.data.version; resolved(); track(); await pull(active,signal);
      if (active()) el('primary').textContent = '主庫已保存 · 已查回原操作';
      return;
    }
    if (again.status !== 404 || again.data.error !== 'operation-not-found') throw Error('uncertain');
    resolved(); el('primary').textContent = '未儲存 · 前版衝突，請重新拉取'; return;
  }
  if (!op.body) {
    resolved(); el('primary').textContent = '原操作尚未查得 · 請重新拉取後輸入修改'; return;
  }
  op.allowRetry = true;
  el('primary').textContent = '原操作尚未查得 · 可重送原操作';
}

async function save(active, signal) {
  if (!key || pending) return;
  const item = id || crypto.randomUUID();
  const values = Object.fromEntries(fields.map(name => [name, el(name).value]));
  if (daily && !values.password && id && version) {
    const row = await requestItem(profile.device,token,id,undefined,signal);
    if (!active() || row.status !== 200 || row.data.version !== version) throw Error('read current version first');
    values.password = (await decryptItem(profile,key,id,version,row.data.ciphertext)).password;
  }
  const ciphertext = await encryptItem(profile, key, item, (version ?? 0) + 1, values);
  if (!active()) return;
  await rememberId(item);
  if (!active()) return;
  if (!id) el('items').add(new Option(item, item));
  id = item; el('items').value = item;
  const body = {operationId: crypto.randomUUID(), expectedVersion: version, ciphertext};
  const digest = await ciphertextHash(ciphertext);
  if (!active()) return;
  pending = {id, body, operationId:body.operationId, expectedVersion:version, digest};
  if (integrated) rememberOperation(profile.vault,pending);
  el('primary').textContent = '正在儲存';
  await submit(active, signal);
  if (daily && active()) el('password').value = '';
}

async function pull(active, signal) {
  if (!key || !id) return;
  if (pending && integrated) return verifyPending(active, signal, false);
  const originalId = id;
  const {status, data} = await requestItem(profile.device, token, id, undefined, signal);
  if (!active()) return;
  if (status !== 200 || data.id !== originalId || !Number.isSafeInteger(data.version) ||
      data.version < 1 || (version && data.version < version) ||
      data.ciphertextSha256 !== await ciphertextHash(data.ciphertext)) throw Error('invalid read');
  const values = await decryptItem(profile, key, originalId, data.version, data.ciphertext);
  if (!active()) return;
  // A stale read cannot resolve an operation whose reply was lost.
  if (pending && data.version <= (pending.body.expectedVersion ?? 0)) {
    el('primary').textContent = '結果待確認，請確認上次儲存';
    return;
  }
  pending = null; version = data.version; track();
  if (daily) {values.password = ''; loadedCiphertext = data;}
  showFields(values); el('primary').textContent = '已從主庫拉取';
}

const uncertain = () => {
  if (pending) pending.allowRetry = false;
  el('primary').textContent = pending ? (integrated ? '儲存結果待確認' : '結果待確認，請確認上次儲存') : '未儲存';
};
el('endpoint').textContent = '本機端點 ' + origin;
el('lock').onclick = () => { lock(); lockChannel.postMessage('lock'); };
lockChannel.onmessage = event => { if (event.data === 'lock') lock(); };
addEventListener('pagehide', lock);
if (recheckOnReconnect) addEventListener('online', async () => {
  if (!key || !token) return;
  const oldDevice = device, oldToken = token, item = id;
  // Clear decrypted fields and unsent edits synchronously before another UI
  // action can run. A read-only membership query cannot retransmit the edit.
  lock(); lockChannel.postMessage('lock');
  const generation = epoch;
  if (!item) return;
  try {
    const response = await requestItem(oldDevice, oldToken, item, undefined, AbortSignal.timeout(5000), 'membership');
    if (epoch === generation && !key) el('state').textContent = response.status===403 && response.data.error==='device-revoked'
      ? '已撤銷 · Vault 已鎖定' : '已鎖定 · 請重新驗證';
  } catch { if (epoch === generation && !key) el('state').textContent = '無法核對設備 · Vault 已鎖定'; }
});
el('access').onsubmit = run(unlock, () => { el('state').textContent = '解鎖失敗，Vault 已鎖定'; });
el('editor').onsubmit = run(save, uncertain);
el('retry').onclick = run(verifyPending, uncertain);
el('pull').onclick = run(pull, () => {
  if (pending) uncertain(); else el('primary').textContent = '拉取失敗';
});
el('items').onchange = () => { selectItem(el('items').value); controls(); };
el('add').onclick = () => { selectItem(null); controls(); el('title').focus(); };

try {
  profile = await loadProfile();
  if (integrated) {
    device = profile?.device ?? await pendingDevice(generateDevice);
    el('device').textContent = (await publicIdentity(device)).jkt;
    el('binding').hidden = false;
  } else if (profile && profile.deployment !== origin) throw Error('deployment mismatch');
  el('unlock').textContent = profile ? '解鎖' : '建立本地測試 Vault';
  el('unlock').disabled = false;
} catch { el('state').textContent = '無法讀取本機設備材料'; }
