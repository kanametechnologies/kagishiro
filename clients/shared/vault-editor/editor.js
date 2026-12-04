import {origin,integrated} from './endpoint.js';
import {loadProfile, addProfile, rememberId, itemIds,pendingDevice} from './profile.js';
import {generateDevice,publicIdentity} from './identity.js';
import {portal} from './connect.js';
import {initializeProfile, unlockVault, encryptItem, decryptItem, ciphertextHash} from './keys.js';
import {requestItem} from './api.js';

const el = id => document.getElementById(id);
const fields = ['title', 'site', 'username', 'password'];
const lockChannel = new BroadcastChannel('kagishiro-vault-lock');
let profile, device, key, token, id, version, pending, busy = false, epoch = 0, inFlight;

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
  el('save').disabled = busy || !!pending || (!!id && !version);
  for (const name of fields) el(name).disabled = busy || !!pending || (!!id && !version);
  el('item-id').textContent = id || '—';
  el('version').textContent = version ? 'v' + version : '—';
}

function selectItem(next) {
  id = next || null; version = null; pending = null;
  el('items').value = id || '';
  showFields(); el('primary').textContent = id ? '請重新拉取' : '尚未儲存';
}

async function options() {
  const ids = await itemIds();
  el('items').replaceChildren(new Option('新項目', ''), ...ids.map(value => new Option(value, value)));
  return ids;
}

function lock() {
  epoch++;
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
    if (!active()) return;
    await addProfile(created);
    profile = created;
  }
  unlocked ??= await unlockVault(password, profile);
  const access = connection ? await connection.exchange(profile,unlocked) : credential;
  if (!active()) return;
  const ids = await options();
  if (!active()) return;
  key = unlocked; token = access; selectItem(ids.at(-1));
  el('access').hidden = true; el('workspace').hidden = false; el('lock').hidden = false;
  el('unlock').textContent = '解鎖'; el('state').textContent = '已解鎖';
}

async function submit(active, signal) {
  const op = pending;
  const {status, data} = await requestItem(profile.device, token, op.id, op.body, signal);
  if (!active()) return;
  if (status === 403) {
    // A failed proof on an automatic transport retry cannot exclude a prior durable write.
    el('primary').textContent = '結果待確認：授權遭拒，請重新登入並拉取';
    return;
  }
  if (status === 409) {
    pending = null;
    el('primary').textContent = data.error === 'version-conflict' ? '儲存失敗：版本衝突，請重新拉取' :
      '儲存遭拒，請重新登入或拉取';
    return;
  }
  if (status !== 200 || data.id !== op.id || data.operationId !== op.body.operationId ||
      data.version !== (op.body.expectedVersion ?? 0) + 1 ||
      data.ciphertextSha256 !== await ciphertextHash(op.body.ciphertext)) throw Error('no matching receipt');
  if (!active()) return;
  version = data.version; pending = null;
  el('primary').textContent = '主庫已保存';
}

async function save(active, signal) {
  if (!key || pending) return;
  const item = id || crypto.randomUUID();
  const values = Object.fromEntries(fields.map(name => [name, el(name).value]));
  const ciphertext = await encryptItem(profile, key, item, (version ?? 0) + 1, values);
  if (!active()) return;
  await rememberId(item);
  if (!active()) return;
  if (!id) el('items').add(new Option(item, item));
  id = item; el('items').value = item;
  pending = {id, body: {operationId: crypto.randomUUID(), expectedVersion: version, ciphertext}};
  el('primary').textContent = '正在儲存';
  await submit(active, signal);
}

async function pull(active, signal) {
  if (!key || !id) return;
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
  pending = null; version = data.version;
  showFields(values); el('primary').textContent = '已從主庫拉取';
}

const uncertain = () => { el('primary').textContent = pending ? '結果待確認，請確認上次儲存' : '儲存失敗'; };
el('endpoint').textContent = '本機端點 ' + origin;
el('lock').onclick = () => { lock(); lockChannel.postMessage('lock'); };
lockChannel.onmessage = event => { if (event.data === 'lock') lock(); };
addEventListener('pagehide', lock);
el('access').onsubmit = run(unlock, () => { el('state').textContent = '解鎖失敗，Vault 已鎖定'; });
el('editor').onsubmit = run(save, uncertain);
el('retry').onclick = run(submit, uncertain);
el('pull').onclick = run(pull, () => {
  el('primary').textContent = pending ? '結果待確認，請確認上次儲存' : '拉取失敗';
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
