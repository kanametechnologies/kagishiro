import assert from 'node:assert/strict';
import {createHash,randomUUID} from 'node:crypto';
import {readFile,readdir} from 'node:fs/promises';
import path from 'node:path';
import {until} from '../lifecycle/browser.mjs';
const sha = data => createHash('sha256').update(data).digest('hex');
const fieldNames = ['title','site','username','password'];
export function actions(browser, other = false) {
  const doc = other ? "(globalThis.browser ?? chrome).extension.getViews().find(v => v.location.hash === '#peer')?.document" : 'document';
  const read = expr => browser.evaluate('((doc) => doc ? (' + expr + ') : null)(' + doc + ')');
  const action = code => browser.evaluate('((doc) => { const get=id => doc.getElementById(id); ' + code + ';return true;})(' + doc + ')');
  const text = id => read("doc.getElementById(" + JSON.stringify(id) + ")?.textContent");
  const wait = async (id, expected) => {
    try { await until(async () => (await text(id)) === expected, id+' '+expected, id==='state' ? 45000 : 15000); }
    catch (e) { throw Error(e.message+'; visible status: '+(await text(id))); }
  };
  const enter = async values => action('for (const [name,value] of Object.entries('+JSON.stringify(values)+')) {' +
    'const e=get(name); e.focus(); e.value=value; e.dispatchEvent(new Event("input",{bubbles:true})); }');
  const click = async id => action('const e=get(' + JSON.stringify(id) + '); if(e.hidden || e.disabled)throw Error("unavailable action"); e.click()');
  const snapshot = async label => {
    const result = await read('Object.fromEntries(["state","primary","version","item-id","backup"].map(id => [id,doc.getElementById(id).textContent]))');
    const raw = await read('Object.fromEntries('+JSON.stringify(fieldNames)+'.map(id => [id,doc.getElementById(id).value]))');
    return {label,...result, unlocked:await read('!doc.getElementById("workspace").hidden'),
      populated:Object.keys(raw).filter(k => raw[k] !== ''),
      fieldsSha256:sha(JSON.stringify(raw))};
  };
  const unlock = async (password,session,success=true) => {
    await enter({master:password,session});
    await click('unlock');
    await wait('state',success ? '已解鎖' : '解鎖失敗，Vault 已鎖定');
  };
  return {read,action,text,wait,enter,click,snapshot,unlock};
}

export async function inspectBrowser(b) {
  const ticket = 'inspection'+randomUUID().replaceAll('-','');
  await b.evaluate('(() => { (async () => {'+
    'const db = await new Promise((resolve,reject)=>{const r=indexedDB.open("kagishiro-local-vault-v1");r.onsuccess=()=>resolve(r.result);r.onerror=reject});'+
    'async function read(store,op){return new Promise((resolve,reject)=>{const r=op(db.transaction(store).objectStore(store));r.onsuccess=()=>resolve(r.result);r.onerror=reject})}'+
    'const keys=await read("credentials",s=>s.getAllKeys()), p=await read("credentials",s=>s.get("primary"));'+
    'const {publicIdentity}=await import("./identity.js"); const k=await publicIdentity(p.device);'+
    'const summary={stores:[...db.objectStoreNames], credentials:keys, profileFields:Object.keys(p).sort(),'+
    'wrappedFields:Object.keys(p.wrapped).sort(),ownerKey:{type:p.ownerMaterial.type,algorithm:p.ownerMaterial.algorithm.name,extractable:p.ownerMaterial.extractable},'+
    'devicePrivateExtractable:p.device.privateKey.extractable,publicDeviceJkt:k.jkt,itemIds:await read("itemIds",s=>s.getAllKeys()),'+
    'indexValues:await read("itemIds",s=>s.getAll()),localStorageKeys:Object.keys(localStorage),sessionStorageKeys:Object.keys(sessionStorage)};'+
    'db.close();return summary})().then(value=>globalThis['+JSON.stringify(ticket)+']={value},e=>globalThis['+JSON.stringify(ticket)+']={error:String(e)}); return true;})()');
  const result = await until(() => b.evaluate('globalThis['+JSON.stringify(ticket)+'] || null'),'inspect storage');
  if (result.error) throw Error(result.error);
  const info = result.value;
  assert.deepEqual(info.stores,['credentials','itemIds']);
  assert.deepEqual(info.credentials,['primary']);
  assert.deepEqual(info.profileFields,['deployment','device','owner','ownerMaterial','salt','vault','wrapped']);
  assert.deepEqual(info.wrappedFields,['ciphertext','nonce','tag']);
  assert.deepEqual(info.ownerKey,{type:'secret',algorithm:'HKDF',extractable:false});
  assert.equal(info.devicePrivateExtractable,false);
  assert.deepEqual(info.localStorageKeys,[]); assert.deepEqual(info.sessionStorageKeys,[]);
  assert.deepEqual(info.indexValues,[true]);
  return info;
}

export async function scan(directory, markers) {
  const encodings = markers.flatMap(s => ['utf8','utf16le'].map(enc => Buffer.from(s,enc)));
  let files = 0, hits = 0;
  async function visit(dir) {
    for (const entry of await readdir(dir,{withFileTypes:true})) {
      const file = path.join(dir,entry.name);
      if (entry.isDirectory() && !entry.isSymbolicLink()) await visit(file);
      else if (entry.isFile()) {
        const bytes = await readFile(file); files++;
        if (encodings.some(marker => bytes.includes(marker))) hits++;
      }
    }
  }
  await visit(directory);
  assert.equal(hits,0,'plaintext marker found in stopped browser profile');
  return {scannedFiles:files,utf8AndUtf16PlaintextMarkerFiles:hits};
}

