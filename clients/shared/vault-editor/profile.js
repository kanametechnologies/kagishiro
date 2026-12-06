const ready = new Promise((resolve, reject) => {
  const request = indexedDB.open('kagishiro-local-vault-v1', 1);
  request.onupgradeneeded = () => {
    request.result.createObjectStore('credentials');
    request.result.createObjectStore('itemIds');
  };
  request.onsuccess = () => resolve(request.result);
  request.onerror = () => reject(request.error);
});

async function transact(store, mode, operation) {
  const db = await ready;
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, mode);
    const req = operation(tx.objectStore(store));
    tx.oncomplete = () => resolve(req.result);
    tx.onabort = () => reject(tx.error);
  });
}
export const loadProfile = () => transact('credentials', 'readonly', s => s.get('primary'));
export const addProfile = p => transact('credentials', 'readwrite', s => {
  const added = s.add(p,'primary');
  s.delete('pending-device');
  return added;
});
export async function installPolicyKey(key) {
  const db = await ready;
  return new Promise((resolve,reject)=>{
    const tx=db.transaction('credentials','readwrite'), store=tx.objectStore('credentials');
    const get=store.get('primary');
    let profile;
    get.onsuccess=()=>{
      profile=get.result;
      if (!profile.policyKey) {profile.policyKey=key; store.put(profile,'primary');}
    };
    tx.oncomplete=()=>resolve(profile);
    tx.onabort=()=>reject(tx.error);
  });
}
export async function pendingDevice(generate) {
  const load = () => transact('credentials','readonly',s => s.get('pending-device'));
  const existing = await load();
  if (existing) return existing;
  const next = await generate();
  try { await transact('credentials','readwrite',s => s.add(next,'pending-device')); }
  catch (e) { if (e.name !== 'ConstraintError') throw e; return load(); }
  return next;
}
export const rememberId = id => transact('itemIds', 'readwrite', s => s.put(true, id));
export const itemIds = () => transact('itemIds', 'readonly', s => s.getAllKeys());
