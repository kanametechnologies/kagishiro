import {localVault,newHkdf,wire} from './vault.js';
import {createLocalTransport,deviceSignature,dpopProof,generateDevice,localHttps,publicIdentity,signedJwt} from './page.js';

const expected = {snapshot:'L',candidate:'A',deployment:'deploy-fixture',owner:'owner-fixture',
  vault:'vault-fixture',vaultGeneration:1,revision:2};

// Persist structured-cloned nonextractable CryptoKeys only in this isolated profile.
async function profileKeys() {
  const db = await new Promise((resolve,reject) => {
    const op = indexedDB.open('first-device-lab',1);
    op.onupgradeneeded = () => op.result.createObjectStore('credentials');
    op.onsuccess = () => resolve(op.result);
    op.onerror = () => reject(op.error);
  });
  try {
    const read = () => new Promise((resolve,reject) => {
      const req = db.transaction('credentials').objectStore('credentials').get('primary');
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    let keys = await read();
    if (!keys) {
      keys = {device:await generateDevice(),ownerMaterial:await newHkdf(crypto.getRandomValues(new Uint8Array(32)))};
      await new Promise((resolve,reject) => {
        const tx = db.transaction('credentials','readwrite');
        tx.objectStore('credentials').add(keys,'primary');
        tx.oncomplete = resolve;
        tx.onabort = () => reject(tx.error);
      });
    }
    return await read();
  } finally { db.close(); }
}

const keys = await profileKeys();
const other = await generateDevice();
const vault = localVault(keys.ownerMaterial,expected);
const signing = alt => alt ? other : keys.device;
const publicDevice = (alt=false) => publicIdentity(signing(alt));
async function enrolProof(context,challenge,portal,alt=false) {
  const {jkt} = await publicDevice(alt);
  const now = Math.floor(Date.now()/1000);
  return signedJwt(signing(alt),{alg:'ES256',typ:'enroll-device+jwt'}, {iss:jkt,aud:localHttps(portal).origin,iat:now,exp:now+90,
    challenge,context,display:alt ? '其他筆電' : '旅行筆電'});
}
async function dpop(method,uri,token=null,alt=false) {
  return dpopProof(signing(alt),method,uri,token);
}
async function deviceProof(identity,action,request,challenge,digest,alt=false) {
  if (!['first-device','first-device-result','vault-read'].includes(action)) throw Error('unknown-purpose');
  return deviceSignature(signing(alt),wire(['sp03-device-v1',identity.issuer,identity.subject,identity.deployment,
    action,request,challenge,digest]));
}

globalThis.firstDevice = Object.freeze({publicDevice,enrolProof,dpop,deviceProof,...createLocalTransport(),
  initialize:vault.initialize,unlock:vault.unlock,lock:vault.lock,receive:vault.receive});
