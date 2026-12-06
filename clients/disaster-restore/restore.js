import {openArchive, attachmentCrypt, wire, base64, requireMatch, verifySignature} from './archive.js';
import {unlock as unlockWeb} from './login.js';
import {decryptItem,unlockVault} from './keys.js';
import {trust} from './restore-trust.js';

const ids=['title','site','username','password'];
const $=id=>document.getElementById(id);
let objectUrls=[], generation=0, busy=false;
function clear() {
  generation++;
  for(const id of ids) $(id).textContent='';
  for(const url of objectUrls) URL.revokeObjectURL(url);
  objectUrls=[]; $('attachments').replaceChildren(); $('details').hidden=true;
  $('master').value=''; $('archive').value=''; $('close').hidden=true;
  $('access').hidden=false; $('status').textContent='鎖定'; $('open').disabled=false; busy=false;
}
$('close').onclick=clear;
addEventListener('pagehide',clear);

async function authority(path,body) {
  const response=await fetch(trust.authority+'/'+path,{method:'POST',credentials:'omit',cache:'no-store',
    redirect:'error',referrerPolicy:'no-referrer',headers:{'Content-Type':'application/json'},
    body:JSON.stringify(body),signal:AbortSignal.timeout(10000)});
  const result=await response.json();
  if (!response.ok) throw Error(result.error || 'authority-unavailable');
  await verifySignature(trust.verifierPublic,result.signature,result.message);
  requireMatch(result.message.expires>Date.now(),'authorization-expired');
  return result.message;
}
async function recover(files, target, password) {
  const scope={source:trust.source,vault:trust.vault,...target};
  const nonce=crypto.randomUUID();
  const challenge=await authority('challenge',{target:scope,nonce});
  requireMatch(challenge.action==='restore-challenge' && challenge.nonce===nonce &&
    base64(wire(challenge.target))===base64(wire(scope)),'challenge-binding');
  const archive=await openArchive(files,trust,target);
  const signed={action:'read-fixed-version',challenge:challenge.id,nonce,target:scope,manifest:archive.manifest};
  let key, profile, signer, diskProfile;
  if (trust.format==='extension') {
    diskProfile=await (await import('./profile.js')).loadProfile();
    requireMatch(diskProfile && diskProfile.vault===scope.vault && !diskProfile.device.privateKey.extractable &&
      !diskProfile.ownerMaterial.extractable,'original-device-required');
    signer=diskProfile.device.privateKey;
  } else {
    requireMatch(archive.wrap.vault===scope.vault && archive.wrap.publicKey===trust.ownerSpki,'web-vault-binding');
    try { ({key, profile, signer}=await unlockWeb(archive.wrap,password)); } catch { throw Error('local-unlock'); }
  }
  const proof=base64(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},signer,wire(signed))));
  const grant=await authority('approve',{request:signed,signature:proof});
  requireMatch(grant.action==='allowed' && grant.nonce===nonce && grant.manifest===archive.manifest &&
    grant.challenge===challenge.id && base64(wire(grant.target))===base64(wire(scope)),'read-grant-binding');
  if (diskProfile) {
    const wrap=archive.wrap;
    requireMatch(wrap.format==='kagishiro-envelope' && wrap.candidate==='A' && wrap.snapshot==='L' &&
      wrap.version===1 && wrap.vaultGeneration===1 && wrap.suite==='scrypt-hkdf-sha256-aes256gcm-v1' &&
      wrap.kdf.name==='scrypt' && wrap.kdf.N===32768 && wrap.kdf.r===8 && wrap.kdf.p===1 &&
      wrap.kdf.salt===diskProfile.salt && wrap.vault===diskProfile.vault && wrap.deployment===diskProfile.deployment &&
      wrap.owner===diskProfile.owner && wrap.daily.owner.purpose==='daily-vault-key' &&
      wrap.daily.owner.id==='owner' && wrap.daily.owner.revision===1,'extension-wrap-context');
    profile={...diskProfile,wrapped:wrap.daily.owner};
    try { key=await unlockVault(password,profile); } catch { throw Error('local-unlock'); }
  }
  const fields=await decryptItem(profile,key,target.item,target.version,base64(await archive.object(archive.item)));
  const attachments=[];
  try {
    for (const ref of archive.attachments) {
      const body=await archive.object(ref);
      const plain=await attachmentCrypt('decrypt',key,scope,ref,body);
      attachments.push({name:ref.name,bytes:plain});
    }
    const confirmed=await authority('finish',{id:grant.confirmation,nonce});
    requireMatch(confirmed.action==='read-complete' && confirmed.nonce===nonce && confirmed.manifest===archive.manifest &&
      confirmed.challenge===challenge.id && base64(wire(confirmed.target))===base64(wire(scope)),'confirmation-binding');
    return {fields,attachments,manifest:archive.manifest};
  } catch(e) { for(const a of attachments) a.bytes.fill(0); throw e; }
}
$('access').onsubmit=async event=>{
  event.preventDefault();
  if(busy) return;
  busy=true;$('open').disabled=true;$('status').textContent='驗證中';
  const active=generation;
  const target={item:$('item').value,version:Number($('version').value),seq:Number($('seq').value)};
  const password=$('master').value; $('master').value='';
  try {
    const restored=await recover($('archive').files,target,password);
    if (active!==generation) { for(const a of restored.attachments) a.bytes.fill(0); return; }
    for(const id of ids) $(id).textContent=restored.fields[id];
    for(const a of restored.attachments) {
      const link=document.createElement('a');
      link.href=URL.createObjectURL(new Blob([a.bytes]));a.bytes.fill(0);
      objectUrls.push(link.href);link.textContent=link.download=a.name;$('attachments').append(link);
    }
    $('details').hidden=false;$('close').hidden=false;$('access').hidden=true;
    $('status').textContent='已唯讀開啟 v'+target.version;
  } catch(e) {
    if(active===generation) { clear(); $('status').textContent='拒絕：'+(/^[a-z-]+$/.test(e.message)?e.message:'verification-failed'); }
  } finally { if(active===generation) {busy=false;$('open').disabled=false;} }
};
