import {openArchive, attachmentCrypt, base64, requireMatch} from './archive.js';
import {readAuthority, challengeRead, approveRead, finishRead} from './read-grant.js';
import {unlock as unlockWeb} from './login.js';
import {decryptItem,unlockVault} from './keys.js';
import {trust} from './restore-trust.js';

const ids=['title','site','username','password'];
const $=id=>document.getElementById(id);
let objectUrls=[], generation=0, busy=false;
if (trust.format === 'web-device') {
  $('scope').hidden = false;
  for (const name of ['source','vault']) {
    $(name).add(new Option(trust[name],trust[name]));
    $(name).required = true;
  }
}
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

async function recover(files, target, password) {
  const scope={source:trust.source,vault:trust.vault,...target};
  let endpoint=trust.authority, signer;
  if (trust.format==='web-device') {
    requireMatch($('source').value===scope.source && $('vault').value===scope.vault,'scope-selection');
    const {pendingDevice}=await import('./profile.js');
    const {publicIdentity}=await import('./identity.js');
    const device=await pendingDevice(() => { throw Error('original-device-required'); });
    requireMatch(device && !device.privateKey.extractable,'original-device-required');
    const {jkt}=await publicIdentity(device);
    endpoint=trust.deviceAuthorities[jkt];
    requireMatch(typeof endpoint==='string','unbound-device');
    signer=device.privateKey;
  }
  const authority=readAuthority(endpoint, trust.verifierPublic);
  const challenge=await challengeRead(authority,scope);
  const archive=await openArchive(files,trust,target);
  let key, profile, diskProfile;
  if (trust.format==='extension') {
    diskProfile=await (await import('./profile.js')).loadProfile();
    requireMatch(diskProfile && diskProfile.vault===scope.vault && !diskProfile.device.privateKey.extractable &&
      !diskProfile.ownerMaterial.extractable,'original-device-required');
    signer=diskProfile.device.privateKey;
  } else {
    requireMatch(archive.wrap.vault===scope.vault && archive.wrap.publicKey===trust.ownerSpki,'web-vault-binding');
    try {
      const opened=await unlockWeb(archive.wrap,password);
      key=opened.key; profile=opened.profile;
      if (trust.format!=='web-device') signer=opened.signer;
    } catch { throw Error('local-unlock'); }
  }
  const grant=await approveRead(authority,challenge,scope,archive.manifest,signer);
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
    await finishRead(authority,grant);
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
