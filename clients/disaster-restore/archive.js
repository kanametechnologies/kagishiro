// SP04-05 portable directory. Trust is provisioned before an outage.
const utf8 = new TextEncoder();
const decode = new TextDecoder('utf-8', {fatal:true});
export const wire = value => utf8.encode(JSON.stringify(value, (_, entry) =>
  entry && typeof entry === 'object' && !Array.isArray(entry) ?
    Object.fromEntries(Object.keys(entry).sort().map(key => [key,entry[key]])) : entry));
export const un64 = value => Uint8Array.from(atob(value), ch => ch.charCodeAt(0));
export function base64(bytes) {
  let s = '';
  for (let i=0;i<bytes.length;i+=16384) s += String.fromCharCode(...bytes.subarray(i,i+16384));
  return btoa(s);
}
export const digest = async bytes => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)),
  x => x.toString(16).padStart(2,'0')).join('');
export function requireMatch(ok, reason) { if (!ok) throw Error(reason); }
export async function verifySignature(publicKey, signature, data) {
  const key = await crypto.subtle.importKey('raw',un64(publicKey),'Ed25519',false,['verify']);
  requireMatch(await crypto.subtle.verify('Ed25519',key,un64(signature),wire(data)), 'signature-invalid');
}

export async function openArchive(files, trust, target) {
  const paths = new Map();
  for (const file of files) {
    const path = file.webkitRelativePath.split('/').slice(1).join('/');
    requireMatch(path && !paths.has(path),'archive-path');
    paths.set(path,file);
  }
  async function bytes(path, reason) {
    const file = paths.get(path);
    requireMatch(file,reason);
    return new Uint8Array(await file.arrayBuffer());
  }
  requireMatch(base64(await bytes('signer.pub','missing-archive-signer')) === trust.archivePublic,'archive-signer');
  async function receipt(path, label) {
    const r = JSON.parse(decode.decode(await bytes(path, 'missing-'+label)));
    const m = r.manifest;
    requireMatch(m.source === trust.source && m.vault === trust.vault,'archive-scope');
    await verifySignature(trust.archivePublic,r.signature,m);
    requireMatch(await digest(wire(m)) === r.sha256, 'manifest-digest');
    return r;
  }
  const base = await receipt('baselines/'+trust.cut+'.json','baseline');
  requireMatch(base.sha256 === trust.baseline && base.manifest.schema === 'kagishiro-backup-baseline-v1' &&
    base.manifest.cut === trust.cut && base.manifest.versions.length === trust.cut,'baseline-pin');
  const previous = new Map();
  let selected;
  for (let seq=1;seq<=target.seq;seq++) {
    const r = await receipt('versions/'+seq+'.json','increment');
    const m = r.manifest, prior = previous.get(m.item);
    requireMatch(m.schema === 'kagishiro-backup-version-v1' && m.seq === seq &&
      m.version === (prior?.version ?? 0)+1 && m.previous === (prior?.hash ?? null),'version-chain');
    if (seq <= trust.cut) requireMatch(base.manifest.versions[seq-1] === r.sha256,'baseline-member');
    previous.set(m.item,{version:m.version,hash:r.sha256});
    selected = r;
  }
  requireMatch(selected?.manifest.item === target.item && selected?.manifest.version === target.version,'requested-version');
  const refs = selected.manifest.objects;
  const items = refs.filter(r=>r.kind==='item'), wraps=refs.filter(r=>r.kind==='keywrap');
  requireMatch(items.length===1 && items[0].name===target.item && items[0].revision===target.version &&
    wraps.length===1 && wraps[0].name==='owner-slot' && wraps[0].revision===1,'version-materials');
  const attachments=refs.filter(r=>r.kind==='attachment');
  requireMatch(refs.length===2+attachments.length && new Set(attachments.map(r=>r.name)).size===attachments.length &&
    attachments.every(r=>r.revision===target.version),'attachment-reference');
  async function object(ref) {
    requireMatch(/^[0-9a-f]{64}$/.test(ref.sha256),'object-reference');
    const data=await bytes('objects/'+ref.sha256, 'missing-'+ref.kind);
    requireMatch(data.length===ref.size && await digest(data)===ref.sha256,'object-integrity');
    return data;
  }
  return {manifest:selected.sha256,operation:selected.manifest.operation,item:items[0],attachments,
    wrap:JSON.parse(decode.decode(await object(wraps[0]))),object};
}

export async function attachmentCrypt(mode,key,scope,ref,input) {
  const aes=await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:new Uint8Array(),
    info:utf8.encode('kagishiro-backup-attachment-v1')},key,{name:'AES-GCM',length:256},false,[mode]);
  const iv=mode==='encrypt' ? crypto.getRandomValues(new Uint8Array(12)) : input.subarray(0,12);
  const aad=wire({kind:'attachment',source:scope.source,vault:scope.vault,item:scope.item,
    version:scope.version,name:ref.name,revision:ref.revision});
  const result=new Uint8Array(await crypto.subtle[mode]({name:'AES-GCM',iv,additionalData:aad},aes,
    mode==='encrypt'?input:input.subarray(12)));
  if (mode==='decrypt') return result;
  const out=new Uint8Array(result.length+12);
  out.set(iv);out.set(result,12);
  return out;
}
