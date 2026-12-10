import {base64,checkedEnvelopeHeader,cryptPacket,hex,wire} from './base.js';
import {attachmentCrypt,digest,requireMatch,un64} from './archive.js';

export const maxBytes=100*1024*1024;
const parse=b=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(b));
const salt=s=>un64(s.replaceAll('-','+').replaceAll('_','/'));
function header(p) {
  return ['kagishiro-envelope',1,'scrypt-hkdf-sha256-aes256gcm-v1','A',p.deployment,p.owner,p.vault,'L',1,'scrypt',32768,8,1,p.salt];
}
export function checkWrap(p,wrap) {
  const h=checkedEnvelopeHeader(wrap,{deployment:p.deployment,vault:p.vault,owner:p.owner,vaultGeneration:1});
  requireMatch(JSON.stringify(h)===JSON.stringify(header(p)),'archive-wrapper');
}
const meta=(id,revision)=>({purpose:'record',id,revision});
export async function decodeRecord(p,key,target,packet,ref) {
  const bytes=await cryptPacket('decrypt',key,salt(p.salt),header(p),meta(target.item,target.version),parse(packet));
  try {
    const doc=parse(bytes), f=doc.attachments?.[0];
    requireMatch(doc.schema==='kagishiro-item-v1' && doc.state==='active' && ['document','identity'].includes(doc.type) &&
      typeof doc.fields?.title==='string' && doc.custom && !Array.isArray(doc.custom) && typeof doc.custom==='object' &&
      doc.attachments.length===1 && f.slot===ref.name && ref.kind==='attachment' && ref.revision===target.version &&
      /^[0-9a-f]{32}$/.test(f.slot) && /^[0-9a-f]{64}$/.test(f.sha256) && /^[0-9a-f]{64}$/.test(ref.sha256) &&
      Number.isSafeInteger(f.length) && f.length>=0 && f.length<=maxBytes && ref.size===f.length+28 &&
      typeof f.name==='string' && f.name.length>0 && !/[\\/\u0000-\u001f]/.test(f.name),'invalid-document');
    return doc;
  } finally {bytes.fill(0);}
}
export async function prepareVersion(p,key,target,prior,title,file) {
  requireMatch(file && file.size<=maxBytes,'單檔上限為 100 MiB');
  const bytes=new Uint8Array(await file.arrayBuffer());
  try {
    const name=hex(crypto.getRandomValues(new Uint8Array(16)));
    const ref={name,kind:'attachment',revision:target.version};
    const cipher=await attachmentCrypt('encrypt',key,target,ref,bytes);
    ref.size=cipher.length; ref.sha256=await digest(cipher);
    const descriptor={slot:name,name:file.name,length:bytes.length,sha256:await digest(bytes)};
    const record={...(prior??{type:'document',schema:'kagishiro-item-v1',state:'active',custom:{}}),
      fields:{...prior?.fields,title},attachments:[descriptor]};
    const sealed=await cryptPacket('encrypt',key,salt(p.salt),header(p),meta(target.item,target.version),wire(record));
    return {cipher,body:{attachment:ref,mutation:{operationId:crypto.randomUUID(),expectedVersion:target.version-1||null,
      ciphertext:base64(wire(sealed))}},descriptor};
  } finally {bytes.fill(0);}
}
export async function recoverBytes(key,target,ref,descriptor,cipher) {
  requireMatch(cipher.length===ref.size && await digest(cipher)===ref.sha256,'file-object-integrity');
  const plain=await attachmentCrypt('decrypt',key,target,ref,cipher);
  if(plain.length!==descriptor.length || await digest(plain)!==descriptor.sha256) {
    plain.fill(0);throw Error('file-content-integrity');
  }
  return plain;
}
