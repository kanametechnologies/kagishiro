// Native trusted client: publish one authenticated file after the final live-device check.
import {readFile, readdir, lstat, writeFile, mkdtemp, link, rm} from 'node:fs/promises';
import {join, dirname} from 'node:path';
import {createPrivateKey, createHash, hkdfSync, createDecipheriv, scryptSync} from 'node:crypto';
import {openArchive, attachmentCrypt, requireMatch, wire} from '../../../../clients/disaster-restore/archive.js';
import {readAuthority, challengeRead, approveRead, finishRead} from '../../../../clients/disaster-restore/read-grant.js';

const hash = data => createHash('sha256').update(data).digest('hex');
const unpack = text => Buffer.from(text,'base64url');
const seq = parts => Buffer.from(JSON.stringify(parts));
const same = (a,b) => Buffer.from(wire(a)).equals(Buffer.from(wire(b)));

function unseal(header, purpose, id, rev, material, salt, blob) {
  requireMatch(blob.purpose===purpose && blob.id===id && blob.revision===rev,'packet-context');
  const scope = [...header,purpose,id,rev];
  const key = Buffer.from(hkdfSync('sha256', material, salt, seq(['key',...scope]),32));
  try {
    const dec = createDecipheriv('aes-256-gcm', key, unpack(blob.nonce));
    dec.setAAD(seq(['aad',...scope]));
    dec.setAuthTag(unpack(blob.tag));
    return Buffer.concat([dec.update(unpack(blob.ciphertext)),dec.final()]);
  } finally { key.fill(0); }
}

async function members(root) {
  const result = [];
  for (const prefix of ['signer.pub','objects','baselines','versions']) {
    const path = join(root,prefix);
    const info = await lstat(path);
    requireMatch(!info.isSymbolicLink(),'archive-path');
    const names = prefix==='signer.pub' ? [prefix] : (await readdir(path,{withFileTypes:true})).map(e => {
      requireMatch(e.isFile(),'archive-path');
      return prefix+'/'+e.name;
    });
    for (const name of names) result.push({webkitRelativePath:'backup/'+name,arrayBuffer:()=>readFile(join(root,name))});
  }
  return result;
}

async function restore({pins,target,archive,profile,password,output,recordOnly=false}) {
  requireMatch(new URL(pins.authority).hostname==='127.0.0.1' && new URL(pins.origin).hostname==='127.0.0.1','local-authority');
  const authority = readAuthority(pins.authority,pins.verifierPublic,pins.origin);
  const challenge = await challengeRead(authority,target);
  const sealed = await openArchive(await members(archive),pins,target);
  requireMatch(same(sealed.wrap,profile.envelope) && sealed.wrap.vault===target.vault,'vault-wrap');
  const signer = await crypto.subtle.importKey('pkcs8',createPrivateKey(profile.pem).export({format:'der',type:'pkcs8'}),
                                               {name:'ECDSA',namedCurve:'P-256'},false,['sign']);
  const grant = await approveRead(authority,challenge,target,sealed.manifest,signer);
  const header = profile.header, salt = unpack(sealed.wrap.kdf.salt);
  const derived = scryptSync(password,salt,32,{N:32768,r:8,p:1,maxmem:67108864});
  let key, plain;
  try {
    key = unseal(header,'daily-vault-key','owner',1,unpack(profile.material),derived,sealed.wrap.daily.owner);
    let item = JSON.parse(unseal(header,'record',target.item,target.version,key,salt,
                                 JSON.parse(Buffer.from(await sealed.object(sealed.item)).toString('utf8'))));
    if (recordOnly && !sealed.attachments.length) {
      if (Array.isArray(item) && item.length===5 && item[0]==='login' && item.every(v=>typeof v==='string')) {
        const [,title,username,password,site]=item;
        item={schema:'kagishiro-item-v1',state:'active',type:'login',fields:{title,username,password,site},custom:{}};
      }
      requireMatch(item.schema==='kagishiro-item-v1' && ['active','deleted'].includes(item.state)
                   && !(item.attachments?.length),'private-record');
      const completed=await finishRead(authority,grant);
      return {item:target.item,version:target.version,seq:target.seq,manifest:sealed.manifest,record:item,
              authority:[challenge.action,grant.action,completed.action]};
    }
    requireMatch(item.schema==='kagishiro-item-v1' && item.state==='active' && item.attachments.length===1 &&
                 sealed.attachments.length===1,'private-file-record');
    const meta=item.attachments[0], ref=sealed.attachments[0];
    requireMatch(meta.slot===ref.name && meta.length+28===ref.size,'private-manifest-binding');
    const hkdf=await crypto.subtle.importKey('raw',key,'HKDF',false,['deriveKey']);
    plain=await attachmentCrypt('decrypt',hkdf,target,ref,await sealed.object(ref));
    requireMatch(meta.sha256===hash(plain) && plain.length===meta.length,'file-content');
    const completed=await finishRead(authority,grant);
    if (recordOnly) {
      return {item:target.item,version:target.version,seq:target.seq,manifest:sealed.manifest,record:item,
              authority:[challenge.action,grant.action,completed.action]};
    }
    const temp=await mkdtemp(join(dirname(output),'.verified-'));
    try {
      await writeFile(join(temp,'file'),plain,{mode:0o600,flag:'wx'});
      await link(join(temp,'file'),output);
    } finally { await rm(temp,{recursive:true,force:true}); }
    return {item:target.item,version:target.version,seq:target.seq,manifest:sealed.manifest,
      type:item.type,filenameSha256:hash(meta.name),length:plain.length,sha256:meta.sha256,
      authority:[challenge.action,grant.action,completed.action]};
  } finally { derived.fill(0); key?.fill(0); plain?.fill(0); }
}

try {
  let input='';
  for await (const part of process.stdin) input+=part;
  process.stdout.write(JSON.stringify(await restore(JSON.parse(input))));
} catch (error) {
  process.stderr.write(/^[a-z-]{1,64}$/.test(error.message)?error.message:'file-verification-failed');
  process.exitCode=1;
}
