async function prepareOwner({format, password, header, source, vault}) {
  let key;
  if (format === 'web') key = (await (await import('./login.js')).unlock(header,password)).key;
  else key = await (await import('./keys.js')).unlockVault(password, await (await import('./profile.js')).loadProfile());
  const actual = window.fetch.bind(window);
  window.intReceipts = [];
  window.fetch = async (url, options={}) => {
    const put=options.method === 'PUT' && new URL(url,location.href).pathname.includes('/items/');
    let race;
    if(put && window.intRace) {
      race=window.intRace;
      race.sessionSha=await digest(new TextEncoder().encode(new Headers(options.headers).get('Authorization')));
      race.ready=true;
      await new Promise(resolve=>race.release=resolve);
      race.start=performance.timeOrigin+performance.now();
    }
    const answer = await actual(url,options);
    if (race) race.end=performance.timeOrigin+performance.now();
    if (put) {
      const body=JSON.parse(options.body);
      window.intReceipts.push({operation:body.operationId,status:answer.status,reply:await answer.clone().json()});
    }
    return answer;
  };
  window.prepareFile = async ({item,version,size,seed}) => {
    if(size===null)return null;
    const motif = Uint8Array.from(seed.match(/../g),x=>parseInt(x,16));
    const plain=new Uint8Array(size);
    if(size){
      plain.set(motif.subarray(0,Math.min(motif.length,size)));
      for(let i=motif.length;i<size;i*=2)plain.copyWithin(i,0,Math.min(i,size-i));
    }
    const ref={kind:'attachment',name:'file',revision:version};
    const bytes=await attachmentCrypt('encrypt',key,{source,vault,item,version},ref,plain);
    const result={ref:{...ref,size:bytes.length,sha256:await digest(bytes)},plain:await digest(plain)};
    const url=URL.createObjectURL(new Blob([bytes]));
    const a=document.createElement('a');
    a.href=url;a.download='cipher.bin';a.click();
    setTimeout(()=>URL.revokeObjectURL(url),3000);
    return result;
  };
  return true;
}
