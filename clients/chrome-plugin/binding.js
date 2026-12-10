const route = '/.well-known/kagishiro-binding';
const button = document.querySelector('#check');
const status = document.querySelector('#status');
const labels = {origin:'HTTPS 入口',deployment:'部署',vault:'Vault',source:'來源',protocol:'協議',
  caSha256:'安裝 CA 的 SHA-256',leafSha256:'經該 CA 驗證的伺服器憑證 SHA-256'};
const messages = {
  'certificate-info-unavailable':'Chrome 未提供連線憑證。請在專用設定檔啟用 WebRequestSecurityInfo 後重開。',
  'certificate-pin-mismatch':'伺服器憑證與安裝時核對的 CA 或伺服器憑證不符。',
  'binding-mismatch':'連線端提供的部署資料與安裝資料不符。',
  'protocol-unsupported':'連線端使用了不支援的協議。',
  'saved-binding-mismatch':'此設定檔已有另一個部署綁定。',
  'invalid-descriptor':'安裝描述無效，請核對本機制品。',
  'network':'無法驗證 HTTPS 連線或讀取部署資料。'
};
let pins;
const pending = new Map();
function recordTLS(info) {
  const accept = pending.get(info.url);
  if (!accept || info.method !== 'GET' || info.initiator !== location.origin) return;
  const chain = info.securityInfo?.certificates?.map(c =>
    c.fingerprint?.sha256?.replaceAll(':','').toLowerCase());
  accept(info.securityInfo?.state === 'secure' && chain?.length ? chain : []);
}
const canonical = value => JSON.stringify(Object.fromEntries(Object.keys(value).sort().map(k=>[k,value[k]])));
const hex = bytes => Array.from(new Uint8Array(bytes), v=>v.toString(16).padStart(2,'0')).join('');
function fail(code) { throw new Error(code); }

async function verify() {
  const prior = (await chrome.storage.local.get('binding')).binding;
  if (prior && canonical(prior)!==canonical(pins)) fail('saved-binding-mismatch');
  const {leafSha256,...publicScope} = pins;
  const commitment = hex(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(canonical(publicScope))));
  const url = new URL(route+'?check='+crypto.randomUUID(),pins.origin).href;
  const requestTime = AbortSignal.timeout(6000);
  let timer;
  const chainReady = new Promise(resolve => {
    pending.set(url, resolve);
    timer = setTimeout(()=>resolve([]), 6500);
  });
  try {
    const reply = await fetch(url,{method:'GET',credentials:'omit',redirect:'error',cache:'no-store',
      referrerPolicy:'no-referrer',signal:requestTime});
    const chain = await chainReady;
    if (!chain.length) fail('certificate-info-unavailable');
    // Chrome may supply only the leaf. Its bytes were verified under the installation CA when pinned.
    if (chain[0]!==leafSha256) fail('certificate-pin-mismatch');
    if (!reply.ok || !reply.headers.get('content-type')?.startsWith('application/json')) fail('network');
    const descriptor = await reply.json();
    if (descriptor.protocol!==pins.protocol) fail('protocol-unsupported');
    if (descriptor.commitment!==commitment) fail('binding-mismatch');
    if (!prior) await chrome.storage.local.set({binding:pins});
    return {chain,commitment};
  } finally {
    clearTimeout(timer);
    pending.delete(url);
  }
}

button.addEventListener('click',async()=>{
  button.disabled=true;
  delete status.dataset.leaf;
  delete status.dataset.chainLength;
  delete status.dataset.reason;
  delete status.dataset.commitment;
  status.dataset.state='checking';
  status.textContent='正在核對 Gateway';
  try {
    const receipt=await verify();
    status.dataset.state='verified';
    status.dataset.leaf=receipt.chain[0];
    status.dataset.chainLength=String(receipt.chain.length);
    status.dataset.commitment=receipt.commitment;
    status.textContent='部署與憑證均已核對';
  } catch (error) {
    const code=Object.hasOwn(messages,error.message) ? error.message : 'network';
    status.dataset.state='error';
    status.dataset.reason=code;
    status.textContent=messages[code];
  } finally { button.disabled=false; }
});

try {
  pins=await (await fetch('./deployment.json',{cache:'no-store'})).json();
  if (Object.keys(pins).length!==Object.keys(labels).length ||
      Object.keys(labels).some(k=>typeof pins[k]!=='string') ||
      !/^https:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(pins.origin) ||
      pins.protocol!=='kagishiro-persistent-v1' ||
      ![pins.caSha256,pins.leafSha256].every(v=>/^[a-f0-9]{64}$/.test(v))) fail('invalid-descriptor');
  for (const [field,label] of Object.entries(labels)) {
    const dt=document.createElement('dt'),dd=document.createElement('dd');
    dt.textContent=label; dd.textContent=pins[field]; document.querySelector('#fields').append(dt,dd);
  }
  chrome.webRequest.onHeadersReceived.addListener(recordTLS,
    {urls:['https://127.0.0.1'+route+'*'],types:['xmlhttprequest']},['securityInfo']);
  status.dataset.state='ready';
  status.textContent='尚未核對';
  button.disabled=false;
} catch (error) {
  status.dataset.state='error';
  status.dataset.reason=error.message==='invalid-descriptor'?'invalid-descriptor':'certificate-info-unavailable';
  status.textContent=messages[status.dataset.reason];
}
