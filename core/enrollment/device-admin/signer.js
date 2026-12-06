import {loadProfile,pendingDevice} from './profile.js';
import {generateDevice,publicIdentity,signedJwt} from './identity.js';
import {origin,deployment} from './endpoint.js';

const el=id=>document.getElementById(id);
const profile=await loadProfile();
const device=profile?.device??await pendingDevice(generateDevice);
const {jwk,jkt}=await publicIdentity(device);
el('jkt').textContent=jkt;
let context;
el('input').oninput=()=>{context=null;el('approve').disabled=true;el('signed').value='';};
el('preview').onclick=()=>{
  context=null;el('approve').disabled=true;el('signed').value='';
  try {
    const c=JSON.parse(el('input').value);
    if (c.origin!==origin || c.deployment!==deployment || c.device!==jkt ||
      !['list','rename','revoke','lookup'].includes(c.action) || typeof c.expires!=='number' ||
      c.expires<=Date.now()/1000) throw Error();
    el('intent').textContent=[c.deployment,c.owner,c.action,c.target,c.name,c.op].filter(Boolean).join('\n');
    context=c;el('approve').disabled=false;
  } catch { el('intent').textContent='拒絕：部署、設備、用途或截止時間無效'; }
};
el('approve').onclick=async()=>{
  const intent=context; context=null; el('approve').disabled=true;
  if (!intent || intent.expires<=Date.now()/1000) return;
  el('signed').value=await signedJwt(device,{alg:'ES256',typ:'device-management+jwt',jwk},
    {iss:jkt,aud:origin,iat:Math.floor(Date.now()/1000),exp:intent.expires,intent});
};
