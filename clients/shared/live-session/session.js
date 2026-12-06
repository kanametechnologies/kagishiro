// A local, sender-bound Vault session for one trusted page. Secrets stay in page memory.
import {pendingDevice} from './profile.js';
import {generateDevice, publicIdentity, signedJwt} from './identity.js';
import {origin} from './endpoint.js';

const device=await pendingDevice(generateDevice);
export const identity=await publicIdentity(device);
const utf8=new TextEncoder();
const digest=async value=>btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256',utf8.encode(value)))))
  .replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_');

export function session() {
  let credentials, identityToken;
  async function request(method,path,body,token,label) {
    const url=origin+path;
    const headers={'Content-Type':'application/json','X-Lab-Run':label};
    if(token) {
      const claims={htm:method,htu:url,iat:Math.floor(Date.now()/1000),jti:crypto.randomUUID(),ath:await digest(token)};
      if(body) claims.payload=await digest(JSON.stringify(body));
      headers.DPoP=await signedJwt(device,{alg:'ES256',typ:'dpop+jwt',jwk:identity.jwk},claims);
      headers.Authorization='DPoP '+token;
    }
    const r=await fetch(url,{method,credentials:'omit',cache:'no-store',redirect:'error',headers,
      body:body?JSON.stringify(body):undefined});
    return {status:r.status,data:await r.json()};
  }
  async function accept(reply) {
    if(reply.status!==200) return reply;
    credentials=reply.data;
    const access=credentials.access_token, refresh=credentials.refresh_token;
    const c=JSON.parse(atob(access.split('.')[1].replace(/-/g,'+').replace(/_/g,'/')));
    return {status:reply.status,data:{accessAlias:await digest(access),refreshAlias:await digest(refresh),
      sessionAlias:await digest(c.sid),device:c.cnf.jkt,expires:c.exp}};
  }
  return {
    async login(codes,label) {
      const answer=await request('POST','/identity/login',{device:identity.jkt,...codes},null,label);
      if(answer.status!==200)return answer;
      identityToken=answer.data.id_token;
      return {status:200,data:{idAlias:await digest(identityToken)}};
    },
    async open(label) {
      return accept(await request('POST','/session/open',{id_token:identityToken},identityToken,label));
    },
    async refresh(label) {
      return accept(await request('POST','/session/refresh',{refresh_token:credentials.refresh_token},credentials.refresh_token,label));
    },
    async use(method,path,body,label,identityOnly=false) {
      return request(method,path,body,identityOnly?identityToken:credentials.access_token,label);
    },
  };
}
