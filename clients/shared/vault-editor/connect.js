import {origin} from './endpoint.js';
import {publicIdentity,deviceSignature,signedJwt,dpopProof} from './identity.js';
import {hex,sha,wire} from './base.js';
import {enrollmentEnvelope} from './keys.js';

export async function portal(code,device,signal) {
  async function post(path,body,extra={}) {
    const headers = {'Content-Type':'application/json',...extra};
    if (path.startsWith('/connect/')) headers.Authorization = 'Connect '+code;
    const r = await fetch(origin+path,{method:'POST',credentials:'omit',redirect:'error',cache:'no-store',
      referrerPolicy:'no-referrer',headers,body:JSON.stringify(body),signal});
    if (!r.ok) throw Error('Portal '+path+' '+r.status);
    return r.json();
  }
  const {jwk,jkt} = await publicIdentity(device);
  const {deployment,owner,vault,reservation,policyLoginChallenge} = await post('/connect/start',{key:jwk});
  return {binding:{deployment,owner,vault},first:!!reservation,async exchange(profile,key,provePolicyLogin) {
    if (reservation) {
      const r = reservation, now = Math.floor(Date.now()/1000);
      if (r.key!==jkt || r.request.deployment!==deployment || r.request.owner!==owner) throw Error('reservation binding');
      const proof = await signedJwt(device,{alg:'ES256',typ:'enroll-device+jwt'},
        {iss:jkt,aud:r.portal,iat:now,exp:now+60,challenge:r.challenge,context:r.request,display:'Rancher trial'});
      const envelope = await enrollmentEnvelope(profile,key);
      const challenge = await post('/connect/approve',{proof,request:r.request.request,digest:hex(await sha(wire(envelope)))});
      const c = challenge, who = c.identity;
      if (c.action !== 'first-device' || c.request !== r.request.request || who.deployment!==deployment ||
          who.subject!==owner || c.payloadDigest!==hex(await sha(wire(envelope)))) throw Error('challenge binding');
      const signature = await deviceSignature(device,wire(['sp03-device-v1',who.issuer,owner,deployment,c.action,
        c.request,c.challenge,c.payloadDigest]));
      const finish = {challenge:c.challenge,signature,envelope};
      if (profile.policyKey) {
        finish.policyKey = profile.policyKey.publicKey;
        finish.policyBinding = await deviceSignature(device,wire(['daily-policy-enroll',c.challenge,finish.policyKey]));
      }
      await post('/connect/finish',finish);
    }
    const body = {};
    if (policyLoginChallenge && provePolicyLogin && profile.policyKey) {
      if (policyLoginChallenge.length!==4 || policyLoginChallenge[0]!=='daily-policy-login-v1' ||
          policyLoginChallenge[1]!==deployment || policyLoginChallenge[2]!==jkt) throw Error('wrong policy login binding');
      body.policySessionProof = await provePolicyLogin(policyLoginChallenge);
    }
    const grant = await post('/connect/grant',body);
    return (await post('/token',grant,{DPoP:await dpopProof(device,'POST',origin+'/token')})).access_token;
  }};
}
