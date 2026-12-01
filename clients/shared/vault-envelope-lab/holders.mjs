import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';

const {subtle} = webcrypto;
const bytes = text => Buffer.from(text,'utf8');

// Only this local capability exercise uses ephemeral device key pairs. It has
// no network, enrollment, notification or grant endpoint.
export async function deviceCapabilities() {
  const signing = {name:'ECDSA',namedCurve:'P-256'};
  const agreement = {name:'ECDH',namedCurve:'P-256'};
  const [a,b,sender,recipient,unrelated] = await Promise.all([
    subtle.generateKey(signing,false,['sign','verify']),subtle.generateKey(signing,false,['sign','verify']),
    subtle.generateKey(agreement,false,['deriveBits']),subtle.generateKey(agreement,false,['deriveBits']),
    subtle.generateKey(agreement,false,['deriveBits']),
  ]);
  const proofType = {name:'ECDSA',hash:'SHA-256'};
  const challenge = webcrypto.getRandomValues(new Uint8Array(32));
  const signature = await subtle.sign(proofType,a.privateKey,challenge);
  assert(await subtle.verify(proofType,a.publicKey,signature,challenge));
  assert.equal(await subtle.verify(proofType,b.publicKey,signature,challenge),false);
  await assert.rejects(subtle.sign(proofType,a.publicKey,challenge),{name:'InvalidAccessError'});

  const peer = await subtle.exportKey('raw',recipient.publicKey);
  const transaction = Buffer.concat([bytes('sp02-01/test-delivery/deploy-fixture/device-b/'),Buffer.from(peer)]);
  const salt = webcrypto.getRandomValues(new Uint8Array(16));
  async function transitKey(privateKey, peerPublicKey) {
    const bits = await subtle.deriveBits({name:'ECDH',public:peerPublicKey},privateKey,256);
    const shared = await subtle.importKey('raw',bits,'HKDF',false,['deriveKey']);
    return subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:transaction},shared,
      {name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  }
  const aead = {name:'AES-GCM',iv:webcrypto.getRandomValues(new Uint8Array(12)),additionalData:transaction};
  const marker = webcrypto.getRandomValues(new Uint8Array(32));
  const encrypted = await subtle.encrypt(aead,await transitKey(sender.privateKey,recipient.publicKey),marker);
  const opened = await subtle.decrypt(aead,await transitKey(recipient.privateKey,sender.publicKey),encrypted);
  assert.deepEqual(new Uint8Array(opened),marker);
  const wrongKey = await transitKey(unrelated.privateKey,sender.publicKey);
  await assert.rejects(subtle.decrypt(aead,wrongKey,encrypted),{name:'OperationError'});
  await assert.rejects(subtle.deriveBits({name:'ECDH',public:sender.publicKey},a.privateKey,256),
    {name:'InvalidAccessError'});
  return {sourceSignatureVerified:true,otherDeviceAcceptedSignature:false,backendCouldSignWithPublicKey:false,
    intendedRecipientMatchedMarker:true,otherRecipientCouldOpen:false,signingKeyCouldPerformAgreement:false,
    sample:'fresh-memory-only', testedPayload:'synthetic 32-byte handoff marker'};
}
