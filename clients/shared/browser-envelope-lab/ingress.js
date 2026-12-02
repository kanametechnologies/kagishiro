import {generateDevice, publicIdentity, dpopProof, createLocalTransport} from './page.js';

const transport = createLocalTransport();
const device = await generateDevice();
globalThis.interopIngress = Object.freeze({
  connect: (...args) => transport.connectBridge(...args),
  identity: () => publicIdentity(device),
  dpop: (...args) => dpopProof(device, ...args),
  request: (...args) => transport.request(...args),
});
