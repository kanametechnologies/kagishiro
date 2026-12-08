import {pendingDevice} from './profile.js';
import {generateDevice, publicIdentity} from './identity.js';
import {base64} from './archive.js';

const button = document.getElementById('prepare');
button.onclick = async () => {
  button.disabled = true;
  try {
    const device = await pendingDevice(generateDevice);
    const {jkt} = await publicIdentity(device);
    const spki = await crypto.subtle.exportKey('spki', device.publicKey);
    if (device.privateKey.extractable) throw Error('missing-device-protection');
    document.getElementById('result').textContent = JSON.stringify({
      device: jkt, publicSpki: base64(new Uint8Array(spki)), extractable: false
    }, null, 2);
  } catch {
    document.getElementById('result').textContent = '無法取得設備公鑰';
  } finally {
    button.disabled = false;
  }
};
