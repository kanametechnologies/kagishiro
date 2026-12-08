// Run the same SP05 password-wrapped policy-key operations in a short-lived trusted client.
import {scryptSync} from 'node:crypto';
globalThis.location = new URL('http://127.0.0.1');
globalThis.scrypt = {scrypt: (pass, salt, n, r, p, size) => scryptSync(pass, salt, size, {N:n,r,p,maxmem:67108864})};
const {newHkdf} = await import('./base.js');
const {createPolicyKey, signPolicyChange} = await import('./keys.js');
let input = '';
for await (const block of process.stdin) input += block;
try {
  const {op, password, profile, challenge} = JSON.parse(input);
  profile.ownerMaterial = await newHkdf(Buffer.from(profile.ownerMaterial, 'base64url'));
  const result = op === 'setup' ? await createPolicyKey(password, profile)
                                : await signPolicyChange(password, profile, challenge);
  process.stdout.write(JSON.stringify(result));
} catch {
  process.exitCode = 1;
}
