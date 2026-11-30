import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fingerprint, signPayload, verifyPayload } from './release.mjs';

const [command, ...args] = process.argv.slice(2);
try {
  let result;
  if (command === 'keygen' && args.length === 1) {
    const [directory] = args;
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    mkdirSync(directory, { mode: 0o700 });
    writeFileSync(join(directory, 'public.pem'), publicKey.export({ format: 'pem', type: 'spki' }));
    writeFileSync(join(directory, 'private.pem'), privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
    result = { fingerprint: fingerprint(publicKey) };
  } else if (command === 'sign' && args.length === 4) {
    const [privateFile, version, payload, metadata] = args;
    const root = realpathSync(payload);
    const outputParent = realpathSync(dirname(resolve(metadata)));
    for (const pathname of [realpathSync(privateFile), outputParent]) {
      const fromRoot = relative(root, pathname);
      if (!isAbsolute(fromRoot) && fromRoot !== '..' && !fromRoot.startsWith('..' + sep)) {
        throw new Error('Keep the signing key and manifest directory outside the payload tree');
      }
    }
    result = signPayload(createPrivateKey(readFileSync(privateFile)), version, payload, metadata);
  } else if (command === 'verify' && args.length === 5) {
    const [pin, publicFile, version, payload, metadata] = args;
    result = verifyPayload(pin, createPublicKey(readFileSync(publicFile)), version, payload, metadata);
  } else {
    throw new Error('Use keygen <new-key-dir>, sign <private.pem> <version> <payload-dir> <new-metadata-dir>, or verify <pinned-SPKI-SHA256> <public.pem> <expected-version> <payload-dir> <metadata-dir>');
  }
  console.log(JSON.stringify(result, null, 2));
} catch (error) {
  console.error(JSON.stringify({ accepted: false, code: error.code || 'INVALID_INPUT', detail: error.message }));
  process.exitCode = 1;
}
