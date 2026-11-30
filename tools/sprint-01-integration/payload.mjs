import { createHash } from 'node:crypto';
import { copyFile, mkdir, readFile, rename, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { check, readConfig } from '../../core/infra/aws/backup-lab/check.mjs';

export const root = fileURLToPath(new URL('../../', import.meta.url));
export const evidence = path.join(root, 'docs/reports/sp01-int');
export const release = 'sp01-int.ac01-03.1';
export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
export const cases = ['S1', 'L'];

// Stage a local origin and a separate rescue tree. Only the received payload is
// passed to the verification and browser paths. Each trial gets a new directory.
export async function stage(directory) {
  const received = path.join(directory, 'received');
  const configFile = path.join(root, 'core/infra/aws/backup-lab/config.json');
  const config = await readConfig(configFile);
  const { locators } = check(config);
  const origin = path.join(directory, config.aliases.source);
  await mkdir(path.join(received, 'extensions'), {recursive: true});
  await copyFile(configFile, path.join(received, 'config.json'));
  for (const [story, zip, name] of [
    ['sp01-01a', 'chromium-0.1.0.zip', 'device-proof.zip'],
    ['sp01-01d', 'chromium.zip', 'lifecycle.zip'],
  ]) {
    await copyFile(path.join(root, 'docs/reports', story, 'packages', zip), path.join(received, 'extensions', name));
  }
  for (const id of cases) {
    await mkdir(path.join(origin, id), {recursive: true});
    await mkdir(path.join(received, config.aliases.destination, id), {recursive: true});
    for (const locator of locators[id]) {
      const name = path.basename(locator);
      const originalFile = path.join(origin, id, name);
      await copyFile(path.join(root, 'test-fixtures/vault-history/snapshots', id, name), originalFile);
      await copyFile(originalFile, path.join(received, locator));
    }
  }
  await rename(origin, path.join(directory, 'isolated-source'));
  let originLookup;
  try { await stat(origin); } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    originLookup = error.code;
  }
  if (!originLookup) throw new Error('Source alias is still available');
  return { received, originLookup, config };
}

export async function replaceS1(staged) {
  const changes = [];
  for (const name of staged.config.snapshotFiles) {
    const folder = staged.config.aliases.destination;
    const locator = path.posix.join(folder, 'S1', name);
    const destination = path.join(staged.received, locator);
    const before = sha256(await readFile(destination));
    const replacement = path.posix.join(folder, 'L', name);
    await copyFile(path.join(staged.received, replacement), destination);
    changes.push({locator, replacement, before, after: sha256(await readFile(destination))});
  }
  return changes;
}
