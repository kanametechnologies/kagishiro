import assert from 'node:assert/strict';
import { access, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { check, readConfig } from './check.mjs';

test('all three fixture snapshots resolve to the external destination', async () => {
  const { dependencies, locators } = check(await readConfig());
  for (const id of ['S0', 'S1', 'L']) {
    assert.deepEqual(locators[id], [`rescue/${id}/vault.json`, `rescue/${id}/attachment.bin`, `rescue/${id}/p3.json`]);
  }
  assert.ok(dependencies['read-identity'].includes('current-grants'));
  assert.ok(dependencies['local-unlock'].includes('master-password'));
  assert.ok(dependencies['verify-manifest'].includes('pinned-vault-trust'));
});

test('a reader can locate distinct versions in an isolated rescue tree without an origin', async () => {
  const temp = path.resolve(os.tmpdir());
  const sandbox = await mkdtemp(path.join(temp, 'kagishiro-sp01-03-'));
  try {
    for (const id of ['S0', 'S1', 'L']) {
      const dir = path.join(sandbox, 'rescue', id);
      await mkdir(dir, { recursive: true });
      await writeFile(path.join(dir, 'p3.json'), JSON.stringify({ marker: id }));
    }
    await assert.rejects(access(path.join(sandbox, 'origin')), { code: 'ENOENT' });
    const { locators } = check(await readConfig());
    for (const [id, files] of Object.entries(locators)) {
      const file = files.find(name => name.endsWith('/p3.json'));
      const actual = JSON.parse(await readFile(path.join(sandbox, file), 'utf8'));
      assert.equal(actual.marker, id);
    }
  } finally {
    if (path.dirname(sandbox) !== temp || !path.basename(sandbox).startsWith('kagishiro-sp01-03-')) {
      throw new Error('Unexpected test directory');
    }
    await rm(sandbox, { recursive: true, force: true });
  }
});

test('a rescue key that implicitly depends on the source KMS fails', async () => {
  const config = await readConfig();
  config.nodes['wrapped-vault-key'].uses.push('aws-kms');
  assert.throws(() => check(config), /Unavailable dependency: local-unlock -> wrapped-vault-key -> aws-kms/);
});

test('an offsite reader that still authenticates with the original IdP fails', async () => {
  const config = await readConfig();
  config.nodes['current-grants'].uses.push('source-idp');
  assert.throws(() => check(config), /Unavailable dependency: read-identity -> current-grants -> source-idp/);
});

test('an unknown read dependency cannot be certified', async () => {
  const config = await readConfig();
  config.nodes['independent-dns'].uses.push('unspecified-upstream');
  assert.throws(() => check(config), /Missing dependency: .*unspecified-upstream/);
});

test('a mistaken latest alias cannot substitute L for the selected S1', async () => {
  const config = await readConfig();
  config.snapshots.S1 = 'L';
  assert.throws(() => check(config), /Unexpected snapshot location: S1/);
});
