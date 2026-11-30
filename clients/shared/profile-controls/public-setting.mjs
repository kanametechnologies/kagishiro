// Exercise an ordinary language preference in disposable, unregistered browsers.
import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const [browser, binary, output] = process.argv.slice(2);
if (!['chrome', 'firefox', 'edge', 'brave'].includes(browser) || !binary || !output) {
  throw new Error('Usage: node public-setting.mjs <browser> <binary> <new-output.json>');
}
const root = await mkdtemp(path.join(tmpdir(), 'kagishiro-public-setting-'));
const marker = '/public-language-' + randomUUID();
let activeReceipt;
const listener = createServer((req, res) => {
  if (req.url === marker && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
    res.end('Public synthetic test page');
    const primaryLanguage = (req.headers['accept-language'] || '').split(/[,;]/)[0].trim().toLowerCase();
    activeReceipt?.({ receivedAt: new Date().toISOString(), primaryLanguage });
  } else {
    res.writeHead(404).end();
  }
});

async function observe(profile, url) {
  const args = browser === 'firefox'
    ? ['--headless', '--no-remote', '--profile', profile, url]
    : ['--headless=new', '--no-first-run', '--no-default-browser-check', '--disable-sync',
      '--disable-background-mode', '--disable-background-networking', '--user-data-dir=' + profile, url];
  const received = new Promise(resolve => { activeReceipt = resolve; });
  const child = spawn(binary, args, { stdio: 'ignore', windowsHide: true });
  const exit = new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('exit', () => resolve(null));
  });
  try {
    return await Promise.race([received, exit, delay(12000, null, { ref: false })]);
  } finally {
    activeReceipt = null;
    if (child.exitCode === null && !child.signalCode) child.kill();
    await exit;
  }
}

try {
  await new Promise((resolve, reject) => {
    listener.once('error', reject);
    listener.listen(0, '127.0.0.1', resolve);
  });
  const url = 'http://127.0.0.1:' + listener.address().port + marker;
  const preference = browser === 'firefox'
    ? 'user_pref("intl.accept_languages", "eo,fr");\n'
    : JSON.stringify({ intl: { accept_languages: 'eo,fr', selected_languages: 'eo,fr' } });
  const file = browser === 'firefox' ? 'user.js' : path.join('Default', 'Preferences');
  const source = path.join(root, 'source');
  const target = path.join(root, 'target');
  const baseline = path.join(root, 'baseline');
  const sourceFile = path.join(source, file);
  const targetFile = path.join(target, file);
  await mkdir(path.dirname(sourceFile), { recursive: true });
  await mkdir(path.dirname(targetFile), { recursive: true });
  await mkdir(baseline);
  // At this point no browser has opened either folder. Only our generated preference exists.
  await writeFile(sourceFile, preference, { flag: 'wx' });
  await copyFile(sourceFile, targetFile);
  const digest = bytes => createHash('sha256').update(bytes).digest('hex');
  const sourceSha256 = digest(await readFile(sourceFile));
  const targetSha256 = digest(await readFile(targetFile));
  const baselineObservation = await observe(baseline, url);
  const sourceObservation = await observe(source, url);
  const targetObservation = await observe(target, url);
  const positivePreferenceControl = sourceSha256 === targetSha256 &&
    Boolean(baselineObservation?.primaryLanguage) && baselineObservation.primaryLanguage !== 'eo' &&
    sourceObservation?.primaryLanguage === 'eo' && targetObservation?.primaryLanguage === 'eo';
  await writeFile(output, JSON.stringify({ browser, preferenceFile: file, expectedPrimaryLanguage: 'eo',
    sourceSha256, targetSha256, baselineObservation, sourceObservation, targetObservation, positivePreferenceControl }, null, 2) + '\n',
    { flag: 'wx' });
  console.log(browser + ' public preference received in both profiles: ' + positivePreferenceControl);
  process.exitCode = positivePreferenceControl ? 0 : 1;
} finally {
  listener.closeAllConnections();
  listener.close();
  if (path.dirname(root) === path.resolve(tmpdir()) && path.basename(root).startsWith('kagishiro-public-setting-')) {
    await rm(root, { recursive: true, force: true, maxRetries: 8, retryDelay: 250 });
  }
}
