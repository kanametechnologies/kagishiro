// Run the SP01-01A extension in a fresh local browser profile with Node.js 22+.
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { access, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { parseArgs } from 'node:util';

const names = ['browser', 'binary', 'extension', 'archive', 'fixture', 'output'];
const { values: args } = parseArgs({
  options: Object.fromEntries(names.map(name => [name, { type: 'string' }])),
});
if (names.some(name => !args[name]) || !['chrome', 'edge', 'brave', 'firefox'].includes(args.browser)) {
  throw new Error('Usage: node run-browser.mjs --browser chrome|edge|brave|firefox --binary PATH --extension DIR --archive ZIP --fixture JSON --output NEW_JSON');
}
for (const name of names.slice(1)) args[name] = path.resolve(args[name]);
for (const file of [args.binary, args.archive, args.fixture, path.join(args.extension, 'manifest.json')]) await access(file);
const manifest = JSON.parse(await readFile(path.join(args.extension, 'manifest.json'), 'utf8'));
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

// Both local debugging protocols use request IDs. Drop notifications; never expose a remote endpoint.
function protocol(send) {
  let id = 0;
  const pending = new Map();
  return {
    call(method, params = {}, sessionId) {
      return new Promise((resolve, reject) => {
        const key = ++id;
        const timeout = setTimeout(() => {
          pending.delete(key);
          reject(new Error('Timed out: ' + method));
        }, 20000);
        pending.set(key, message => {
          clearTimeout(timeout);
          if (message.error) reject(new Error(method + ': ' + (message.error.message || message.message || message.error)));
          else resolve(message.result);
        });
        try { send(JSON.stringify({ id: key, method, params, sessionId })); }
        catch (error) { pending.delete(key); clearTimeout(timeout); reject(error); }
      });
    },
    receive(data) {
      const msg = JSON.parse(data);
      const done = pending.get(msg.id);
      if (done) { pending.delete(msg.id); done(msg); }
    },
    closed() {
      for (const done of pending.values()) done({ error: 'Browser transport closed' });
      pending.clear();
    },
  };
}

const tempRoot = path.resolve(os.tmpdir());
const profile = await mkdtemp(path.join(tempRoot, 'kagishiro-sp01-01a-'));
let processHandle;
let exited;
let requestClose;
let lastDiagnostics = '';
function launch(flags, stdio, env = process.env) {
  processHandle = spawn(args.binary, flags, { stdio, windowsHide: true, env });
  exited = new Promise(resolve => {
    processHandle.once('error', error => { lastDiagnostics += error.message; resolve(); });
    processHandle.once('exit', resolve);
  });
  processHandle.stderr.setEncoding('utf8');
  processHandle.stderr.on('data', value => { lastDiagnostics = (lastDiagnostics + value).slice(-3000); });
  return processHandle;
}

async function waitUntil(test, description) {
  const deadline = Date.now() + 20000;
  while (Date.now() < deadline) {
    if (processHandle?.exitCode != null || processHandle?.signalCode) throw new Error('Browser exited while waiting for ' + description);
    const value = await test();
    if (value) return value;
    await delay(100);
  }
  throw new Error('Timed out waiting for ' + description);
}

async function chromium() {
  const proc = launch(['--headless=new', '--remote-debugging-pipe', '--enable-unsafe-extension-debugging',
    '--disable-background-networking', '--disable-sync', '--no-first-run', '--no-default-browser-check',
    '--user-data-dir=' + profile, 'about:blank'], ['ignore', 'ignore', 'pipe', 'pipe', 'pipe']);
  const client = protocol(data => proc.stdio[3].write(data + '\0'));
  proc.stdio[3].on('error', () => client.closed());
  proc.stdio[4].on('close', () => client.closed());
  proc.stdio[4].setEncoding('utf8');
  let buffer = '';
  proc.stdio[4].on('data', chunk => {
    buffer += chunk;
    for (let at; (at = buffer.indexOf('\0')) !== -1;) {
      client.receive(buffer.slice(0, at));
      buffer = buffer.slice(at + 1);
    }
  });
  requestClose = () => client.call('Browser.close');
  const version = await client.call('Browser.getVersion');
  const { id } = await client.call('Extensions.loadUnpacked', { path: args.extension });
  const origin = 'chrome-extension://' + id;
  const { targetId } = await client.call('Target.createTarget', { url: origin + '/index.html' });
  const { sessionId } = await client.call('Target.attachToTarget', { targetId, flatten: true });
  const command = (method, params) => client.call(method, params, sessionId);
  async function evaluate(expression) {
    const response = await command('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    if (response.exceptionDetails) throw new Error(response.exceptionDetails.exception?.description || response.exceptionDetails.text);
    return response.result.value;
  }
  async function selectFile() {
    const { root } = await command('DOM.getDocument', {});
    const { nodeId } = await command('DOM.querySelector', { nodeId: root.nodeId, selector: '#fixture' });
    if (!nodeId) throw new Error('File input missing');
    await command('DOM.setFileInputFiles', { nodeId, files: [args.fixture] });
  }
  return { evaluate, selectFile, origin, version: version.product, id, installMethod: 'CDP Extensions.loadUnpacked' };
}

async function firefox() {
  const addonId = manifest.browser_specific_settings?.gecko?.id;
  if (!addonId) throw new Error('Firefox manifest requires an explicit Gecko extension ID');
  // Mozilla requires this process-local automation opt-in to interact with an
  // installed extension page. The dedicated profile, loopback endpoint and
  // synthetic test inputs exist only for this run.
  launch(['--headless', '--no-remote', '--profile', profile, '--remote-debugging-port', '0'],
    ['ignore', 'ignore', 'pipe'], { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' });
  const endpoint = await waitUntil(async () => {
    const match = lastDiagnostics.match(/WebDriver BiDi listening on (ws:\/\/127\.0\.0\.1:\d+)/);
    if (match) return match[1] + '/session';
    try {
      const data = JSON.parse(await readFile(path.join(profile, 'WebDriverBiDiServer.json'), 'utf8'));
      if (Number.isInteger(data.ws_port) && data.ws_port > 0) return 'ws://127.0.0.1:' + data.ws_port + '/session';
    } catch (error) {
      if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error;
    }
  }, 'Firefox local WebDriver BiDi endpoint');
  const socket = new WebSocket(endpoint);
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => { socket.close(); reject(new Error('Firefox connection timed out')); }, 10000);
    socket.addEventListener('open', () => { clearTimeout(timer); resolve(); }, { once: true });
    socket.addEventListener('error', () => { clearTimeout(timer); reject(new Error('Cannot connect to Firefox BiDi')); }, { once: true });
  });
  const client = protocol(data => socket.send(data));
  socket.addEventListener('message', event => client.receive(event.data));
  socket.addEventListener('close', () => client.closed());
  requestClose = async () => { try { await client.call('browser.close'); } finally { socket.close(); } };
  const { capabilities } = await client.call('session.new', { capabilities: { alwaysMatch: {} } });
  const { extension: id } = await client.call('webExtension.install', { extensionData: { type: 'archivePath', path: args.archive } });
  if (id !== addonId) throw new Error('Installed add-on ID differs from manifest ID');
  // Firefox opens its own options tab on first install. Inspect that normal tab,
  // then check its WebExtension runtime ID in collect() before doing any test work.
  const tab = await waitUntil(async () => {
    const { contexts } = await client.call('browsingContext.getTree', { maxDepth: 0 });
    return contexts.find(({ url }) => /^moz-extension:\/\/[a-z0-9-]+\/index\.html$/i.test(url));
  }, 'Firefox installed extension options tab');
  const origin = tab.url.slice(0, -'/index.html'.length);
  const context = tab.context;
  async function remoteValue(expression) {
    const answer = await client.call('script.evaluate', { expression, target: { context }, awaitPromise: true });
    if (answer.type === 'exception') throw new Error(answer.exceptionDetails.text);
    return answer.result;
  }
  async function evaluate(expression) {
    // Serialize user-visible page data consistently for both protocols.
    const result = await remoteValue('JSON.stringify((' + expression + '))');
    return result.type === 'undefined' ? undefined : JSON.parse(result.value);
  }
  async function selectFile() {
    const { sharedId } = await remoteValue('document.querySelector("#fixture")');
    if (!sharedId) throw new Error('File input missing');
    await client.call('input.setFiles', { context, element: { sharedId }, files: [args.fixture] });
  }
  return {
    evaluate, selectFile, origin, version: capabilities.browserVersion, id, installMethod: 'BiDi webExtension.install',
    automation: { transport: 'loopback WebDriver BiDi', firefoxProcessEnv: { MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' } },
  };
}

async function collect(browser) {
  const { evaluate } = browser;
  await waitUntil(() => evaluate('Boolean(document.querySelector("#prove") && !document.querySelector("#prove").disabled)'), 'extension UI');
  const environment = await evaluate(`({
    page: location.href, runtimeId: (globalThis.browser ?? chrome).runtime.id,
    manifestVersion: (globalThis.browser ?? chrome).runtime.getManifest().version,
    userAgent: navigator.userAgent, brands: navigator.userAgentData?.brands || [],
    braveInterface: Boolean(navigator.brave)
  })`);
  if (environment.page !== browser.origin + '/index.html' || environment.runtimeId !== browser.id || environment.manifestVersion !== manifest.version)
    throw new Error('Browser is not displaying the expected installed extension');
  const expectedBrand = { chrome: 'Google Chrome', edge: 'Microsoft Edge', brave: 'Brave' }[args.browser];
  const brandMatches = args.browser === 'firefox'
    ? /Firefox\/\d+/.test(environment.userAgent)
    : environment.brands.some(({ brand }) => brand === expectedBrand);
  if (!brandMatches) throw new Error('Runtime browser brand differs from requested ' + args.browser);
  async function click(id) {
    await waitUntil(() => evaluate('!document.getElementById(' + JSON.stringify(id) + ').disabled'), id + ' enabled');
    await evaluate('document.getElementById(' + JSON.stringify(id) + ').click()');
  }
  async function result(id, ready) {
    return waitUntil(async () => {
      const text = await evaluate('document.getElementById(' + JSON.stringify(id) + ').textContent');
      let data;
      try { data = JSON.parse(text); } catch { return false; }
      if (data?.error) throw new Error(id + ': ' + JSON.stringify(data.error));
      return ready(data) && data;
    }, id + ' result');
  }
  const issuedChallenges = [];
  async function freshProof() {
    const challenge = randomBytes(32).toString('base64url');
    issuedChallenges.push(challenge);
    await evaluate('document.getElementById("challenge").value = ' + JSON.stringify(challenge));
    await click('prove');
    return result('proof', data => data?.challenge === challenge);
  }
  const firstProof = await freshProof();
  const proof = await freshProof();
  await click('deliver');
  const defaultReceipt = await result('receipt', data => data?.count === 1);
  let fileReceipt = null;
  let fileSelection = { status: 'observed' };
  try {
    await browser.selectFile();
  } catch (error) {
    // AC02 requires real external-file replacement on at least one browser.
    // Firefox currently refuses the native file-input command on an extension
    // page. Preserve that observation; do not inject file contents via script.
    if (args.browser !== 'firefox' || error.message !== 'input.setFiles: The command does not support browsing contexts in privileged scope') throw error;
    fileSelection = { status: 'unmeasured', reason: error.message };
  }
  if (fileSelection.status === 'observed') {
    await click('deliver');
    fileReceipt = await result('receipt', data => data?.count === 2);
  }
  return {
    story: 'SP01-01A', observedAt: new Date().toISOString(), browser: args.browser,
    binary: path.basename(args.binary), browserVersion: browser.version, installMethod: browser.installMethod,
    automation: browser.automation || { transport: 'private CDP pipes' },
    os: { platform: os.platform(), release: os.release(), architecture: os.arch() }, environment,
    archiveSha256: sha256(await readFile(args.archive)), fixtureSha256: sha256(await readFile(args.fixture)),
    issuedChallenges, firstProof, proof, defaultReceipt, fileSelection, fileReceipt,
  };
}

try {
  const browser = await (args.browser === 'firefox' ? firefox() : chromium());
  const transcript = await collect(browser);
  await writeFile(args.output, JSON.stringify(transcript, null, 2) + '\n', { flag: 'wx' });
  console.log('Saved browser observations to ' + args.output);
} catch (error) {
  console.error(error.message);
  if (lastDiagnostics) console.error(lastDiagnostics);
  process.exitCode = 1;
} finally {
  if (requestClose && processHandle.exitCode === null) await requestClose().catch(() => {});
  if (exited) {
    await Promise.race([exited, delay(1500, null, { ref: false })]);
    if (processHandle.exitCode === null && !processHandle.signalCode) processHandle.kill();
    await exited;
  }
  if (path.dirname(profile) !== tempRoot || !path.basename(profile).startsWith('kagishiro-sp01-01a-')) {
    throw new Error('Unexpected temporary profile path');
  }
  await rm(profile, { recursive: true, force: true, maxRetries: 6, retryDelay: 250 });
}
