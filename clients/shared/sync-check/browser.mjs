import { spawn } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { setTimeout as pause } from 'node:timers/promises';

export async function wait(read, description, timeout = 15000) {
  const end = Date.now() + timeout;
  do {
    const result = await read();
    if (result) return result;
    await pause(200);
  } while (Date.now() < end);
  throw new Error('Timed out: ' + description);
}

function protocol(send, onEvent = () => {}) {
  let serial = 0;
  const pending = new Map();
  return {
    receive(data) {
      const message = JSON.parse(data);
      if (message.method) { onEvent(message); return; }
      if (!pending.has(message.id)) return;
      const [resolve, reject] = pending.get(message.id);
      pending.delete(message.id);
      if (message.error || message.type === 'error') reject(new Error(message.error?.message || message.message || String(message.error)));
      else resolve(message.result);
    },
    call(method, params = {}, sessionId) {
      const id = ++serial;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => { pending.delete(id); reject(new Error('Timed out: ' + method)); }, 12000);
        pending.set(id, [value => { clearTimeout(timer); resolve(value); }, err => { clearTimeout(timer); reject(err); }]);
        send(JSON.stringify({ id, method, params, sessionId }));
      });
    },
  };
}

async function chromium(proc) {
  const pendingConfirms = new Map();
  const rpc = protocol(data => proc.stdio[3].write(data + '\0'), event => {
    if (event.method === 'Page.javascriptDialogOpening' && pendingConfirms.has(event.sessionId)) {
      const accept = event.params.type === 'confirm' && /^(brave|chrome):\/\/settings(?:\/|$)/.test(event.params.url);
      pendingConfirms.get(event.sessionId).confirmation = { matchedTestPage: accept, type: event.params.type };
      pendingConfirms.delete(event.sessionId);
      void rpc.call('Page.handleJavaScriptDialog', { accept }, event.sessionId).catch(() => {});
    }
  });
  proc.stdio[3].on('error', () => {});
  proc.stdio[4].setEncoding('utf8');
  let buffer = '';
  proc.stdio[4].on('data', chunk => {
    buffer += chunk;
    for (let i; (i = buffer.indexOf('\0')) >= 0;) {
      rpc.receive(buffer.slice(0, i));
      buffer = buffer.slice(i + 1);
    }
  });
  async function page(url) {
    const { targetId } = await rpc.call('Target.createTarget', { url });
    const { sessionId } = await rpc.call('Target.attachToTarget', { targetId, flatten: true });
    const evaluate = async expression => {
      const response = await rpc.call('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
      // Never include expression, page text or remote exception data in logs.
      if (response.exceptionDetails) throw new Error('Evaluation failed on lab page');
      return response.result.value;
    };
    evaluate.expectJoinConfirmation = async () => {
      if (!url.startsWith('brave://settings/')) throw new Error('Only available for the lab chain join UI');
      await rpc.call('Page.enable', {}, sessionId);
      pendingConfirms.set(sessionId,evaluate);
    };
    evaluate.clickControl = async ({ x, y }) => {
      if (!url.startsWith('brave://settings/')) throw new Error('Expected lab Settings tab');
      await rpc.call('Page.bringToFront', {}, sessionId);
      for (const type of ['mousePressed','mouseReleased']) {
        await rpc.call('Input.dispatchMouseEvent', { type, x, y, button:'left', clickCount:1 }, sessionId);
      }
    };
    return evaluate;
  }
  return {
    version: (await rpc.call('Browser.getVersion')).product, page,
    install: async (folder, file, entry) => {
      const { id } = await rpc.call('Extensions.loadUnpacked', { path: folder });
      return { id, evaluate: await page('chrome-extension://' + id + '/' + entry) };
    },
    close: () => rpc.call('Browser.close'),
  };
}

async function firefox(profile) {
  const port = await wait(async () => {
    try { return JSON.parse(await readFile(path.join(profile, 'WebDriverBiDiServer.json'))).ws_port; }
    catch (error) { if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error; }
  }, 'Firefox lab port');
  const ws = new WebSocket('ws://127.0.0.1:' + port + '/session');
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = () => reject(new Error('Firefox lab connection failed')); });
  const rpc = protocol(data => ws.send(data));
  ws.onmessage = event => rpc.receive(event.data);
  const { capabilities } = await rpc.call('session.new', { capabilities: { alwaysMatch: {} } });
  const evaluate = context => async expression => {
    const answer = await rpc.call('script.evaluate', { expression: '(async () => JSON.stringify(await (' + expression + ')))()', awaitPromise: true, target: { context } });
    if (answer.type === 'exception') throw new Error('Evaluation failed on Firefox lab page');
    return answer.result.type === 'undefined' ? undefined : JSON.parse(answer.result.value);
  };
  return {
    version: capabilities.browserVersion,
    async page(url) {
      const { context } = await rpc.call('browsingContext.create', { type: 'tab' });
      await rpc.call('browsingContext.navigate', { context, url, wait: 'complete' });
      return evaluate(context);
    },
    async install(folder, file, entry) {
      const { extension: id } = await rpc.call('webExtension.install', { extensionData: { type: 'archivePath', path: file } });
      const tab = await wait(async () => {
        const { contexts } = await rpc.call('browsingContext.getTree', { maxDepth: 0 });
        return contexts.find(tab => tab.url.startsWith('moz-extension://') && tab.url.endsWith('/' + entry));
      }, entry);
      return { id, evaluate: evaluate(tab.context) };
    },
    close: async () => { try { await rpc.call('browser.close'); } finally { ws.close(); } },
  };
}

export async function launch(name, binary, profile, cleanups) {
  const moz = name === 'firefox';
  const args = moz ? ['--headless', '--no-remote', '--profile', profile, '--remote-debugging-port', '0']
    : ['--headless=new', '--remote-debugging-pipe', '--enable-unsafe-extension-debugging', '--no-first-run',
      '--no-default-browser-check', '--lang=en-US', ...(name === 'edge' ? ['--disable-sync'] : []),
      '--user-data-dir=' + profile, 'about:blank'];
  const proc = spawn(binary, args, {
    windowsHide: true, stdio: moz ? 'ignore' : ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'],
    env: moz ? { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' } : process.env,
  });
  let browser;
  const exited = new Promise(resolve => { proc.once('exit', resolve); proc.once('error', resolve); });
  const close = async () => {
    if (proc.exitCode === null && proc.signalCode === null) {
      try { await browser?.close(); } catch { /* Process may already have closed. */ }
      if (await Promise.race([exited.then(() => true), pause(3000).then(() => false)]) === false) proc.kill();
      await exited;
    }
  };
  cleanups.push(close);
  browser = await (moz ? firefox(profile) : chromium(proc));
  browser.stop = close;
  browser.pid = proc.pid;
  return browser;
}
