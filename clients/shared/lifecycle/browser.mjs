import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { setTimeout as sleep } from 'node:timers/promises';
import path from 'node:path';

const exec = promisify(execFile);
export const now = () => new Date().toISOString();
export async function until(read, name, timeout = 20000, interval = 100) {
  const deadline = Date.now() + timeout;
  do {
    const value = await read();
    if (value) return value;
    await sleep(interval);
  } while (Date.now() < deadline);
  throw new Error('Timed out waiting for ' + name);
}

function protocol(send) {
  const waiting = new Map();
  let serial = 0;
  return {
    call(method, params = {}, sessionId) {
      return new Promise((resolve, reject) => {
        const id = ++serial;
        const timeout = setTimeout(() => { waiting.delete(id); reject(new Error(method + ' timed out')); }, 15000);
        waiting.set(id, msg => {
          clearTimeout(timeout);
          if (msg.error) reject(new Error(method + ': ' + (msg.error.message || msg.message || msg.error)));
          else resolve(msg.result);
        });
        send(JSON.stringify({ id, method, params, sessionId }));
      });
    },
    receive(data) {
      const msg = JSON.parse(data);
      const receive = waiting.get(msg.id);
      if (receive) { waiting.delete(msg.id); receive(msg); }
    },
    close() {
      for (const receive of waiting.values()) receive({ error: 'closed' });
      waiting.clear();
    },
  };
}

async function chromium(proc, extension, webUrl) {
  const api = protocol(data => proc.stdio[3].write(data + '\0'));
  let buffer = '';
  proc.stdio[3].on('error', api.close);
  proc.stdio[4].on('close', api.close);
  proc.stdio[4].setEncoding('utf8');
  proc.stdio[4].on('data', chunk => {
    buffer += chunk;
    for (let end; (end = buffer.indexOf('\0')) >= 0;) {
      api.receive(buffer.slice(0, end));
      buffer = buffer.slice(end + 1);
    }
  });
  const { product } = await api.call('Browser.getVersion');
  // Look first so reopening a previously installed candidate does not implicitly reload it.
  const { extensions } = webUrl ? {extensions:[]} : await api.call('Extensions.getExtensions');
  const existing = extensions.find(item => item.name === 'Kagishiro Lifecycle Lab' && item.version === '0.1.1');
  const { id } = webUrl ? {id:null} : existing || await api.call('Extensions.loadUnpacked', {path: extension});
  const origin = webUrl ? new URL(webUrl).origin : 'chrome-extension://' + id;
  const { targetId } = await api.call('Target.createTarget', {url: webUrl || origin + '/index.html'});
  const { sessionId } = await api.call('Target.attachToTarget', {targetId, flatten: true});
  const evaluate = async expression => {
    const reply = await api.call('Runtime.evaluate', {expression, returnByValue: true, awaitPromise: true}, sessionId);
    if (reply.exceptionDetails) throw new Error(reply.exceptionDetails.exception?.description || reply.exceptionDetails.text);
    return reply.result.value;
  };
  async function backgrounds() {
    const { targetInfos } = await api.call('Target.getTargets');
    return targetInfos.filter(x => x.type === 'service_worker' && x.url === origin + '/gate.js')
      .map(x => ({id: x.targetId, url: x.url, type: x.type}));
  }
  async function formPage(url, interact) {
    const t = await api.call('Target.createTarget',{url});
    try {
      const s = await api.call('Target.attachToTarget',{targetId:t.targetId,flatten:true});
      return await interact(async expression => (await api.call('Runtime.evaluate',
        {expression,returnByValue:true,awaitPromise:true},s.sessionId)).result.value,
        async () => (await api.call('Page.captureScreenshot',{},s.sessionId)).data);
    } finally { await api.call('Target.closeTarget',{targetId:t.targetId}); }
  }
  const screenshot = async () => (await api.call('Page.captureScreenshot',{},sessionId)).data;
  async function setOffline(offline) {
    await api.call('Network.enable',{},sessionId);
    return api.call('Network.emulateNetworkConditions',{offline,latency:0,downloadThroughput:-1,uploadThroughput:-1},sessionId);
  }
  return { id, origin, targetId, version: product, screenshot, install: webUrl ? 'extensions disabled' : existing ? 'existing extension' : 'Extensions.loadUnpacked',
    evaluate, backgrounds, formPage, setOffline, close: () => api.call('Browser.close') };
}

async function firefox(proc, extension, diagnostics) {
  const url = await until(() => {
    if (proc.exitCode !== null) throw new Error('Firefox exited before opening BiDi');
    return diagnostics().match(/WebDriver BiDi listening on (ws:\/\/127\.0\.0\.1:\d+)/)?.[1];
  }, 'Firefox local endpoint');
  const socket = new WebSocket(url + '/session');
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, {once: true});
    socket.addEventListener('error', () => reject(new Error('Firefox BiDi local connection failed')), {once: true});
  });
  const api = protocol(data => socket.send(data));
  socket.addEventListener('message', event => api.receive(event.data));
  socket.addEventListener('close', api.close);
  const { capabilities } = await api.call('session.new', {capabilities: {alwaysMatch: {}}});
  const { extension: id } = await api.call('webExtension.install', {extensionData: {type: 'archivePath', path: extension + '.zip'}});
  const tab = await until(async () => {
    const { contexts } = await api.call('browsingContext.getTree', {maxDepth: 0});
    return contexts.find(x => /^moz-extension:\/\/[a-z0-9-]+\/index\.html$/i.test(x.url));
  }, 'Firefox extension tab');
  function unpack(value) {
    if (value.type==='object') return Object.fromEntries(value.value.map(([key,entry])=>[key,unpack(entry)]));
    if (value.type==='array') return value.value.map(unpack);
    if (value.type==='null') return null;
    return value.value;
  }
  const evaluate = async expression => {
    const result = await api.call('script.evaluate', {expression, target:{context:tab.context},
      awaitPromise:true,serializationOptions:{maxObjectDepth:20}});
    if (result.type==='exception') throw Error(result.exceptionDetails.text);
    return unpack(result.result);
  };
  // This enumerates existing windows from the options page, without sending the background a message.
  const backgrounds = () => evaluate(`browser.extension.getViews().filter(view => view.location.pathname === '/_generated_background_page.html')
    .map(view => ({id: view.performance.timeOrigin, url: view.location.href, type: 'event_page'}))`);
  async function formPage(url, interact) {
    const {context} = await api.call('browsingContext.create',{type:'tab'});
    try {
      await api.call('browsingContext.navigate',{context,url,wait:'complete'});
      return await interact(async expression => (await api.call('script.evaluate',
        {target:{context},expression,awaitPromise:true})).result?.value,
        async () => (await api.call('browsingContext.captureScreenshot',{context})).data);
    } finally { await api.call('browsingContext.close',{context}); }
  }
  return { id, origin: tab.url.slice(0, -'/index.html'.length), targetId: tab.context, formPage,
    version: capabilities.browserVersion, install: 'BiDi webExtension.install (temporary)', evaluate, backgrounds,
    screenshot: async () => (await api.call('browsingContext.captureScreenshot',{context:tab.context})).data,
    close: async () => { try { await api.call('browser.close'); } finally { socket.close(); } } };
}

// Retain only PID and PPID in this run's OS process tree. The runner never opens other profiles.
async function processTree(pid) {
  const program = 'Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId,ParentProcessId | ConvertTo-Json -Compress';
  const { stdout } = await exec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', program], {windowsHide: true});
  const rows = JSON.parse(stdout);
  const ids = new Set([pid]);
  for (;;) {
    const size = ids.size;
    for (const row of rows) if (ids.has(row.ParentProcessId)) ids.add(row.ProcessId);
    if (ids.size === size) break;
  }
  return rows.filter(row => ids.has(row.ProcessId)).map(row => ({pid: row.ProcessId, parent: row.ParentProcessId}));
}

export async function open(args, profile) {
  const isFirefox = args.browser === 'firefox';
  const flags = isFirefox ? ['--headless', '--no-remote', '--profile', profile, '--remote-debugging-port', '0']
    : ['--headless=new', '--remote-debugging-pipe', '--enable-unsafe-extension-debugging', '--disable-background-networking',
       '--disable-sync', '--no-first-run', '--no-default-browser-check', '--user-data-dir=' + profile, 'about:blank'];
  if (isFirefox && args.foregroundTiming) flags.unshift('--width','1640','--height','1180');
  if (!isFirefox && args.foregroundTiming) flags.unshift('--window-size=1640,1180','--disable-background-timer-throttling','--disable-renderer-backgrounding','--disable-backgrounding-occluded-windows');
  if (!isFirefox && args.pinnedSpki) flags.unshift('--ignore-certificate-errors-spki-list='+args.pinnedSpki);
  if (args.webUrl) flags.unshift('--disable-extensions');
  const proc = spawn(args.binary, flags, {windowsHide: true, stdio: isFirefox ? ['ignore','ignore','pipe'] : ['ignore','ignore','pipe','pipe','pipe'],
    env: isFirefox ? {...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1'} : process.env});
  const exited = new Promise((resolve, reject) => {
    proc.once('exit', (code, signal) => resolve({at: now(), pid: proc.pid, code, signal}));
    proc.once('error', reject);
  });
  let diagnostics = '';
  proc.stderr.setEncoding('utf8');
  proc.stderr.on('data', part => { diagnostics = (diagnostics + part).slice(-12000); });
  const extension = path.join(args.build, isFirefox ? 'firefox' : 'chromium');
  let browser;
  try {
    browser = await (isFirefox ? firefox(proc, extension, () => diagnostics) : chromium(proc, extension, args.webUrl));
  } catch (error) {
    proc.kill();
    await exited;
    throw new Error(error.message + '\n' + diagnostics);
  }
  async function shutdown(collectTree = false) {
    const before = collectTree ? await processTree(proc.pid) : null;
    await browser.close().catch(() => {});
    const clean = await Promise.race([exited, sleep(10000, null, {ref: false})]);
    if (!clean && proc.exitCode === null) proc.kill();
    const exit = clean || await exited;
    const alive = id => {
      try { process.kill(id, 0); return true; }
      catch (error) { if (error.code === 'ESRCH') return false; throw error; }
    };
    let stillAlive = [];
    if (collectTree) {
      const deadline = Date.now() + 10000;
      do {
        stillAlive = before.map(row => row.pid).filter(alive);
        if (!stillAlive.length) break;
        await sleep(250);
      } while (Date.now() < deadline);
    }
    return { before, exit, forcedByRunner: !clean, stillAlive, checkedAt: now() };
  }
  return {...browser, pid: proc.pid, close: shutdown};
}
