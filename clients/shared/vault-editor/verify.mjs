import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash, randomBytes, randomUUID} from 'node:crypto';
import {mkdir, mkdtemp, readdir, readFile, realpath, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {open, until} from '../lifecycle/browser.mjs';
import {contract} from './contract.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const output = process.argv[2];
if (!output) throw Error('Specify a new evidence JSON filename');
const port = Number(process.argv[3] ?? 18743);
const sha = data => createHash('sha256').update(data).digest('hex');
const browsers = {
  chrome: process.env.KAGISHIRO_CHROME || 'C:/Program Files/Google/Chrome/Application/chrome.exe',
  firefox: process.env.KAGISHIRO_FIREFOX || 'C:/Program Files/Mozilla Firefox/firefox.exe',
};
import {actions, inspectBrowser, scan} from './ui-test.mjs';

async function exercise(name, directory, build, stack) {
  const profile = path.join(directory,name); await mkdir(profile);
  const args = {browser:name,binary:browsers[name],build};
  const session = stack.session(), password = randomBytes(28).toString('base64url');
  const nonce = randomBytes(12).toString('hex');
  const fields = {title:'旅途-'+nonce,site:'https://'+nonce+'.invalid',username:'帳號-'+nonce,password:'first-'+nonce};
  const changed = {...fields,password:'second-'+nonce}, winner = {...changed,password:'peer-'+nonce};
  const final = {...changed,password:'last-'+nonce};
  const start = stack.events.length;
  const data = {browser:name,startedUTC:new Date().toISOString(),views:[],epochs:[],inspections:[]};
  let browser;
  async function begin() {
    browser = await open(args,profile);
    const ui = actions(browser);
    await until(() => ui.read('doc.getElementById("unlock") && !doc.getElementById("unlock").disabled'),name+' unlock ready');
    data.epochs.push({pid:browser.pid, version:browser.version, extensionId:browser.id,installation:browser.install,
      origin:browser.origin,initial:await ui.snapshot('opened')});
    return ui;
  }
  async function stop() {
    const stopped = await browser.close(); browser = null;
    assert.equal(stopped.exit.code,0); assert.equal(stopped.forcedByRunner,false);
    data.epochs.at(-1).shutdown = stopped.exit;
  }
  const saveView = async (ui,label,expected) => {
    const view = await ui.snapshot(label); data.views.push(view);
    if (expected) assert.equal(view.fieldsSha256,sha(JSON.stringify(expected)),label);
    return view;
  };
  try {
    let ui = await begin();
    await ui.unlock(password,session);
    await ui.enter(fields); await ui.click('save'); await ui.wait('version','v1');
    await ui.wait('primary','主庫已保存');
    const id = await ui.text('item-id');
    const one = await saveView(ui,'v1 receipt',fields); assert.equal(one.backup,'備份未確認');
    await ui.click('pull'); await ui.wait('primary','已從主庫拉取'); await saveView(ui,'v1 pulled',fields);
    await ui.enter({password:changed.password}); await ui.click('save'); await ui.wait('version','v2');
    await saveView(ui,'v2 receipt',changed);
    const getBefore = stack.events.length;
    await ui.click('pull'); await ui.wait('primary','已從主庫拉取');
    assert.equal(stack.events[getBefore].method,'GET'); assert.equal(stack.events[getBefore].version,2);
    const pulled = await saveView(ui,'v2 pulled',changed); assert.equal(pulled['item-id'],id);
    await ui.click('lock'); await ui.wait('state','已鎖定');
    assert.deepEqual((await saveView(ui,'locked')).populated,[]);
    await ui.unlock('wrong-'+nonce,session,false);
    assert.deepEqual((await saveView(ui,'wrong password')).populated,[]);
    data.inspections.push(await inspectBrowser(browser));
    // Exit while editing plaintext as well; pagehide must not restore the unlocked form on restart.
    await ui.unlock(password,session); await ui.click('pull'); await ui.wait('primary','已從主庫拉取');
    await stop(); data.diskScan = await scan(profile,[password,...Object.values(fields),changed.password]);
    ui = await begin(); assert.notEqual(data.epochs[0].pid,data.epochs[1].pid);
    assert.deepEqual(data.epochs[1].initial.populated,[]); assert.equal(data.epochs[1].initial.unlocked,false);
    await ui.unlock(password,session); await ui.click('pull'); await ui.wait('primary','已從主庫拉取');
    assert.equal((await saveView(ui,'same profile v2',changed))['item-id'],id);
    data.inspections.push(await inspectBrowser(browser)); assert.deepEqual(...data.inspections);

    await browser.evaluate('(() => { (globalThis.browser ?? chrome).tabs.create({url:location.href.split("#")[0]+"#peer",active:true}); return true })()');
    const peer = actions(browser,true);
    await until(() => peer.read('doc.getElementById("unlock") && !doc.getElementById("unlock").disabled'),'second edit page');
    await peer.unlock(password,session); await peer.click('pull'); await peer.wait('primary','已從主庫拉取');
    await peer.enter({password:winner.password}); await peer.click('save'); await peer.wait('version','v3');
    await saveView(peer,'competing editor v3',winner);
    await ui.enter({password:'stale-'+nonce}); await ui.click('save'); await ui.wait('primary','儲存失敗：版本衝突，請重新拉取');
    await saveView(ui,'stale submission');
    await ui.click('pull'); await ui.wait('primary','已從主庫拉取'); await saveView(ui,'winner fetched',winner);
    stack.dropNextReply();
    await ui.enter({password:final.password}); await ui.click('save'); await ui.wait('primary','結果待確認，請確認上次儲存');
    assert.equal((await saveView(ui,'missing receipt')).version,'v3');
    assert.equal(stack.snapshot()[data.inspections[0].publicDeviceJkt][id].version,4);
    stack.reconnect();
    await ui.click('retry'); await ui.wait('primary','主庫已保存'); await ui.wait('version','v4');
    await saveView(ui,'original receipt recovered',final);
    await ui.click('pull'); await ui.wait('primary','已從主庫拉取'); await saveView(ui,'reconciled v4',final);
    await ui.click('lock'); await peer.wait('state','已鎖定');
    assert.deepEqual((await saveView(peer,'second editor locked')).populated,[]);
    await stop();
    data.events = stack.events.slice(start);
    const conflict = data.events.filter(e=>e.status===409);
    assert.equal(conflict.length,1); assert.equal(conflict[0].result,'version-conflict');
    const dropped = data.events.find(e=>e.result==='connection-closed-after-write'), replay = data.events.find(e=>e.replay);
    assert.equal(dropped.operationId,replay.operationId); assert.equal(dropped.ciphertextSha256,replay.ciphertextSha256);
    data.itemId = id;
    data.expectedFieldDigests = Object.fromEntries(Object.entries({v1:fields,v2:changed,v3:winner,v4:final})
      .map(([version,values])=>[version,sha(JSON.stringify(values))]));
    const content = JSON.stringify(stack.snapshot());
    for (const marker of [password,...Object.values(fields),changed.password,winner.password,final.password]) {
      assert(!content.includes(marker));
    }
    data.ac = {AC01:'pass',AC02:'pass',AC03:'pass'}; data.finishedUTC = new Date().toISOString();
    return data;
  } finally { if (browser) await browser.close(); }
}

async function sourceDigests() {
  const files = (await readdir(here)).filter(name => /\.(?:js|mjs|py|css|html)$/.test(name));
  files.push('../first-enrollment-lab/vault.js','../local-transport/page.js','../lifecycle/browser.mjs',
    '../browser-envelope-lab/build.py','../device-proof/build.py','../browser-envelope-lab/vendor/scrypt.js',
    '../browser-envelope-lab/vendor/LICENSE.txt','../../firefox-client/device-proof.gecko.json',
    '../../../docs/stories/sprint-04/sp04-03.md');
  const hashes = {};
  for (const entry of files.sort()) {
    hashes[entry] = sha((await readFile(path.join(here,entry),'utf8')).replace(/\r\n/g,'\n'));
  }
  return hashes;
}

const sources = await sourceDigests();
const parent = await realpath(os.tmpdir());
const directory = await mkdtemp(path.join(parent,'kagishiro-editor-'));
let stack;
try {
  stack = await contract(directory,port);
  const build = path.join(directory,'build');
  execFileSync('python',['-B',path.join(here,'build.py'),build,'--origin',stack.origin,'--contract'],{windowsHide:true});
  const results = [];
  for (const name of Object.keys(browsers)) {
    const data = await exercise(name,directory,build,stack);
    data.packageSha256 = sha(await readFile(path.join(build,(name==='chrome'?'chromium':'firefox')+'.zip')));
    results.push(data); console.log(name,'AC01–03 pass');
  }
  assert.deepEqual(await sourceDigests(),sources,'acceptance inputs changed during run');
  await writeFile(output,JSON.stringify({story:'SP04-03',origin:stack.origin,node:process.version,platform:os.release(),
    sourceSha256LF:sources,results},null,2)+'\n',{flag:'wx'});
} finally {
  if (stack) await stack.close();
  const own = await realpath(directory);
  if (path.dirname(own)!==parent || !path.basename(own).startsWith('kagishiro-editor-')) throw Error('Unexpected temporary path');
  await rm(own,{recursive:true,force:true,maxRetries:5,retryDelay:250});
}
