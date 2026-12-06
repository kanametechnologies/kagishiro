// Separate client-clock control. The Windows clock and OS timezone are never changed.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash,randomBytes} from 'node:crypto';
import {mkdir,mkdtemp,rm,readFile,writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {open,until} from '../../clients/shared/lifecycle/browser.mjs';
import {actions} from '../../clients/shared/vault-editor/ui-test.mjs';

const root=fileURLToPath(new URL('../../',import.meta.url)),[name,out,port]=process.argv.slice(2);
const binary={chrome:'C:/Program Files/Google/Chrome/Application/chrome.exe',firefox:'C:/Program Files/Mozilla Firefox/firefox.exe'}[name];
if(!binary||!out||!/^\d{4,5}$/.test(port))throw Error('clock-browser.mjs chrome|firefox NEW_FILE PORT');
const random=()=>randomBytes(16).toString('hex'),image='kagishiro-sp04-local:ef40a320eef61e95';
const project='kg-daily-'+random().slice(0,16),origin='https://127.0.0.1:'+port;
const temp=await mkdtemp(path.join(os.tmpdir(),'kg-daily-clock-')),build=path.join(temp,'build'),profile=path.join(temp,'profile');
let browser,created=false;
function control(op,body={}) {
  return JSON.parse(execFileSync('python',['-B',path.join(root,'tools/daily-policy/stack.py'),image,port,project,op],
    {input:JSON.stringify(body),windowsHide:true,encoding:'utf8'}));
}
// The clock and default Intl timezone change within the trusted test page for
// one request, including the original client's actual DPoP creation code.
function observer() {
  const native=window.fetch.bind(window);
  let access;
  window.fetch=async function(url,opts) {
    const response=await native(url,opts);
    if(new URL(url).pathname==='/token' && response.ok)access=(await response.clone().json()).access_token;
    return response;
  };
  window.clockRead=async function(item,zone,delta) {
    const {loadProfile}=await import('./profile.js'),{requestItem}=await import('./api.js');
    const profile=await loadProfile(),originalClock=Date.now,formatter=Intl.DateTimeFormat;
    Date.now=()=>originalClock()+delta;
    Intl.DateTimeFormat=new Proxy(formatter,{construct(target,args) {
      return new target(args[0],{timeZone:zone,...args[1]});
    }});
    try {
      const display=new Intl.DateTimeFormat('en-CA',{dateStyle:'short',timeStyle:'short'});
      const now=Date.now(),reply=await requestItem(profile.device,access,item);
      return {zone:display.resolvedOptions().timeZone,localDisplay:display.format(new Date(now)),
        clockDifferenceMs:now-originalClock(),status:reply.status,reason:reply.data.error??null,
        received:Number(!!reply.data.ciphertext),version:reply.data.version??null};
    } finally {
      Date.now=originalClock;Intl.DateTimeFormat=formatter;
    }
  };
}
const ev={story:'SP05-03',browser:name,project,started:new Date().toISOString(),
  method:'actual extension: temporarily set Date.now and default Intl renderer timezone for one DPoP read, no client-time headers',rows:[]};
try {
  await mkdir(profile);
  execFileSync('python',['-B',path.join(root,'tools/daily-policy/build.py'),build,origin],{windowsHide:true});
  const trust=control('start');created=true;
  if(name==='firefox')execFileSync('python',['-B',path.join(root,'tools/sprint04-trial/firefox_trust.py'),profile,binary],{input:trust.caPem,windowsHide:true});
  browser=await open({browser:name,binary,build,pinnedSpki:trust.spki},profile);
  const ui=actions(browser);
  await until(()=>ui.read('!doc.getElementById("unlock")?.disabled && doc.getElementById("device")?.textContent'),'initial device');
  const device=await ui.text('device'),T=2_000_000_000;
  control('daily-provision',{device,mode:'24h'});control('daily-config',{clock:T});
  await browser.evaluate('('+observer+')()');
  const {ownerCode,mfaCode}=control('codes');
  const code=await browser.formPage(origin+'/',async evaluate=>{
    await until(()=>evaluate('document.querySelector("form")?.action'),'login');
    await evaluate('(()=>{const f=document.querySelector("form");for(const [k,v] of Object.entries('+JSON.stringify({device,ownerCode,mfaCode})+'))f.elements[k].value=v;f.requestSubmit();return true})()');
    return until(async()=>{try{return JSON.parse(await evaluate('document.getElementById("portal-result")?.textContent')).connectionCode}catch{return null}},'signed MFA');
  });
  await ui.unlock(random(),code);await ui.enter({title:'clock',site:'https://fixture.invalid',username:random(),password:random()});
  await ui.click('save');await ui.wait('version','v1');
  const id=await ui.text('item-id');
  await ui.click('add');  // Keep the real session; stop unrelated status polling on the saved item.
  for(const [phase,offset,zone,delta,expected,reason] of [
    ['near cutoff, Singapore',86399,'Asia/Singapore',0,200,null],
    ['near cutoff, Honolulu',86399,'Pacific/Honolulu',0,200,null],
    ['client clock 48h behind',86400,'Pacific/Honolulu',-172800000,403,'device proof'],
    ['correct client clock, still Honolulu',86400,'Pacific/Honolulu',0,403,'daily-mfa-expired'],
    ['after deadline, Singapore',86401,'Asia/Singapore',0,403,'new-login-required']]) {
    control('daily-config',{clock:T+offset});
    await browser.evaluate('(()=>{delete window.clockResult;window.clockRead('+JSON.stringify(id)+','+JSON.stringify(zone)+','+delta+').then(row=>window.clockResult=row,e=>window.clockResult={error:String(e)});return true})()');
    const row=await until(()=>browser.evaluate('window.clockResult??null'),'clock result');
    assert(!row.error,JSON.stringify(row));assert.equal(row.status,expected,phase);assert.equal(row.received,Number(expected===200));
    assert.equal(row.zone,zone);assert(Math.abs(row.clockDifferenceMs-delta)<100);
    if(reason==='daily-mfa-expired')assert(['daily-mfa-expired','new-login-required'].includes(row.reason));
    if(reason==='new-login-required')assert.equal(row.reason,reason);
    if(reason==='device proof')assert(!['daily-mfa-expired','new-login-required'].includes(row.reason));
    ev.rows.push({phase,authoritySecondsSinceLogin:offset,...row});
  }
  ev.version=browser.version;ev.device=device;ev.image=trust.topology.backend.image;
  ev.authority=control('daily-evidence').events;
  assert(ev.authority.some(e=>e.result==='daily-mfa-expired' && e.authorityTime===T+86400));
  const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
  ev.inputs={};
  for(const f of ['core/auth/daily-policy/service.py','core/auth/daily-policy/policy.py','tools/daily-policy/clock-browser.mjs'])
    ev.inputs[f]=hash((await readFile(path.join(root,f),'utf8')).replaceAll('\r\n','\n'));
} finally {
  try {if(browser)await browser.close();} finally {
    try {if(created)ev.cleanup=control('end');} finally {
      assert(path.dirname(temp)===os.tmpdir() && path.basename(temp).startsWith('kg-daily-clock-'));
      await rm(temp,{recursive:true,force:true,maxRetries:4,retryDelay:300});
    }
  }
}
ev.finished=new Date().toISOString();await writeFile(out,JSON.stringify(ev,null,2)+'\n',{flag:'wx'});
console.log(name,ev.rows.map(r=>[r.phase,r.status]));
