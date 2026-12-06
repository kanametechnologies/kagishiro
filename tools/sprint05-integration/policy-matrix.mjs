import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {until} from '../../clients/shared/lifecycle/browser.mjs';

const digest = text => createHash('sha256').update(text).digest('hex');
const lit = JSON.stringify;

// Observe only verdicts and counts. Gates hold the existing UI request long
// enough to tighten a mode, without opening a second session or minting a credential.
function observe() {
  if (window.matrixAudit) return true;
  const native = window.fetch.bind(window);
  const audit = window.matrixAudit = {rows:[]};
  window.fetch = async function(url, options) {
    const route = new URL(url, location.href).pathname;
    const body = route.startsWith('/policy/') ? JSON.parse(options?.body || '{}') : {};
    if (audit.gate && (route === '/policy/release' || route === '/policy/cancel') && audit.gate.id === body.id) {
      await new Promise(resolve => {audit.gate[route.split('/').pop()] = resolve;});
    }
    const res = await native(url, options);
    if (route.startsWith('/policy/') || /^\/items\/[A-Za-z0-9_-]+$/.test(route)) {
      const data = await res.clone().json();
      audit.rows.push({route, status:res.status, operation:data.id ?? data.operation ?? body.id ?? null,
        label:options?.headers?.['X-Lab-Run'] ?? null, mode:data.mode ?? null, error:data.error ?? null,
        receivedCiphertexts:Number(Boolean(data.ciphertext)), version:data.version ?? null});
    }
    return res;
  };
  return true;
}

export async function policyStep(c, {browser, actions:ui}, spec) {
  await browser.evaluate('('+observe+')()');
  const getRows = () => browser.evaluate('window.matrixAudit.rows');
  const clearMessage = () => ui.action('get("daily-result").textContent=""');
  const result = value => ui.wait('daily-result',value);
  async function readyClick(button) {
    await until(()=>ui.read('!doc.getElementById('+lit(button)+').disabled'),button+' ready');
    await ui.click(button);
  }
  async function seen() {
    const r = await ui.read('(()=>{const get=id=>doc.getElementById(id), fr=get("daily-receiver").contentDocument;'+
      'return {value:get("daily-visible").value,editorEmpty:get("password").value==="",copy:Number(fr.getElementById("copy").value),'+
      'fill:Number(fr.getElementById("fill").value),copyDigest:fr.getElementById("copy").dataset.sha256||null,fillDigest:fr.getElementById("fill").dataset.sha256||null}})()');
    const {value, ...withoutSecret} = r;
    return {...withoutSecret, revealDigest:value ? digest(value) : null};
  }
  async function begin(kind, target, expected) {
    await clearMessage();
    if (target) await ui.enter({'daily-next':target});
    await ui.click('daily-'+(kind==='switch'?'change':kind));
    await result(expected);
    return (await getRows()).filter(r=>r.route==='/policy/begin').at(-1);
  }
  async function confirm(master) {
    if (master !== undefined) await ui.enter({'daily-password':master});
    await ui.click('daily-confirm');
  }
  switch(c.step) {
    case 'login': {
      if (await ui.read('!doc.getElementById("workspace").hidden')) await ui.click('lock');
      const device = await ui.text('device');
      const code = await browser.formPage(spec.origin+'/', async evaluate => {
        const fields = {device, ownerCode:c.codes.ownerCode, mfaCode:c.codes.mfaCode};
        await until(()=>evaluate('!!document.querySelector("form")'),'interactive local IdP');
        await evaluate('(()=>{const f=document.querySelector("form");for(const [k,v] of Object.entries('+lit(fields)+'))f.elements[k].value=v;'+
          'if(f.elements.intentItem)f.elements.intentItem.value='+lit(c.item)+';f.requestSubmit();return true})()');
        const r = await until(async()=>{try{return JSON.parse(await evaluate('document.getElementById("portal-result")?.textContent'));}catch{return null;}},'verified login');
        assert.equal(r.device,device);assert.equal(r.mfaVerified,true);return r.connectionCode;
      });
      await ui.unlock(spec.master,code);
      return {device, mode:await ui.text('daily-mode'), interactiveMfa:true,
        verifierReady:await ui.read('doc.getElementById("daily-upgrade").hidden')};
    }
    case 'mode': return {mode:await ui.text('daily-mode'), device:await ui.text('device')};
    case 'pull': {
      const start=(await getRows()).length;
      await ui.action('get("primary").textContent=""');
      await readyClick('pull');
      await ui.wait('primary',c.allow?'已從主庫拉取':'拉取失敗');
      await until(()=>ui.read('!doc.getElementById("pull").disabled'),'pull done');
      const row=(await getRows()).slice(start).find(r=>r.route==='/items/'+c.item);
      assert(row,'expected item GET on the selected device');
      assert.equal(row.status,c.allow?200:403);assert.equal(row.receivedCiphertexts,Number(c.allow));
      return row;
    }
    case 'change-start': {
      const previous=await ui.text('daily-mode');
      const row=await begin('switch',c.to,c.to==='per-use'?'檔位已套用':'請重新輸入主密碼');
      if(c.to!=='per-use') {
        await confirm(spec.master); await result('請完成本次 MFA');
        assert.equal(await ui.text('daily-mode'),previous);
      }
      return {previous,operation:row.operation,mode:await ui.text('daily-mode')};
    }
    case 'change-finish': {
      await ui.enter({'daily-owner':c.codes.ownerCode,'daily-factor':c.codes.mfaCode});
      await confirm();await result(c.refuse?'已拒絕':'檔位已套用');
      const row=(await getRows()).filter(r=>r.route==='/policy/commit').at(-1);
      assert.equal(row.status,c.refuse?403:200);
      return {...row,mode:await ui.text('daily-mode')};
    }
    case 'cancel': await ui.click('daily-cancel'); await result('已取消'); return {mode:await ui.text('daily-mode')};
    case 'handoff': {
      const row=await begin(c.kind,null,c.withPassword?'請重新輸入主密碼':'請確認交付');
      const before=await seen(); assert(before.editorEmpty && !before.revealDigest);
      if(c.outcome==='cancel') {await ui.click('daily-cancel');await result('已取消');}
      else if(c.outcome==='tab') {
        await browser.formPage(spec.origin+'/',async()=>{await until(()=>ui.read('doc.hidden'),'separate tab active');});
        await result('已取消');
        await browser.evaluate('(async()=>{const tabs=(globalThis.browser??chrome).tabs;const tab=await tabs.getCurrent();await tabs.update(tab.id,{active:true});return true})()');
        await until(()=>ui.read('!doc.hidden'),'trusted tab active');
      } else if(c.outcome==='origin') {
        await ui.action('get("daily-receiver").src='+lit(spec.origin+'/health'));
        await result('已拒絕');
        assert(await ui.read('!doc.getElementById("daily-receiver").contentDocument?.getElementById("copy")'));
        await ui.action('get("daily-receiver").src="receiver.html"');
        await until(()=>ui.read('!!doc.getElementById("daily-receiver").contentDocument?.getElementById("copy")'),'receiver restored');
      } else {
        await confirm(c.outcome==='wrong-master'?spec.master+'-incorrect':c.withPassword?spec.master:undefined);
        await result(c.outcome==='ok'?'已交付一次':'已拒絕');
      }
      const after=await seen(), delta=c.outcome==='origin'?{copy:0,fill:0}:{copy:after.copy-before.copy,fill:after.fill-before.fill};
      for (const kind of ['copy','fill']) {
        assert.equal(delta[kind],Number(c.outcome==='ok' && c.kind===kind));
        if(delta[kind]) assert.equal(after[kind+'Digest'],c.digest);
      }
      assert.equal(after.revealDigest,c.outcome==='ok' && c.kind==='reveal'?c.digest:null);
      assert(after.editorEmpty);
      return {operation:row.operation,kind:c.kind,outcome:c.outcome,withPassword:c.withPassword,
        before,after,delta,receiverReloaded:c.outcome==='origin'};
    }
    case 'hold-release': {
      const row=await begin('copy',null,'請確認交付');
      const before=await seen();
      await browser.evaluate('(()=>{window.matrixAudit.gate={id:'+lit(row.operation)+'};return true})()');
      await confirm();
      await until(()=>browser.evaluate('!!window.matrixAudit.gate.release'),'pending copy release');
      return {operation:row.operation,before};
    }
    case 'resume-release': {
      await browser.evaluate('(()=>{window.matrixAudit.gate.release();return true})()');
      const row=await until(async()=>(await getRows()).find(r=>r.route==='/policy/release' && r.operation===c.id),'old permission verdict');
      await browser.evaluate('(()=>{window.matrixAudit.gate.cancel?.();delete window.matrixAudit.gate;return true})()');
      assert.equal(row.status,403);
      return {...row,after:await seen()};
    }
    default: throw Error('unknown policy step '+c.step);
  }
}
