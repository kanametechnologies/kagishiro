// Reopen the accepted extension in the same disposable Chrome profile before and after migration.
import assert from 'node:assert/strict';
import {open,until} from '../../clients/shared/lifecycle/browser.mjs';
import {actions} from '../../clients/shared/vault-editor/ui-test.mjs';

let input='';
for await(const part of process.stdin) input+=part;
const spec=JSON.parse(input);
const browser=await open({browser:'chrome',binary:spec.binary,build:spec.build,pinnedSpki:spec.pin},spec.profile);
let result;
try {
  const ui=actions(browser);
  const device=await until(()=>ui.text('device'),'device identity');
  const code=await browser.formPage(spec.origin+'/',async evaluate=>{
    await until(()=>evaluate('document.querySelector("form")?.action'),'Portal form');
    const values={ownerCode:spec.codes.ownerCode,mfaCode:spec.codes.mfaCode,device};
    await evaluate('(()=>{const f=document.querySelector("form");for(const [k,v] of Object.entries('+JSON.stringify(values)+'))f.elements[k].value=v;f.requestSubmit();return true})()');
    const body=await until(async()=>{
      try{return JSON.parse(await evaluate('document.getElementById("portal-result")?.textContent'));}catch{return null;}
    },'Portal response');
    assert.equal(body.mfaVerified,true);
    assert.equal(body.device,device);
    return body.connectionCode;
  });
  await ui.unlock(spec.master,code);
  const read=async expected=>{
    await ui.click('pull');await ui.wait('primary','已從主庫拉取');
    await until(()=>ui.read('!doc.getElementById("pull").disabled'),'finished decrypting');
    assert.equal(await ui.text('version'),'v'+expected);
    const fields=await ui.read('Object.fromEntries(["title","site","username","password"].map(k=>[k,doc.getElementById(k).value]))');
    assert.deepEqual(fields,spec.versions[expected-1]);
    return (await ui.snapshot('v'+expected)).fieldsSha256;
  };
  const prior=spec.start ? await read(spec.start) : null;
  for(let v=spec.start+1;v<=spec.end;v++){
    await ui.enter(spec.versions[v-1]);
    await ui.click('save');await ui.wait('version','v'+v);await ui.wait('primary','主庫已保存');
  }
  const current=spec.start===spec.end ? prior : await read(spec.end);
  result={browser:browser.version,origin:browser.origin,deviceJkt:device,item:await ui.text('item-id'),
    startVersion:spec.start,endVersion:spec.end,priorFieldsSha256:prior,fieldsSha256:current};
} finally {
  const closed=await browser.close();
  assert.equal(closed.exit.code,0);assert(!closed.forcedByRunner);
}
console.log(JSON.stringify(result));
