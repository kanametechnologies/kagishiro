import {readItem, updateFields} from '/chrome-item-format/item.js';
import {newHkdf, sha, hex} from '/first-enrollment-lab/vault.js';

async function fieldSummary(record) {
  const hashMap = async values => Object.fromEntries(await Promise.all(Object.entries(values).map(async ([key, value]) =>
    [key, hex(await sha(new TextEncoder().encode(value)))])));
  return {type: record.type, fields: await hashMap(record.fields), custom: await hashMap(record.custom)};
}

function reason(error) {
  return error instanceof DOMException ? error.name : error.message;
}

async function exercise() {
  const {key: seed, envelope, scope, positive, negative} = await (await fetch('/vectors')).json();
  const bytes = Uint8Array.from(atob(seed.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
  const session = {key: await newHkdf(bytes), envelope, scope};
  const result = {browser: navigator.userAgent, positives: [], negatives: []};
  let sends = 0;
  async function submit(id, body) {
    sends++;
    const r = await fetch('/item/' + id, {method: 'PUT', body: JSON.stringify(body)});
    if (!r.ok) throw new Error('write refused ' + r.status);
    return r.json();
  }
  for (const {name, target, row, change} of positive) {
    const opened = await readItem(session, target, row);
    const observed = {name, id: opened.id, version: opened.version, route: opened.route};
    if (change) {
      observed.fieldsRead = await fieldSummary(opened.record);
      observed.receipt = await updateFields(session, target, row, change, submit);
      const next = await (await fetch('/item/' + opened.id)).json();
      const reread = await readItem(session, {id: opened.id, version: target.version + 1}, next);
      observed.fieldsReread = await fieldSummary(reread.record);
    } else {
      if (Object.hasOwn(opened, 'record')) throw new Error('unexpected generic-editor record');
      try { await updateFields(session, target, row, {title: 'unexpected'}, submit); }
      catch (error) { observed.refusal = reason(error); }
    }
    result.positives.push(observed);
  }
  for (const {name, target, row, vault} of negative) {
    const other = {...session, envelope: {...envelope, vault}, scope: {...scope, vault}};
    const before = sends;
    const observed = {name, delivered: 0, returnedMutation: 0};
    try { await readItem(other, target, row); observed.delivered++; }
    catch (error) { observed.reason = reason(error); }
    try { await updateFields(other, target, row, {title: 'unexpected'}, submit); observed.returnedMutation++; }
    catch (error) { observed.writeReason = reason(error); }
    observed.sent = sends - before;
    result.negatives.push(observed);
  }
  return result;
}

let result;
try { result = await exercise(); }
catch (error) { result = {error: reason(error)}; }
await fetch('/complete', {method: 'POST', body: JSON.stringify(result)});
