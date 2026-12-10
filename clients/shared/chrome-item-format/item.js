// Operates in a trusted client with a previously checked deployment and an unlocked CryptoKey.
import {base64, checkedEnvelopeHeader, cryptPacket, hex, sha, wire} from '../first-enrollment-lab/vault.js';

const schema = 'kagishiro-item-v1';
const editable = new Map([
  ['login', ['title', 'username', 'password', 'site', 'notes']],
  ['secure-note', ['title', 'text']],
]);
const fileTypes = new Set(['document', 'identity', 'login', 'secure-note', 'password', 'contact', 'address', 'payment-card']);
const decoder = new TextDecoder('utf-8', {fatal: true});
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const decode = text => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));

function requireValue(condition, message) {
  if (!condition) throw new Error(message);
}

function validReferences(refs) {
  if (!Array.isArray(refs)) return false;
  const slots = new Set();
  for (const ref of refs) {
    if (!object(ref) || Object.keys(ref).sort().join(',') !== 'length,name,sha256,slot' ||
        typeof ref.slot !== 'string' || !/^[0-9a-f]{32}$/.test(ref.slot) || slots.has(ref.slot) ||
        typeof ref.name !== 'string' || !ref.name || !Number.isSafeInteger(ref.length) || ref.length < 0 ||
        typeof ref.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(ref.sha256)) return false;
    slots.add(ref.slot);
  }
  return true;
}

function classify(payload) {
  if (Array.isArray(payload)) {
    requireValue(payload.length === 5 && payload[0] === 'login' && payload.every(v => typeof v === 'string'), 'invalid-legacy');
    const [, title, username, password, site] = payload;
    return {route: 'edit', record: {schema, state: 'active', type: 'login', fields: {title, username, password, site}, custom: {}}};
  }
  requireValue(object(payload) && payload.schema === schema, 'unsupported-schema');
  if (payload.state === 'deleted') {
    requireValue(Object.keys(payload).length === 2, 'invalid-deletion');
    return {route: 'hidden'};
  }
  requireValue(payload.state === 'active' && typeof payload.type === 'string', 'invalid-state');
  if (!fileTypes.has(payload.type)) return {route: 'unsupported'};
  const {fields, custom} = payload;
  const allowed = ['schema', 'state', 'type', 'fields', 'custom', 'attachments'];
  requireValue(Object.keys(payload).every(k => allowed.includes(k)) &&
    object(fields) && Object.hasOwn(fields, 'title') && Object.values(fields).every(v => typeof v === 'string') &&
    object(custom) && Object.entries(custom).every(([k, v]) => k.length > 0 && typeof v === 'string'), 'invalid-fields');
  if (Object.hasOwn(payload, 'attachments') || payload.type === 'document') {
    requireValue(validReferences(payload.attachments) &&
      (payload.type !== 'document' || payload.attachments.length > 0), 'invalid-attachments');
    return {route: 'attachment'};
  }
  if (!editable.has(payload.type)) return {route: 'unsupported'};
  requireValue(Object.keys(fields).every(k => editable.get(payload.type).includes(k)), 'unexpected-field');
  return {route: 'edit', record: payload};
}

function context(session, target) {
  requireValue(typeof target.id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(target.id) &&
    Number.isSafeInteger(target.version) && target.version > 0, 'invalid-target');
  const header = checkedEnvelopeHeader(session.envelope, session.scope);
  return [session.key, decode(session.envelope.kdf.salt), header,
    {purpose: 'record', id: target.id, revision: target.version}];
}

export async function readItem(session, target, row) {
  const args = context(session, target);
  requireValue(row.id === target.id && row.version === target.version, 'row-context');
  const bytes = decode(row.ciphertext);
  requireValue(hex(await sha(bytes)) === row.ciphertextSha256, 'ciphertext-digest');
  const encrypted = JSON.parse(decoder.decode(bytes));
  const plain = await cryptPacket('decrypt', ...args, encrypted);
  try {
    return {id: target.id, version: target.version, ...classify(JSON.parse(decoder.decode(plain)))};
  } finally { plain.fill(0); }
}

// The caller sends only inside submit, after authentication, routing and field checks.
export async function updateFields(session, target, row, changes, submit) {
  const item = await readItem(session, target, row);
  requireValue(item.route === 'edit', 'edit-refused-' + item.route);
  const fields = editable.get(item.record.type);
  requireValue(object(changes) && Object.keys(changes).length > 0 &&
    Object.entries(changes).every(([k, v]) => fields.includes(k) && typeof v === 'string'), 'invalid-changes');
  const next = {id: item.id, version: item.version + 1};
  const args = context(session, next);
  const plain = wire({...item.record, fields: {...item.record.fields, ...changes}});
  let bytes;
  try { bytes = wire(await cryptPacket('encrypt', ...args, plain)); }
  finally { plain.fill(0); }
  const body = {expectedVersion: item.version, operationId: crypto.randomUUID(), ciphertext: base64(bytes)};
  const receipt = await submit(next.id, body);
  requireValue(receipt.id === next.id && receipt.version === next.version && receipt.operationId === body.operationId &&
    receipt.ciphertextSha256 === hex(await sha(bytes)), 'write-receipt');
  return receipt;
}
