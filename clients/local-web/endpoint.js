export const origin = location.origin;

// The current primary revision and the worker's verified destination revision are separate facts.
export function watchBackup(element, read) {
  let timer, generation = 0, item, current, confirmed, firstSeen, observed, lastReply, activeRequests;
  function draw() {
    if (!item) { element.textContent = ''; return; }
    if (!current) { element.textContent = '備份狀態待查證'; return; }
    const range = confirmed ? '最後確認可還原 v' + confirmed :
      (observed ? '尚無可還原版本' : '可還原版本待查證');
    if (observed && current === confirmed) {
      element.textContent = '已備份 · 可還原 v' + confirmed;
    } else {
      const late = performance.now() - firstSeen >= 5000;
      element.textContent = '已儲存，待備份 · 主庫 v' + current + ' · ' + range +
        (late ? ' · 已超過五秒未確認' : '') + ' · 若主庫遺失，新版本可能無法還原。';
    }
  }
  function stop() {
    generation++; clearInterval(timer); item = null; current = confirmed = null;
    observed = false; activeRequests = 0; lastReply = 0; draw();
  }
  function show(id, revision) {
    if (!id) { stop(); return; }
    const changed = id !== item;
    if (changed) { stop(); item = id; }
    if (revision && (!current || current < revision)) {
      current = revision; firstSeen = performance.now();
    }
    draw();
    if (!changed) return;
    const token = generation;
    let serial = 0;
    async function poll() {
      if (token !== generation) return;
      draw();
      if (activeRequests >= 2) return;
      const request = ++serial;
      activeRequests++;
      try {
        const data = await read(id);
        if (token !== generation || request < lastReply) return;
        if (data?.id !== id || !Number.isSafeInteger(data.sourceVersion) || data.sourceVersion < 1 ||
            typeof data.observed !== 'boolean' ||
            (data.recoverableVersion !== null && (!data.observed || !Number.isSafeInteger(data.recoverableVersion) ||
              data.recoverableVersion < 1 || data.recoverableVersion > data.sourceVersion))) throw Error('invalid status');
        if (current && data.sourceVersion < current) return;
        lastReply = request;
        if (!current || data.sourceVersion > current) {
          current = data.sourceVersion; firstSeen = performance.now();
        }
        observed = data.observed && !(confirmed && (data.recoverableVersion ?? 0) < confirmed);
        if (observed && data.recoverableVersion) confirmed = Math.max(confirmed ?? 0, data.recoverableVersion);
      } catch {
        if (token !== generation || request < lastReply) return;
        lastReply = request; observed = false;
      } finally {
        if (token === generation) { activeRequests--; draw(); }
      }
    }
    timer = setInterval(poll, 1000);
    poll();
  }
  return {show, stop};
}

export function matchesReceipt(op, receipt) {
  return receipt?.id === op.id && receipt.operationId === op.operationId &&
    receipt.version === (op.expectedVersion ?? 0) + 1 && receipt.ciphertextSha256 === op.digest;
}

// Keep only the lookup locator in this tab. The exact retry ciphertext stays in unlocked memory.
function storageKey(vault) { return 'kagishiro-pending:' + vault; }
export function rememberOperation(vault, op) {
  const {id, operationId, expectedVersion, digest} = op;
  sessionStorage.setItem(storageKey(vault), JSON.stringify({id, operationId, expectedVersion, digest}));
}
export function previousOperation(vault) {
  const raw = sessionStorage.getItem(storageKey(vault));
  return raw ? JSON.parse(raw) : null;
}
export function forgetOperation(vault) { sessionStorage.removeItem(storageKey(vault)); }

export function definiteRejection(status, code) {
  return (status === 409 && ['version-conflict','operation-id-reused'].includes(code)) ||
    (status === 503 && code === 'storage-unavailable') ||
    (status === 400 && ['invalid-ciphertext','invalid-operation-id','invalid-expected-version','invalid-write'].includes(code));
}
