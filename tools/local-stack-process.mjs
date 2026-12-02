import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {fileURLToPath} from 'node:url';

// The control pipe belongs to the test Owner. Browser reads use the stack's public ingress.
export async function withLocalProcess(script, args, run) {
  const child = spawn('python', ['-B', '-u', fileURLToPath(script), ...args], {
    windowsHide: true, stdio: ['pipe', 'pipe', 'inherit'], env: {...process.env, PYTHONUTF8: '1'},
  });
  const lines = createInterface({input: child.stdout, crlfDelay: Infinity});
  let pending;
  let closed = false;
  const exit = once(child, 'close');
  exit.catch(() => {});
  function fail(error) {
    closed = true;
    pending?.reject(error);
  }
  child.once('error', fail);
  child.stdin.on('error', fail);
  child.once('close', () => fail(new Error('Local enrollment service closed')));
  lines.on('line', line => {
    if (!pending) return;
    try {
      const reply = JSON.parse(line);
      if (!reply.ok) throw new Error('Local service refused '+pending.op+': '+reply.error);
      pending.resolve(reply.value);
    } catch (error) { pending.reject(error); }
  });
  async function call(op, fields = {}) {
    if (pending || closed) throw new Error('Control pipe unavailable for '+op);
    let timer;
    try {
      return await new Promise((resolve, reject) => {
        pending = {op, resolve, reject};
        timer = setTimeout(() => { child.kill(); reject(new Error('Timeout during '+op)); }, 30000);
        child.stdin.write(JSON.stringify({...fields, op})+'\n');
      });
    } finally { clearTimeout(timer); pending = undefined; }
  }
  try { return await run(call); }
  finally {
    try {
      if (!closed) await call('stop');
    } finally {
      child.stdin.end();
      const timer = setTimeout(() => child.kill(), 5000);
      try { await exit; } finally { clearTimeout(timer); lines.close(); }
    }
  }
}
