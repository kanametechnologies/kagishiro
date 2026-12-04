// Manual single-story acceptance. The temporary store and credential are local to this process.
import {mkdtemp, realpath, rm} from 'node:fs/promises';
import {createInterface} from 'node:readline/promises';
import os from 'node:os';
import path from 'node:path';
import {contract} from './contract.mjs';

const parent = await realpath(os.tmpdir());
const directory = await mkdtemp(path.join(parent, 'kagishiro-editor-contract-'));
const terminal = createInterface({input:process.stdin, output:process.stdout});
let server;
try {
  server = await contract(directory, Number(process.argv[2] ?? 18743));
  console.log('本地契約端', server.origin);
  console.log('測試會話憑證（30 分鐘，只輸入本次擴充頁）', server.session());
  await terminal.question('按 Enter 結束本次測試並清除暫存密文。');
} finally {
  terminal.close();
  if (server) await server.close();
  const own = await realpath(directory);
  if (path.dirname(own) !== parent || !path.basename(own).startsWith('kagishiro-editor-contract-')) {
    throw Error('Unexpected temporary state directory');
  }
  await rm(own, {recursive:true, force:true});
}
