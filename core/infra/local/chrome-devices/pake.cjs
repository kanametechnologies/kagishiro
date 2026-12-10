// The existing SP06 Owner uses the same offline OPAQUE client as Chrome.
const fs = require('node:fs');
const path = require('node:path');
const readline = require('node:readline');
const dir = path.resolve(process.argv[2]);
require(path.join(dir,'wasm_exec.js'));
(async () => {
  const go = new Go();
  const {instance} = await WebAssembly.instantiate(fs.readFileSync(path.join(dir,'pair.wasm')),go.importObject);
  void go.run(instance);
  for await (const line of readline.createInterface({input:process.stdin})) {
    process.stdout.write(globalThis.pairOpaqueStep(line)+'\n');
  }
})().catch(() => { process.exitCode=1; });
