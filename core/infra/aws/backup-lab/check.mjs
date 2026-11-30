import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export async function readConfig(file = new URL('./config.json', import.meta.url)) {
  return JSON.parse(await readFile(file, 'utf8'));
}

export function check(config) {
  const required = ['backup-files', 'read-identity', 'local-unlock', 'verify-manifest'];
  const unavailable = new Set(['aws-source', 'kaname', ...config.unavailableDomains]);
  const dependencies = {};

  function visit(id, chain, reached) {
    const node = Object.hasOwn(config.nodes, id) && config.nodes[id];
    const route = [...chain, id];
    if (!node?.domain || !Array.isArray(node.uses)) throw new Error('Missing dependency: ' + route.join(' -> '));
    if (unavailable.has(node.domain)) throw new Error('Unavailable dependency: ' + route.join(' -> '));
    if (chain.includes(id)) throw new Error('Dependency cycle: ' + route.join(' -> '));
    if (reached.has(id)) return;
    reached.add(id);
    for (const next of node.uses) visit(next, route, reached);
  }

  for (const root of new Set([...required, ...config.requiredForRead])) {
    if (!config.requiredForRead.includes(root)) throw new Error('Missing read requirement: ' + root);
    const reached = new Set();
    visit(root, [], reached);
    dependencies[root] = [...reached].sort();
  }

  if (config.aliases.source !== 'origin' || config.aliases.destination !== 'rescue') {
    throw new Error('Expected separate origin and rescue aliases');
  }
  const files = ['vault.json', 'attachment.bin', 'p3.json'];
  if (files.length !== config.snapshotFiles.length || !files.every(file => config.snapshotFiles.includes(file))) {
    throw new Error('Snapshot files differ from the Sprint 01 fixture contract');
  }
  const locators = {};
  for (const id of ['S0', 'S1', 'L']) {
    if (config.snapshots[id] !== id) throw new Error('Unexpected snapshot location: ' + id);
    locators[id] = files.map(file => path.posix.join(config.aliases.destination, id, file));
  }
  return { configuration: config.id, unavailableDomains: [...unavailable], dependencies, locators };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (process.argv.length > 3) throw new Error('Usage: node check.mjs [config.json]');
    console.log(JSON.stringify(check(await readConfig(process.argv[2])), null, 2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
