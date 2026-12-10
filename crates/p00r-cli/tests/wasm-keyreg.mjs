// The golden file of tests/keyreg.rs, made by the web app's own WASM modules on the tab's path
// (pools.js `registerKey`): the p00l key registration item the tab hands the house executor for
// fixed public test words, a fixed registry, nonce and deadline (TEST VECTORS ONLY: never fund
// them). `p00r pool register` must build the same item, byte for byte.
//
//   node crates/p00r-cli/tests/wasm-keyreg.mjs <web/app/pkg dir> > crates/p00r-cli/tests/vectors/keyreg.json
//
// <web/app/pkg dir> holds sdk/ and pool/ as web/app/build.py writes them (the wasm-bindgen "web"
// target), with `TabKey.fromSeedWordsAt` and `PoolSession.registryFields`. Node 18 or later; no
// network.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const dir = process.argv[2];
if (!dir) throw new Error('usage: node wasm-keyreg.mjs <web/app/pkg dir>');
const pins = {};
const load = async (name, mod) => {
  const m = await import(pathToFileURL(path.join(dir, name, `${mod}.js`)).href);
  const bytes = readFileSync(path.join(dir, name, `${mod}_bg.wasm`));
  pins[`pkg/${name}/${mod}_bg.wasm`] = createHash('sha256').update(bytes).digest('hex');
  await m.default({ module_or_path: bytes });
  return m;
};
const sdk = await load('sdk', 'p00r_sdk_wasm');
const pool = await load('pool', 'p00r_pool_wasm');

const chainId = 84532;
// The private testnet's P00lKeyRegistry (config.json `keyRegistry`), as the tab checksums it.
const KR = sdk.checksumAddress('0x1dd49b70773e4e2cfb338832b0e659cc59880ba8');
const REG_INDEX = 1;
const cases = [
  { label: 'abandon-art', fill: 0, nonce: 1n, deadline: 1900000000 },
  { label: 'entropy-07', fill: 7, nonce: 3n, deadline: 1900001800 },
];
const items = [];
for (const c of cases) {
  const words = sdk.checkSeedWords(sdk.seedWords(new Uint8Array(32).fill(c.fill)));
  // pool-worker.js `myShort`: the wallet's registryFields; pools.js `regKey`: index 1 of the words.
  const p = new pool.PoolSession(sdk.seedBytes(words), 0, chainId, '0x801df9e68aba0eae1c4d1ce432961aa209d73096', 0);
  const f = JSON.parse(p.registryFields());
  const key = sdk.TabKey.fromSeedWordsAt(words, REG_INDEX);
  // pools.js `registerKey`, with `cur.nonce + 1n` and `await deadline(1800)` fixed.
  const owner = sdk.checksumAddress(key.address());
  const message = { owner, pk: f.pk, kpk: f.kpk, ekHash: f.ekHash, nonce: String(c.nonce), deadline: String(c.deadline) };
  const sig = key.signTypedData('P00lKey', { domain: { chainId, verifyingContract: KR }, message });
  const item = { v: 1, kind: 'keyreg', message, ek: f.ek, sig };
  items.push({ label: c.label, entropyFill: c.fill, registry: KR, addrHash: f.addrHash, short: f.short, body: JSON.stringify(item) });
}
console.log(JSON.stringify({ format: 'p00r-cli-keyreg/1', note: 'TEST VECTORS ONLY: keys of public test words; never fund them. Made by tests/wasm-keyreg.mjs from the web app WASM modules pinned below, on pools.js registerKey\'s path.', chainId, pins, items }, null, 1));
