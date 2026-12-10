// The golden file of tests/derive.rs, made by the web app's own WASM modules (the tab's path):
// what the tab derives from fixed public test words (TEST VECTORS ONLY: never fund them).
//
//   node crates/p00r-cli/tests/wasm-derive.mjs <web/app/pkg dir> > crates/p00r-cli/tests/vectors/derive.json
//
// <web/app/pkg dir> holds sdk/, zweb/ and pool/ as web/app/build.py writes them (the
// wasm-bindgen "web" target). Node 18 or later; no network.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const dir = process.argv[2];
if (!dir) throw new Error('usage: node wasm-derive.mjs <web/app/pkg dir>');
const pins = {};
const load = async (name, mod) => {
  const m = await import(pathToFileURL(path.join(dir, name, `${mod}.js`)).href);
  const bytes = readFileSync(path.join(dir, name, `${mod}_bg.wasm`));
  pins[`pkg/${name}/${mod}_bg.wasm`] = createHash('sha256').update(bytes).digest('hex');
  await m.default({ module_or_path: bytes });
  return m;
};
const sdk = await load('sdk', 'p00r_sdk_wasm');
const zweb = await load('zweb', 'p00r_zweb');
const pool = await load('pool', 'p00r_pool_wasm');

// By entropy (the tab's seedWords): 32 zero bytes are the BIP-39 test words "abandon" x23 "art".
// The words are not written to the file (the repo's pre-commit hook refuses BIP-39 phrases).
const sets = [
  { label: 'abandon-art', fill: 0 },
  { label: 'entropy-07', fill: 7 },
];
const keys = [];
for (const s of sets) {
  // As app.js: seedWords (new) or checkSeedWords (restore), TabKey.fromSeedWords for the EVM key,
  // ZWallet(seedBytes) in zc-worker.js, PoolSession(seedBytes, 0, ...) in pool-worker.js.
  const words = sdk.checkSeedWords(sdk.seedWords(new Uint8Array(32).fill(s.fill)));
  const key = sdk.TabKey.fromSeedWords(words);
  const z = new zweb.ZWallet(sdk.seedBytes(words));
  const p = new pool.PoolSession(sdk.seedBytes(words), 0, 84532, '0x801df9e68aba0eae1c4d1ce432961aa209d73096', 0);
  keys.push({
    label: s.label,
    entropyFill: s.fill,
    evm: key.address(),
    zec: z.address(),
    ufvk: z.ufvk(),
    uivk: z.uivk(),
    p00l: p.address(),
    p00lShort: p.shortAddress(),
    p00lLink: p.paymentLink(),
  });
}
console.log(JSON.stringify({ format: 'p00r-cli-derive/1', note: 'TEST VECTORS ONLY: keys of public test words; never fund them. Made by tests/wasm-derive.mjs from the web app WASM modules pinned below.', pins, keys }, null, 1));
