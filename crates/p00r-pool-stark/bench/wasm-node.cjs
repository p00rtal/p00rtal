// SPDX-License-Identifier: MIT OR Apache-2.0
// Local testing only. Times PQ13's prover and verifier compiled to wasm32 in Node's V8 (the
// engine of Chrome; a stand-in for the browser tab), single thread. Prints one JSON line. Each
// repetition proves another transcript (seed i), so the grinding's luck averages out.
//   node bench/wasm-node.cjs PKG_DIR N
const path = require('path');
const { performance } = require('perf_hooks');
const pkg = require(path.resolve(process.argv[2], 'p00r_pool_stark.js'));
const n = Number(process.argv[3] || 5);
const med = (v) => v.slice().sort((a, b) => a - b)[Math.floor(v.length / 2)];
let proof;
const prove = [];
const verify = [];
const dep = [];
for (let i = 0; i < n; i++) {
  let t = performance.now();
  const p = pkg.prove_transact(i);
  prove.push(performance.now() - t);
  t = performance.now();
  if (!pkg.verify_transact(i, p)) throw new Error('the proof does not verify');
  if (i === 0) proof = p;
  verify.push(performance.now() - t);
  t = performance.now();
  pkg.prove_deposit(i);
  dep.push(performance.now() - t);
}
const bad = Uint8Array.from(proof);
bad[1000] ^= 1;
console.log(JSON.stringify({
  mode: 'wasm-node',
  n,
  prove_transact_ms_median: +med(prove).toFixed(1),
  verify_transact_ms_median: +med(verify).toFixed(1),
  prove_deposit_ms_median: +med(dep).toFixed(1),
  proof_bytes: proof.length,
  mutated_refused: !pkg.verify_transact(0, bad),
  peak_rss_kib: Math.round(process.resourceUsage().maxRSS),
  node: process.version,
}));
