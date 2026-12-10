// Spike W1 timing in Node, single thread: `node run-node.cjs <pkg dir> [runs] [raw out file]`.
// <pkg dir> is wasm-bindgen's `--target nodejs` output (see an internal record).
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { spike } = require(path.resolve(process.argv[2], 'p00r_zweb.js'));
const runs = Number(process.argv[3] || 3);
for (let i = 0; i < runs; i++) {
  const r = JSON.parse(spike(crypto.randomBytes(64)));
  if (i === 0 && process.argv[4]) fs.writeFileSync(process.argv[4], r.raw);
  delete r.raw;
  console.log(JSON.stringify({ run: i, ...r }));
}
