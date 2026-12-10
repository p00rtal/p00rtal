// The browser Zcash builder in a worker (roadmap W1, crates/p00r-zweb). Stage: local testing.
//
// Takes the visitor's 64-byte seed, checks the builder's .wasm against the SHA-256 pinned at
// build time, then builds the proving key and builds, proves and signs one Ironwood payment with
// a fill memo, all in this worker, single-threaded. The note it spends is a practice note in a
// one-leaf tree that no chain has (W3, the scanner, brings real notes): the transaction is
// valid in form but our chain would refuse its anchor, so it is never sent. The seed is wiped.
import init, { spike } from './pkg/zweb/p00r_zweb.js';
import { PINS } from './pins.js';

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

onmessage = async (e) => {
  const seed = e.data;
  try {
    const path = 'pkg/zweb/p00r_zweb_bg.wasm';
    const bytes = await (await fetch(path)).arrayBuffer();
    const got = hex(await crypto.subtle.digest('SHA-256', bytes));
    if (got !== PINS[path]) throw new Error(`${path}: SHA-256 ${got} is not the pinned ${PINS[path]}`);
    postMessage({ stage: 'checked', sha256: got });
    await init({ module_or_path: bytes });
    postMessage({ stage: 'proving' });
    const r = JSON.parse(spike(seed));
    postMessage({ stage: 'done', ...r, raw: undefined, rawPrefix: r.raw.slice(0, 16) });
  } catch (err) {
    postMessage({ stage: 'error', error: String(err && err.message ? err.message : err) });
  } finally {
    seed.fill(0);
  }
};
