// The visitor's Zcash wallet in a worker (roadmap W2, W3; crates/p00r-zweb `ZWallet`). Stage:
// local testing.
//
// Holds the wallet for the tab's life: the key from the seed, the scan state (notes, nullifiers,
// the Ironwood tree and one witness per note) and nothing else, in this worker's memory only.
// It reads our chain through the light-server bridge on the app's own origin (/zc/, roadmap W2)
// in whole chunks, the same requests for every visitor whose birthday is in the same chunk.
//
// Messages in:  {cmd: 'open', seed: Uint8Array(64), birthday?: number}   (the seed is wiped here)
//               {cmd: 'view', ufvk, birthday?}   the explorer's viewing-key check (X2): a scan
//                                    with a unified full viewing key, which cannot pay; then 'sync'
//               {cmd: 'sync'}        scan to the tip now
//               {cmd: 'rescan', from}   drop the scan and scan again from the chunk holding `from`
//               {cmd: 'watch', seconds}   then rescan the tip's chunk every `seconds`
//               {cmd: 'pay', to, amount, binding}   a payment from one scanned note, sent to the chain
//               {cmd: 'warm'}        build both proving keys now (Ironwood, Lane P), while the
//                                    visitor writes the words down (design §2.3, step 4)
//               {cmd: 'payfill', receivers, recvRoot, leaf, amount, binding, expiry}   W5: pays an
//                                    LP's fill receiver with the fill memo, tracks the output
//               {cmd: 'findfill', candidates: [{tx, height}], receivers, recvRoot, leaf, amount,
//                                    binding}   resume: finds this wallet's payment of a fill
//                                    again (GET /zc/v1/tx/<id>, recover_fill), then rescans
//               {cmd: 'claim', height, root}   W5: the Lane P proof at a final checkpoint
//               {cmd: 'mempool'}     one look at our chain's mempool (GET /zc/v1/mempool, the whole
//                                    mempool, the same request from every tab): the notes to this
//                                    wallet in it, trial-decrypted here, read only (model §1.3)
//               {cmd: 'bench'}       W4: the proving keys and one proof of each kind, timed
// Messages out: {type: 'opened', address, birthday, tip, chunk, ufvk, uivk}   (the viewing keys
//                                    are null in a build whose p00r-zweb has none)
//               {type: 'viewing', address, birthday, tip, chunk}   (or an error: 'no ZView')
//               {type: 'progress', scanned, tip}
//               {type: 'synced', state, scan: {blocks, ms, bytes, chunks, roots}, memory}
//               {type: 'paid', ...}   {type: 'paidfill', ...}   {type: 'claimed', data, tag, ...}
//               {type: 'warmed', key_ms, lanep_key_ms}   {type: 'bench', ...}
//               {type: 'mempool', seen: [{txid, value, change}], txs, ironwood, ms, bytes}, or
//                                    {type: 'mempool', error}: never an 'error' message, so a
//                                    look that fails stops nothing
//               {type: 'error', error, cmd}
import init, { ZWallet, build_key, build_lane_p_key, bench_lane_p, spike } from './pkg/zweb/p00r_zweb.js';
// ZView (X2) by name from the namespace: a build from before it still loads this worker.
import * as zweb from './pkg/zweb/p00r_zweb.js';
import { PINS } from './pins.js';

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
let wasm = null;
let w = null;
let chunk = 1000;
let birthday = 0;
let watching = null;
let queue = Promise.resolve();

async function load() {
  if (wasm) return;
  const path = 'pkg/zweb/p00r_zweb_bg.wasm';
  const bytes = await (await fetch(path)).arrayBuffer();
  const got = hex(await crypto.subtle.digest('SHA-256', bytes));
  if (got !== PINS[path]) throw new Error(`${path}: SHA-256 ${got} is not the pinned ${PINS[path]}`);
  wasm = await init({ module_or_path: bytes });
}

async function zc(path, init) {
  const r = await fetch(`/zc/v1/${path}`, init);
  if (!r.ok) {
    const j = await r.json().catch(() => ({}));
    throw new Error(`/zc/v1/${path}: ${r.status} ${j.error || ''}`.trim());
  }
  return r;
}

const info = async () => (await zc('info')).json();

let rescans = 0;
/** Scans to the tip. On a reorganisation (a block that does not follow the one before it) the
 *  state is dropped and the scan starts again at the birthday's chunk: nothing is kept to rewind
 *  with, and a rescan from the birthday is what a reload does anyway. */
async function sync() {
  try {
    await syncOnce();
  } catch (e) {
    if (!/reorganisation/.test(String(e && e.message))) throw e;
    await rescan(birthday);
  }
}

/** The chunk that holds height `h` on a chain whose tip is `tip` (heights past the tip: the
 *  tip's chunk). */
const chunkOf = (h, tip, size) => Math.floor(Math.max(0, Math.min(h, tip)) / size);

/** Drops the scan and starts again at the chunk that holds `from` (W5a, F30): the requested
 *  height's chunk, not the birthday's. Notes before that chunk are not seen. */
async function rescan(from) {
  const i = await info();
  chunk = i.chunk;
  rescans++;
  const t = await (await zc(`tree/${chunkOf(from, i.tip, chunk)}`)).json();
  w.start(t.height, t.ironwoodTree);
  await syncOnce();
}

async function syncOnce() {
  const t0 = performance.now();
  const i = await info();
  chunk = i.chunk;
  const scan = { blocks: 0, ms: 0, bytes: 0, chunks: 0, roots: 0, actions: 0 };
  if (w.next_height() < 0) {
    const k = Math.floor(birthday / chunk);
    const t = await (await zc(`tree/${k}`)).json();
    w.start(t.height, t.ironwoodTree);
  }
  scan.start = w.next_height();
  // Whole chunks up to the tip's; in the tip's chunk (not full yet), the bridge's fixed tail
  // chunks of `i.tail` blocks from the next height, so a poll downloads at most that many (F26).
  const parts = [];
  for (let k = Math.floor(w.next_height() / chunk); k * chunk <= i.tip; k++) {
    if (i.tail && (k + 1) * chunk - 1 > i.tip) {
      for (let j = Math.floor(w.next_height() / i.tail); j * i.tail <= i.tip; j++) parts.push({ path: `tail/${j}`, k });
    } else parts.push({ path: `blocks/${k}`, k });
  }
  for (const { path, k } of parts) {
    // A body cut short on the way (a Tor stream dropped mid-chunk) fails the chunk's framing as
    // "truncated chunk" before the wallet changes anything, or as a network error (TypeError)
    // while it is read: fetch it again, up to 3 times, past the browser's cache (a cut body
    // must not come back from it).
    let data, s;
    for (let a = 0; ; a++) {
      try {
        data = new Uint8Array(await (await zc(path, a ? { cache: 'no-store' } : undefined)).arrayBuffer());
        s = JSON.parse(w.scan(data));
        break;
      } catch (e) {
        if (a >= 3 || !(e instanceof TypeError || /truncated chunk/.test(String(e && e.message ? e.message : e)))) throw e;
        await new Promise((r) => setTimeout(r, 1000 * (a + 1)));
      }
    }
    scan.blocks += s.blocks;
    scan.ms += s.ms;
    scan.bytes += data.length;
    scan.actions += s.ironwood;
    scan.chunks++;
    if (path.startsWith('tail/')) scan.tails = (scan.tails || 0) + 1;
    // At a chunk's end, the light server's tree state there must give the root we computed.
    if (s.blocks && (s.last + 1) % chunk === 0 && s.last + 1 <= i.tip) {
      const t = await (await zc(`tree/${k + 1}`)).json();
      if (!w.check_root(s.last, t.ironwoodTree)) throw new Error(`the Ironwood root after block ${s.last} is not the light server's: stopped`);
      scan.roots++;
    }
    postMessage({ type: 'progress', scanned: w.next_height() - 1, tip: i.tip });
  }
  scan.wallMs = performance.now() - t0;
  postMessage({ type: 'synced', tip: i.tip, state: JSON.parse(w.state(1)), scan, rescans, memory: wasm.memory.buffer.byteLength, fillMined: w.fill_mined ? w.fill_mined() : -1 });
}

function run(cmd, fn) {
  queue = queue.then(fn).catch((e) => postMessage({ type: 'error', cmd, error: String(e && e.message ? e.message : e) }));
  return queue;
}

onmessage = (e) => {
  const m = e.data;
  if (m.cmd === 'open') {
    run('open', async () => {
      try {
        await load();
        const i = await info();
        chunk = i.chunk;
        w = new ZWallet(m.seed);
        // A fresh seed's birthday is the tip now; a restored one's is what the visitor saved.
        birthday = Number.isInteger(m.birthday) && m.birthday >= 0 ? Math.min(m.birthday, i.tip) : i.tip;
        const vk = typeof w.ufvk === 'function';
        postMessage({ type: 'opened', address: w.address(), birthday, tip: i.tip, chunk, ufvk: vk ? w.ufvk() : null, uivk: vk ? w.uivk() : null });
      } finally {
        m.seed.fill(0);
      }
    });
  } else if (m.cmd === 'view') {
    run('view', async () => {
      await load();
      if (typeof zweb.ZView !== 'function') throw new Error('no ZView in this build');
      const i = await info();
      chunk = i.chunk;
      w = new zweb.ZView(String(m.ufvk));
      birthday = Number.isInteger(m.birthday) && m.birthday >= 0 ? Math.min(m.birthday, i.tip) : 0;
      postMessage({ type: 'viewing', address: w.address(), birthday, tip: i.tip, chunk });
    });
  } else if (m.cmd === 'mempool') {
    // Outside the queue: it changes nothing in the wallet (mempool_seen is read only), so a look
    // need not wait behind a scan of many chunks; a reply comes for every look.
    (async () => {
      if (!w || typeof w.mempool_seen !== 'function') throw new Error('this build\'s wallet does not read the mempool (no mempool_seen)');
      const data = new Uint8Array(await (await zc('mempool', { cache: 'no-store' })).arrayBuffer());
      postMessage({ type: 'mempool', ...JSON.parse(w.mempool_seen(data)), bytes: data.length });
    })().catch((e) => postMessage({ type: 'mempool', error: String(e && e.message ? e.message : e) }));
  } else if (m.cmd === 'sync') {
    run('sync', sync);
  } else if (m.cmd === 'rescan') {
    run('rescan', () => rescan(Number.isInteger(m.from) && m.from >= 0 ? m.from : birthday));
  } else if (m.cmd === 'watch') {
    if (watching) clearInterval(watching);
    watching = setInterval(() => run('sync', sync), Math.max(2, m.seconds) * 1000);
  } else if (m.cmd === 'warm') {
    // Two steps: the Lane P key joins the queue once the Ironwood key is built, behind any scan
    // the watch asked for meanwhile, so a payment that arrives shows without waiting for it (W7).
    run('warm', async () => {
      await load();
      const key_ms = build_key();
      run('warm', async () => postMessage({ type: 'warmed', key_ms, lanep_key_ms: build_lane_p_key() }));
    });
  } else if (m.cmd === 'bench') {
    run('bench', async () => {
      await load();
      const seed = crypto.getRandomValues(new Uint8Array(64));
      const ironwood = JSON.parse(spike(seed));
      seed.fill(0);
      delete ironwood.raw;
      const lanep = JSON.parse(bench_lane_p());
      postMessage({ type: 'bench', ironwood, lanep, isolated: self.crossOriginIsolated === true, sab: typeof SharedArrayBuffer === 'function' });
    });
  } else if (m.cmd === 'payfill') {
    run('payfill', async () => {
      await sync();
      const r = JSON.parse(w.pay_fill(m.receivers, m.recvRoot, m.leaf, m.amount, m.binding, m.expiry));
      const raw = new Uint8Array(r.raw.match(/../g).map((h) => parseInt(h, 16)));
      const s = await fetch('/zc/v1/send', { method: 'POST', headers: { 'content-type': 'application/octet-stream' }, body: raw });
      const sent = await s.json().catch(() => ({ code: -1, message: `HTTP ${s.status}` }));
      postMessage({ type: 'paidfill', ...r, raw: undefined, sent, state: JSON.parse(w.state(1)) });
    });
  } else if (m.cmd === 'findfill') {
    // Resume (a reload after paying a fill): each candidate transaction (one that spent a note
    // of this wallet, app.js payCandidates) is fetched by id and tried with this account's
    // outgoing viewing key, held to the fill's memo, receiver and amount (recover_fill). On a
    // match the scan starts again from the birthday, so the tracked output gets its path; the
    // proof is then made as after a payment from this tab. Nothing is kept beyond the worker.
    run('findfill', async () => {
      if (typeof w.recover_fill !== 'function') throw new Error('this build\'s wallet cannot find a payment again (no recover_fill)');
      await sync();
      let r = { found: false };
      const tried = [];
      for (const c of m.candidates) {
        let raw;
        try {
          raw = new Uint8Array(await (await zc(`tx/${c.tx}`)).arrayBuffer());
        } catch (e) {
          tried.push({ tx: c.tx, error: String(e && e.message ? e.message : e) });
          continue;
        }
        r = JSON.parse(w.recover_fill(raw, c.height, m.receivers, m.recvRoot, m.leaf, m.amount, m.binding));
        tried.push({ tx: c.tx, found: r.found });
        if (r.found) {
          if (r.txidRaw !== c.tx) throw new Error(`the light server sent transaction ${r.txidRaw} for ${c.tx}`);
          r.height = c.height;
          break;
        }
      }
      if (r.found) await rescan(birthday);
      postMessage({ type: 'foundfill', ...r, tried, state: JSON.parse(w.state(1)), fillMined: w.fill_mined ? w.fill_mined() : -1 });
    });
  } else if (m.cmd === 'receivers') {
    // C3: an exit's 256 one-time receivers of this wallet's account, and their root.
    run('receivers', async () => {
      if (typeof w.exit_receivers !== 'function') throw new Error('this wallet makes no exit receivers (a viewing key, or an older build)');
      postMessage({ type: 'receivers', ...JSON.parse(w.exit_receivers()) });
    });
  } else if (m.cmd === 'claim') {
    run('claim', async () => {
      postMessage({ type: 'claimed', ...JSON.parse(w.lane_p_claim(m.height, m.root)) });
    });
  } else if (m.cmd === 'pay') {
    run('pay', async () => {
      await sync();
      const r = JSON.parse(w.pay(m.to, m.amount, m.binding, 40));
      const raw = new Uint8Array(r.raw.match(/../g).map((h) => parseInt(h, 16)));
      const s = await fetch('/zc/v1/send', { method: 'POST', headers: { 'content-type': 'application/octet-stream' }, body: raw });
      const sent = await s.json().catch(() => ({ code: -1, message: `HTTP ${s.status}` }));
      postMessage({ type: 'paid', ...r, raw: undefined, sent, state: JSON.parse(w.state(1)) });
    });
  }
};
