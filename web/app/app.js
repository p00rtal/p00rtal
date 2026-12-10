// The demo's web app (roadmap C5; an internal record). Stage: local testing; unaudited.
//
// Three views (the round trip: keys and bridge on one page; p00ls; explorer), wholly in this tab: nothing is written to storage, no
// key or seed word leaves the tab, and the page talks only to its own origin (/rpc for the chain,
// /intent for the house executor). Every digest, typed-data document, envelope, calldata, decoded
// log and the seed words come from the SDK's WASM build, checked against its SHA-256 before init.
//
// Query (the headless gate, web/app/run.sh): ?auto=tab|wallet runs the visitor's whole path;
// &report=1 posts each check to /result; &testwallet=anvil announces an anvil dev account as an
// EIP-6963 wallet (dev builds only); &zweb=1 also proves the practice payment. ?auto=pool is the
// p00ls' gate (web/app/run-pool.sh): a deposit, a transfer and a withdrawal of each asset.
// Guided mode (an internal record; the dapp card of v0.3) is the first view: one bridge
// card with one main button, calling the same functions; `#advanced` (or any view address, or any ?auto= mode but "guided") shows the
// full controls. ?auto=guided is its gate (web/app/run-entry.sh guided).
import init, * as sdk from './pkg/sdk/p00r_sdk_wasm.js';
import { PINS } from './pins.js';
import { httpTransport, itemFromEnvelope, settle, outOfFunds, fundsLine, pickQuote } from './transport.js';
import { qrSvg } from './qr.js';
import { payCandidates, resumeDecision, resumeWords, oneAtATime, withRetry, RETRY_DELAYS_S, RETRY_LINE, entryFillState, claimStep, claimedWords, isBadStatus, noOrderLine, KIT_WAIT_S } from './resume.js';
import { FEATURES, soonList, soonMark, soonGuard } from './soon.js';

const q = new URLSearchParams(location.search);
const $ = (id) => document.getElementById(id);
const ZERO = '0x0000000000000000000000000000000000000000';
const DEC = 8; // zZEC's decimals

let cfg;
// The features shown in grey, not pressable (soon.js): config.json's `soon`, else the evidence table's default.
let SOON = [];
let transport;
let dev = null; // the local test's house (dev-house.js), when config.json says transport "dev"
const S = { words: null, signer: null, saved: false, ask: null, exit: null, fill: null, salt: null, usedNonces: [] };
// The Zcash wallet in a worker (zc-worker.js, roadmap W2 and W3), when this build has it and
// config.json names the light-server bridge (cfg.zc).
// The joined entry's record (W5): timings and the front, for the gate's report.
const E = {};
const Z = { worker: null, address: null, birthday: null, state: null, scans: [], seen: new Set(), arrived: [], paid: null, waiters: [], ufvk: null, uivk: null, vkFull: true };
// Guided mode (an internal record, the dapp card of v0.3): which step the visitor is on
// and what each guided step did; the card's direction (dir: shown; pick: the visitor's choice),
// the connect panel, a step running (busy) and the card's last reads (q). The mode itself comes
// from the address (route), never from storage.
const G = { on: false, step: 1, coins: null, out: null, back: false, seen: false, dir: 'out', pick: null, panel: false, panelAt: 0, busy: false, q: null, ptab: 'deposit', pbusy: false, ntab: 'claim', npay: null, mbusy: false };

// The tab's notes for "copy a report of this tab": timings and the last errors, in memory only,
// read only when the visitor clicks the button (tabReport).
const TAB = { t0: Date.now(), notes: new Map(), errors: [] };
const tabNote = (k, v) => TAB.notes.set(k, String(v));

// ------------------------------------------------------------------ small helpers

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const rand32 = () => '0x' + hex(crypto.getRandomValues(new Uint8Array(32)));

/** A .wasm's bytes, refused unless their SHA-256 is the one pinned at build time. */
async function pinned(path, want = PINS[path]) {
  const bytes = await (await fetch(path)).arrayBuffer();
  const got = hex(await crypto.subtle.digest('SHA-256', bytes));
  if (!want || got !== want) throw new Error(`${path}: SHA-256 ${got} is not the pinned ${want || '(none)'}; not loaded`);
  return bytes;
}

function el(tag, text, attrs = {}) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = text;
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
}

function zz(v) {
  const n = BigInt(v);
  const s = (n < 0n ? -n : n).toString().padStart(DEC + 1, '0');
  return `${n < 0n ? '-' : ''}${s.slice(0, -DEC)}.${s.slice(-DEC)}`;
}

function parseZz(text) {
  // ".5" and "5." read as 0.5 and 5: digits on at least one side of the point.
  const m = /^\s*(\d{0,9})(?:[.,](\d{0,8}))?\s*$/.exec(String(text)); // a comma reads as the point
  if (!m || !(m[1] || m[2])) throw new Error(`"${text}" is not an amount: digits, and at most 8 after the point`);
  return BigInt(m[1] || '0') * 10n ** 8n + BigInt((m[2] || '').padEnd(DEC, '0'));
}

const short = (h) => (h && h.length > 14 ? `${h.slice(0, 8)}…${h.slice(-6)}` : String(h));
/** An EVM address grouped by four after 0x, for reading by eye. */
const grouped = (a) => '0x ' + a.slice(2).match(/.{1,4}/g).join(' ');

function setStep(li, state, words) {
  const st = $(li).querySelector('.st');
  st.dataset.s = state;
  st.textContent = words || { done: 'done', now: 'now', wait: 'waiting for the chain', todo: 'not yet', next: 'next step', bad: 'stopped' }[state];
  markPrimary();
}

/** One quiet primary button per screen (BRAND v0.3 §2): the first usable button of the first
 * step marked "now" in the view on screen, else the view's first usable step button. */
function markPrimary() {
  for (const b of document.querySelectorAll('button.primary')) b.classList.remove('primary');
  const usable = (b) => !b.disabled && !b.hidden && b.offsetParent !== null;
  if (G.on) {
    // Guided mode (the dapp card): the card's main button for the step now; while the connect
    // panel is open, its first usable button, the in-tab keys and the seed check before a wallet's.
    const box = G.panel ? $('g-panel') : $('g-act');
    const bs = [...box.querySelectorAll('button')].filter((x) => x.id !== 'g-panel-x');
    const b = [...bs.filter((x) => !x.dataset.wallet), ...bs.filter((x) => x.dataset.wallet)].find(usable);
    if (b) b.classList.add('primary');
    // The p00ls card's button only when the bridge card has no main button (still one a screen).
    else if (!G.panel && usable($('g-pgo'))) $('g-pgo').classList.add('primary');
    return;
  }
  const view = [...document.querySelectorAll('main > section')].filter((s) => !s.hidden);
  const steps = view.flatMap((s) => [...s.querySelectorAll('ol.steps > li')]);
  const now = steps.filter((li) => li.querySelector(':scope > .st[data-s=now]'));
  const b = [...now, ...steps].map((li) => [...li.querySelectorAll('button')].find(usable)).find(Boolean);
  if (b) b.classList.add('primary');
}

function say(id, text, cls) {
  const e = $(id);
  e.textContent = text;
  e.hidden = !text;
  if (cls) e.className = cls;
}

// ------------------------------------------------------------------ progress you can see (W6b)

// How long each wait usually takes, in seconds: [median, longest measured], from the gate logs
// (run-entry.sh's timing JSON over 6 runs, run-pool.sh's 12 fold waits and 8 proofs, run-swap.sh's
// 6 swaps; the W6b row of the roadmap). A guide, never a promise: past the median the page says so.
// anchor: from the block to a final checkpoint at our chain's 25 s blocks, run-speedrun.sh's 9
// runs with the cuts (W7; the other waits are CPU-bound and were measured under load there).
// W7b, from run-speedrun.sh's 6 quiet runs (load under 6 at the start, both timings): pay (the
// payment built, sent and mined) 42 / 49, early (the offer to an early front after 3 blocks)
// 53 / 54, fold at a 3 s look 4 / 6, prove (a warm transfer or withdrawal) 3 / 7, swap 14 / 16;
// one swap that waited 137 s for the fold keeper's credit (a third tour in 10 minutes) is left out.
// early0 (DECISIONS 2026-12-09): the offer to a front at 0 confirmations, from run-waits.sh after's
// 5 CLI runs (6.0 s each: the CLI's 2 s look, a 2 s Base block, the fronter's 1 s watch).
const USUAL = { pay: [42, 49], early: [53, 54], early0: [6, 6], anchor: [164, 170], lanep: [18, 28], claim: [3, 5], front: [4, 8], fold: [4, 6], prove: [3, 7], firstprove: [19, 27], swap: [14, 16] };
// W7b, and DECISIONS 2026-12-09: early fronting is on when config.json names `earlyConfs`, a
// number of confirmations of the visitor's payment on the house fronter's node; 0 (only on our
// house-mined Zcash test chain with Base Sepolia or a local anvil: the worker refuses it anywhere
// else) means as soon as the payment is in that node's mempool. No `earlyConfs`: no early front.
const earlyOn = () => typeof cfg.earlyConfs === 'number' && cfg.earlyConfs >= 0;
const earlyN = () => (earlyOn() ? cfg.earlyConfs : null);
/** When the house fronts, in words: "as soon as our chain has your payment" at 0, "after N
 *  confirmations of your payment" above. */
const earlyWhen = () => (earlyN() === 0 ? 'as soon as our chain has your payment' : `after ${earlyN()} confirmations of your payment`);
/** The tracker's stage between "paid" and "received" for an early front. */
const earlyStage = () => (earlyN() === 0 ? 'seen' : `${earlyN()} blocks`);
// What each strip's stages are called, in plain words.
const STAGES = { exit: ['locked on Base', 'paid on the Zcash side', 'received'], entry: ['reserved', 'paid', 'proven', 'received'] };
const clocks = new Map();
const clock2 = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}`;

/** Moves the coin of strip `id` to stage `at` (0: not started yet). Called only where the page's
 * real state changes; the hop itself is CSS. `wait`: true, or a USUAL key for a time-left line,
 * while the next stage is awaited (the portal breathes); `words`: the line under the coin, else
 * the strip's stages, each with a mark; `result`: words after the stages; `done`: sparkles
 * twinkle once; `swap`, `cross`: the swap's second coin, and both coins crossing; `into`: the
 * step the strip is shown in; `right`: the label at its right end. */
function trip(id, at, { wait = null, words = null, result = '', done = false, swap = false, cross = false, into = null, right = null } = {}) {
  const box = $(id);
  // A strip shown in a guided card stays in it (the advanced step it would move to is hidden).
  if (into && box.parentElement !== $(into) && !(G.on && box.closest('#v-guided'))) $(into).append(box);
  if (right !== null) box.querySelector('.trip-end.r').textContent = right ? ` ${right}` : '';
  box.hidden = false;
  box.dataset.at = String(at);
  box.toggleAttribute('data-wait', !!wait);
  box.toggleAttribute('data-swap', swap);
  box.toggleAttribute('data-cross', cross);
  if (box.hasAttribute('data-done')) {
    box.removeAttribute('data-done');
    void box.offsetWidth; // so a second twinkle starts from its first frame
  }
  box.toggleAttribute('data-done', done);
  const stages = STAGES[box.dataset.k];
  box.querySelector('.trip-words').textContent = words
    || stages.map((s, i) => `${i < at ? '[x]' : i === at && wait ? '[>]' : '[ ]'} ${s}`).join('   ') + (result ? `: ${result}` : '');
  // A mark stays on the line of its words on a narrow screen.
  box.querySelector('.trip-words').textContent = box.querySelector('.trip-words').textContent.replace(/\] /g, '] ');
  clock(box, typeof wait === 'string' || (wait && typeof wait === 'object') ? wait : null);
  if (G.on) drawTrack();
}

/** The time-left line: "about N s left" from the median, then calmly "slower than usual". */
function clock(box, key) {
  clearInterval(clocks.get(box.id));
  clocks.delete(box.id);
  const line = box.querySelector('.trip-time');
  line.textContent = '';
  if (!key) return;
  const t0 = Date.now();
  if (typeof key === 'object') {
    // A wait said in words (the test network's final checkpoint), with the time so far.
    const tick = () => {
      if (!document.hidden) line.textContent = `${key.line} · ${clock2((Date.now() - t0) / 1000)} so far`;
    };
    tick();
    clocks.set(box.id, setInterval(tick, 1000));
    return;
  }
  const [usual, longest] = USUAL[key];
  const tick = () => {
    if (document.hidden) return;
    const s = (Date.now() - t0) / 1000;
    line.textContent = s < usual ? `about ${Math.max(5, Math.ceil((usual - s) / 5) * 5)} s left`
      : `${s < longest ? 'a little slower than usual' : 'taking longer than usual'} · ${clock2(s)} so far`;
  };
  tick();
  clocks.set(box.id, setInterval(tick, 1000));
}

/** A strip whose step stopped: still, its clock off, the reason below it. */
trip.halt = (id) => {
  const box = $(id);
  if (!box || !box.hasAttribute('data-wait')) return;
  clock(box, null);
  box.removeAttribute('data-wait');
  if (!box.hasAttribute('data-done')) box.querySelector('.trip-time').textContent = 'stopped: the reason is below';
  if (G.on) drawTrack();
};

// ------------------------------------------------------------------ chain

let rpcId = 0;
// A request to /rpc that failed on the way (no answer: the connection dropped, a timeout; or a
// gateway's 502, 503, 504, a 429) is sent again after 1, 2, 4, 8, then every 15 s, for up to
// RPC_PATIENCE_MS, one short note per outage (the CLI's transport.rs Patient). 2026-12-09: one
// dropped connection ("/rpc: io: Peer disconnected") ended a bridge back that waited for its
// checkpoint. An answer (a JSON-RPC error, a 4xx) is never sent again here.
const RPC_WAITS_S = [1, 2, 4, 8, 15];
const RPC_PATIENCE_MS = 5 * 60000;
let rpcOutage = false;
async function rpcFetch(init) {
  const t0 = Date.now();
  for (let i = 0; ; i++) {
    let r = null;
    let why;
    try {
      r = await fetch('/rpc', init);
      if (![429, 502, 503, 504].includes(r.status)) {
        rpcOutage = false;
        return r;
      }
      why = `HTTP ${r.status}`;
    } catch (e) {
      why = String((e && e.message) || e);
    }
    const wait = RPC_WAITS_S[Math.min(i, RPC_WAITS_S.length - 1)] * 1000;
    if (Date.now() - t0 + wait > RPC_PATIENCE_MS) {
      if (r) return r;
      throw new Error(`/rpc: ${why}; tried again for ${Math.round((Date.now() - t0) / 1000)} s`);
    }
    if (!rpcOutage) {
      rpcOutage = true;
      const run = $('run');
      if (run && run.className !== 'err') say('run', `the site did not answer (/rpc: ${why}): trying again for up to ${RPC_PATIENCE_MS / 60000} min`, 'out');
    }
    await new Promise((res) => setTimeout(res, wait));
  }
}
async function rpc(method, params = []) {
  const r = await rpcFetch({ method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method, params }) });
  const j = await r.json().catch(() => null);
  // A JSON-RPC error ({error: {code, message}}), an older /rpc's {error: "text"}, or no JSON at all.
  const why = !j ? `HTTP ${r.status}, not JSON` : j.error ? (typeof j.error === 'string' ? j.error : j.error.message || JSON.stringify(j.error)) : !r.ok ? `HTTP ${r.status}` : null;
  if (why) throw Object.assign(new Error(`${method}: ${why}`), { status: r.status });
  return j.result;
}

// ------------------------------------------------------------------ logs, in chunks

// eth_getLogs in fixed ranges of `logChunk` blocks: the Base test network's public RPC
// (sepolia.base.org) refuses a range over 200 blocks with HTTP 413 (measured through Tor on
// 2026-11-25, an internal record: 200 and 201 pass), so its deploys
// say 200 (pool.logChunk; the workers' LOG_CHUNK); 2,000 elsewhere (a local anvil: one range).
// Each (address, topics) is read once from its start and kept in this tab with the last block
// read, so a later read asks only for the blocks since (one request a poll while under logChunk
// blocks: 400 s on a 2 s chain); the last REORG blocks are read again each time.
const LOG_PAR = 3; // ranges in flight at once
const REORG = 12;
const logChunk = () => Math.max(1, Number(cfg.logChunk || (cfg.pool && cfg.pool.logChunk) || (cfg.chainId === 84532 ? 200 : 2000)));
const logCache = new Map();
const pause = (ms) => new Promise((r) => setTimeout(r, ms));

async function getLogsRetry(filter, from, to) {
  for (let i = 0; ; i++) {
    try {
      return await rpc('eth_getLogs', [{ ...filter, fromBlock: `0x${from.toString(16)}`, toBlock: `0x${to.toString(16)}` }]);
    } catch (e) {
      // Again only when the network, the chain or /rpc's upstream failed (0.5, 1, 2, 4 s apart).
      if (i >= 4 || !(e.status === undefined || e.status === 429 || e.status >= 500)) throw e;
      await pause(500 * 2 ** i);
    }
  }
}

/** The logs of blocks [from, to], LOG_PAR ranges at a time; `got(logs, end)` after each batch,
 *  in block order, so a failure keeps what was read. */
async function scanLogs(filter, from, to, got) {
  const n = logChunk();
  for (let b = from; b <= to; ) {
    const ranges = [];
    for (let k = 0; k < LOG_PAR && b <= to; k++, b += n) ranges.push([b, Math.min(b + n - 1, to)]);
    const parts = await Promise.all(ranges.map(([s, e]) => getLogsRetry(filter, s, e)));
    got(parts.flat(), ranges[ranges.length - 1][1]);
  }
}

/** eth_getLogs of `filter` ({address, topics?}) from block `from` to the head, through the
 *  tab's cache. Reads for one filter run one at a time. */
function getLogsChunked(filter, from = cfg.fromBlock || 0) {
  const key = JSON.stringify([String(filter.address).toLowerCase(), filter.topics || null]);
  let c = logCache.get(key);
  if (!c) logCache.set(key, (c = { lo: null, hi: null, logs: [], q: Promise.resolve() }));
  const run = c.q.then(async () => {
    const head = parseInt(await rpc('eth_blockNumber'), 16);
    if (c.lo === null) [c.lo, c.hi] = [from, from - 1];
    if (from < c.lo) {
      const older = [];
      await scanLogs(filter, from, c.lo - 1, (l) => older.push(...l));
      c.logs = [...older, ...c.logs];
      c.lo = from;
    }
    const again = Math.max(c.lo, Math.min(c.hi, head) - REORG + 1);
    if (again <= c.hi) {
      c.logs = c.logs.filter((l) => Number(l.blockNumber) < again);
      c.hi = again - 1;
    }
    await scanLogs(filter, c.hi + 1, head, (l, end) => {
      c.logs.push(...l);
      c.hi = end;
    });
    return c.logs.filter((l) => Number(l.blockNumber) >= from);
  });
  c.q = run.catch(() => {});
  return run;
}
const ethCall = (to, data) => rpc('eth_call', [{ to, data }, 'latest']);
const read = async (to, name, args = {}) => ethCall(to, sdk.calldata(name, args));
// An escrow getter the SDK's binding does not name, called by its 4-byte selector.
const asciiHex = (s) => '0x' + [...new TextEncoder().encode(s)].map((b) => b.toString(16).padStart(2, '0')).join('');
const selector = (sig) => sdk.keccak256(asciiHex(sig)).slice(0, 10);
const uintArg = (v) => BigInt(v).toString(16).padStart(64, '0');
const small = async (to, name, bits, args) => sdk.decodeSmall(await read(to, name, args), bits);
const word = async (to, name, args) => BigInt(sdk.decodeWord(await read(to, name, args)));
const now = async () => Number((await rpc('eth_getBlockByNumber', ['latest', false])).timestamp);
const gasPrice = async () => String(2n * BigInt((await rpc('eth_getBlockByNumber', ['latest', false])).baseFeePerGas));

async function receipt(hash) {
  for (let i = 0; i < 300; i++) {
    const rc = await rpc('eth_getTransactionReceipt', [hash]);
    if (rc) return rc;
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`transaction ${hash} not mined in 60 s`);
}

/** The SDK's reading of a receipt's (or a log list's) escrow and token logs. */
function decode(logs) {
  const mine = [cfg.escrow, cfg.zzec].map((a) => a.toLowerCase());
  return logs.filter((l) => mine.includes(l.address.toLowerCase())).map((l) => {
    const e = sdk.decodeLog(l.topics, l.data);
    return e && { ...e, block: Number(l.blockNumber), li: Number(l.logIndex), tx: l.transactionHash };
  }).filter(Boolean);
}

/** The escrow's events, in chain order: the SDK's and the fee events it does not decode
 *  (extraLog), for the explorer's stats and lookups; from block `from` (default the deploy's). */
async function escrowEvents(from) {
  const logs = await getLogsChunked({ address: cfg.escrow }, from);
  return [...decode(logs), ...logs.map(extraLog).filter(Boolean)].sort((a, b) => a.block - b.block || a.li - b.li);
}

async function freeNonce(owner) {
  for (let w = 0; w < 4; w++) {
    const n = sdk.pickNonce(String(w), sdk.decodeWord(await read(cfg.escrow, 'nonceBitmap', { owner, word: String(w) })), S.usedNonces);
    if (n !== undefined) {
      S.usedNonces.push(n);
      return n;
    }
  }
  throw new Error('no free intent nonce in the first 1,024');
}

function intentFields(quote, nonce, deadline) {
  return { maxFee: quote.maxFee, executor: cfg.house.executor, nonce, deadline: String(deadline), openAfter: '0', integrator: ZERO, integratorBps: 0, ethZatRung: quote.rung };
}

/** Sends one signed item to the executor and waits for its transaction; returns the receipt. */
async function viaExecutor(item, out) {
  // The send retries a 503 itself (transport.js); a refusal that comes later, while the item is
  // queued (the executor could not read the chain: chain_unavailable), sends the same signed item
  // again on the same backoff (resume.js withRetry). Any other refusal stops here.
  const s = await withRetry(async () => {
    const id = await transport.send(item);
    out(`${item.kind}: sent to ${transport.name} (id ${id})`);
    let note = '';
    return settle(transport, id, (st) => {
      note = st.note || note;
      out(`${item.kind}: ${st.state}${st.tx ? ' ' + st.tx : ''}${st.note ? ` (${st.note})` : ''}`);
      if (outOfFunds(st.note)) out(`${fundsLine(item.kind)}; this tab keeps waiting in case it is topped up`);
    }).catch((e) => {
      // The executor's own key lacks the ETH (its note or its refusal says OutOfFunds): said so,
      // not "still queued after 120 s" (the live 2026-12-08 bridge back).
      if (outOfFunds(note) || outOfFunds(e.message)) throw new Error(`${fundsLine(item.kind)} (the executor's note: ${note || e.message})`);
      throw new Error(`${e.message}${note ? `; the executor's note: ${note}` : ''}`);
    });
  }, { onRetry: (n, sec) => sayRetry(n, sec, out) });
  clearRetry();
  return receipt(s.tx);
}

/** The line a visitor reads while the same signed item waits to be sent again (BUG 4 of the
 *  founder's test of 2026-12-08: chain_unavailable was a hard stop). */
function sayRetry(n, sec, out = () => {}) {
  const line = `${RETRY_LINE} in ${sec} s (try ${n + 1} of ${RETRY_DELAYS_S.length + 1})`;
  out(line);
  const run = $('run');
  if (run && run.className !== 'err') say('run', line, 'out');
}
/** The retry line goes once the item went through (a stop replaces it anyway). */
function clearRetry() {
  const run = $('run');
  if (run && run.textContent.startsWith(RETRY_LINE)) say('run', '');
}

// ------------------------------------------------------------------ results (the gate)

const results = [];
async function report(r) {
  results.push(r);
  if (q.get('report') === '1') await fetch('/result', { method: 'POST', body: JSON.stringify(r) }).catch(() => {});
}
const check = (section, what, ok, how) => report({ section, check: what, ok: !!ok, how: String(how) }).then(() => !!ok);

// ------------------------------------------------------------------ views

// Three views (BRAND v0.3 §3): the round trip (the keys and the bridge on one page), the pools and
// the explorer. The old #keys and #bridge still work: both open the round trip, #bridge at the bridge.
const VIEWS = { trip: ['keys', 'bridge'], pools: ['pools'], names: ['names'], chains: ['chains'], explorer: ['explorer'] };
const ALIAS = { keys: 'trip', bridge: 'trip' };
/** The view named in the address: the fragment up to a `?` (`#explorer?q=…` keeps a lookup). */
const viewOf = () => location.hash.slice(1).split('?')[0];
/** Guided or advanced, from the address only (v0.2 §3): a gate's ?auto= mode other than "guided",
 * `#advanced` or one of v0.1's view addresses means advanced; anything else is guided. */
function guidedMode() {
  const a = q.get('auto');
  if (a && a !== 'guided' && !((a === 'pool' || a === 'swap') && q.get('view') === 'guided')) return false;
  const h = viewOf();
  return !(h in VIEWS || h in ALIAS || h === 'advanced');
}

/** The advanced view route() last showed with its keys open (null: guided, or none yet). */
let shownView = null;
function route() {
  G.on = guidedMode();
  $('v-guided').hidden = !G.on;
  $('g-head').hidden = !G.on;
  document.body.classList.toggle('g', G.on);
  $('nav-views').hidden = G.on;
  $('b-mode').textContent = G.on ? 'advanced' : 'guided';
  $('b-mode').setAttribute('aria-checked', String(!G.on));
  $('b-mode').setAttribute('aria-label', G.on ? 'advanced: every control' : 'guided: the bridge card');
  slots(G.on);
  if (G.on) {
    shownView = null;
    for (const sections of Object.values(VIEWS)) for (const s of sections) $(`v-${s}`).hidden = true;
    guide();
    return;
  }
  const h = viewOf();
  const v = VIEWS[h] ? h : ALIAS[h] || 'trip';
  for (const [view, sections] of Object.entries(VIEWS)) for (const s of sections) $(`v-${s}`).hidden = view !== v;
  for (const a of document.querySelectorAll('nav a')) {
    if (a.dataset.v === v) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  $('main').classList.toggle('wide', v === 'explorer');
  if (v === 'explorer') refreshExplorer().then(lookFromAddress).catch(fail);
  if (v === 'trip' && h !== 'keys' && S.signer) refreshMine().catch(fail);
  if (v === 'pools' && cfg.pool && S.saved && S.signer) busy = poolsOpen().then(() => pools.render()).catch(fail);
  // The visitor's names are read once as the names view opens (not again on a route() that
  // stays in it); "read my names" reads them again. names.js runs one read at a time.
  if (v === 'names' && shownView !== 'names' && namesReady()) busy = namesOpen().then((n) => n.buttons.bMine()).catch(fail);
  shownView = v === 'names' && !namesReady() ? null : v;
  if (v === 'chains' && mcReady()) busy = mcOpen().catch(fail);
  // W7b: a bridge back still on its way follows the visitor into the pools view, so its stage
  // stays in sight while the pools and the swap desk are used; it goes back to step 7 after.
  const strip = $('trip-entry');
  const away = strip.parentElement.id === 'pools-bridge';
  if (v === 'pools' && !strip.hidden && !strip.hasAttribute('data-done') && !away) {
    $('pools-bridge').append(strip);
    $('pools-bridge').hidden = false;
  } else if (away && v !== 'pools') {
    $('s-entry').insertBefore(strip, $('entry-out'));
    $('pools-bridge').hidden = true;
  }
  if (h === 'bridge') $('v-bridge').scrollIntoView();
  markPrimary();
}

/** Day or night: follows the system until the visitor picks one here. The choice lives in this
 * tab's memory, like everything else on the page (BRAND v0.3 §1). */
function themeLabel() {
  const root = document.documentElement;
  const dark = root.dataset.theme ? root.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  $('b-theme').textContent = dark ? 'day' : 'night';
  $('b-theme').setAttribute('aria-label', dark ? 'switch to the day page' : 'switch to the night page');
  return dark;
}

// Handlers keep their promise, so the gate can wait for what a click started.
let busy = Promise.resolve();
function on(id, fn) {
  $(id).addEventListener('click', () => {
    busy = (async () => {
      // A new action starts clean: an earlier "Stopped: …" must not sit under a later success.
      if ($('run').className === 'err') say('run', '', 'out');
      say('g-prun', '');
      say('g-nrun', '');
      say('g-mrun', '');
      // A stop in the guided p00ls or names card is said in that card, under its button, in the same words.
      const where = G.on && $(id).closest('#g-pcard') ? 'g-prun' : G.on && $(id).closest('#g-ncard') ? 'g-nrun' : G.on && $(id).closest('#g-mcard') ? 'g-mrun' : 'run';
      try {
        await fn();
      } catch (e) {
        await fail(e, where);
      }
      if (G.on) guide();
      markPrimary();
    })();
  });
}

// TEST ONLY: the pool gate's guided run (autoPoolGuided) counts the stops it causes on purpose here,
// so that one is shown as a visitor would see it but not reported as the gate's own stop.
let expectedStops = 0;
async function fail(e, line = 'run') {
  const msg = String((e && e.message) || e);
  TAB.errors.push({ s: (Date.now() - TAB.t0) / 1000, msg });
  if (TAB.errors.length > 6) TAB.errors.shift();
  for (const b of document.querySelectorAll('.trip[data-wait]')) trip.halt(b.id);
  say(line, `Stopped: ${msg}`, 'err');
  if (expectedStops > 0) {
    expectedStops -= 1;
    return;
  }
  // The first frames of the stack, for the gates' logs (file names and lines only).
  const where = String((e && e.stack) || '').split('\n').slice(0, 6).map((l) => l.replace(/^.*\/(app|pkg|zweb|pool)\//, '$1/')).join(' | ');
  await report({ error: msg, where });
}

// ------------------------------------------------------------------ keys

function setWords(words, how, birthday) {
  S.words = words.split(' ');
  const ol = $('words');
  ol.replaceChildren(...S.words.map((w) => el('li', w)));
  $('birthday').textContent = zcOn()
    ? 'birthday height: reading our chain\'s height through the light-server bridge…'
    : 'birthday height: not known here. This build has no wallet for our Zcash test chain; with one, it is our chain\'s height now, read through the light-server bridge, and saved with the words.';
  if (zcOn()) zcOpen(birthday);
  else vkNone('Your viewing key comes with the wallet for our Zcash test chain, which this build leaves out.');
  setStep('k-words', 'done', how);
  $('b-make').disabled = true;
  $('b-make').classList.remove('primary');
  $('b-restore-open').disabled = true;
  $('b-tabkey').disabled = false;
  $('why-tabkey').hidden = true;
  $('tour').open = false;
  if (!S.signer) setStep('k-evm', 'now');
  if (how === 'restored') {
    // Typing all 24 back is more than the check asks.
    S.saved = true;
    setStep('k-save', 'done');
    $('save-done').hidden = false;
  } else {
    setStep('k-save', 'now');
    $('save-show').hidden = false;
  }
  renderTargets();
  unlock();
  holdsDraw();
}

// ------------------------------------------------------------------ the viewing key (roadmap X2)

// DECISIONS 2026-12-06 ("the viewing key handed to testers at key creation"): step 3 shows the
// shielded side's unified full viewing key by default (a correct balance needs the spends, which
// the incoming key can't see), with the incoming key as "show only what I received"; a copy
// button, a QR drawn in this tab (qr.js) and a text file. The key is never sent anywhere.

function vkNone(why) {
  $('vk-box').hidden = true;
  $('vk-none').hidden = false;
  $('vk-none').textContent = why;
}

/** From the wallet worker's 'opened': the keys, when this build's wallet makes them. */
function showViewingKey(m) {
  Z.ufvk = m.ufvk || null;
  Z.uivk = m.uivk || null;
  Z.vkFull = true;
  if (!Z.ufvk) return vkNone('This build\'s wallet makes no viewing key yet: it comes with the rebuilt browser wallet.');
  $('vk-none').hidden = true;
  $('vk-box').hidden = false;
  vkRender();
  $('b-vk-show').hidden = false;
}

const vkNow = () => (Z.vkFull ? Z.ufvk : Z.uivk);

function vkRender() {
  const k = vkNow();
  $('vk-text').textContent = k;
  $('vk-kind').textContent = Z.vkFull
    ? 'full viewing key: what this wallet received, its change and its spends, so the balance is right'
    : 'incoming viewing key: only what this wallet received; no change, no spends, so no balance';
  $('b-vk-kind').textContent = Z.vkFull ? 'show only what I received' : 'show the full viewing key';
  $('b-vk-kind').hidden = !Z.uivk;
  $('vk-qr').replaceChildren(qrSvg(k));
  $('vk-out').textContent = '';
}

/** Step 4's "show my viewing key": the same box as step 3's, moved under the shielded address, so a
 *  restored or already-saved wallet can still copy it for the explorer. */
function vkShow() {
  if (!Z.ufvk) return;
  $('vk-here').append($('vk-box'));
  $('vk-box').hidden = false;
  vkRender();
  $('b-vk-show').hidden = true;
}

async function vkCopy() {
  await navigator.clipboard.writeText(vkNow());
  $('vk-out').textContent = 'copied';
}

function vkSave() {
  const full = Z.vkFull;
  const text = [
    `p00rtal: your ${full ? 'full' : 'incoming'} viewing key for our Zcash test chain (private testnet; test ZEC has no value)`,
    '',
    vkNow(),
    '',
    `address: ${Z.address}`,
    `birthday height: ${Z.birthday}`,
    '',
    full ? 'It shows this wallet\'s incoming and outgoing shielded activity, but cannot spend.'
      : 'It shows what this wallet received, but not its change or its spends, and cannot spend.',
    'Whoever holds it sees that history, forever. Only your 24 words can spend.',
    'Check it in the p00rtal explorer: paste it into the lookup (the birthday height after a space scans from there).',
    '',
  ].join('\n');
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
  const a = el('a', null, { href: url, download: `p00rtal-${full ? 'full' : 'incoming'}-viewing-key.txt` });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  $('vk-out').textContent = 'saved to your downloads';
}

function makeWords() {
  const entropy = crypto.getRandomValues(new Uint8Array(32));
  // The EVM head now: a key from these new words has no event before it, so "your activity"
  // reads the escrow's logs from here (null if unread: from the deploy, as for restored words).
  S.bornAt = BigInt(cfg.escrow) === 0n ? Promise.resolve(null) : rpc('eth_blockNumber').then((h) => parseInt(h, 16), () => null);
  setWords(sdk.seedWords(entropy), 'made in this tab'); // zeroes `entropy`
}

function restoreWords() {
  const typed = $('i-restore').value.trim().toLowerCase().split(/\s+/).join(' ');
  try {
    const words = sdk.checkSeedWords(typed);
    const b = $('i-birthday').value.trim();
    if (b && !/^\d{1,9}$/.test(b)) throw new Error('the birthday is a block height: digits only');
    $('i-restore').value = '';
    $('i-birthday').value = '';
    say('restore-out', '');
    $('restore').hidden = true;
    setWords(words, 'restored', b ? Number(b) : 0);
  } catch (e) {
    say('restore-out', `${e.message}. Check the spelling and the order against your paper.`);
  }
}

function pickTwo() {
  const r = crypto.getRandomValues(new Uint32Array(2));
  const a = r[0] % 24;
  let b = r[1] % 23;
  if (b >= a) b++;
  return [Math.min(a, b), Math.max(a, b)];
}

function wroteThem() {
  S.ask = pickTwo();
  $('save-show').hidden = true;
  $('save-check').hidden = false;
  $('l-w1').textContent = `word ${S.ask[0] + 1}`;
  $('l-w2').textContent = `word ${S.ask[1] + 1}`;
  $('i-w1').value = '';
  $('i-w2').value = '';
  $('i-w1').focus();
}

function checkWords() {
  const typed = [$('i-w1').value, $('i-w2').value].map((v) => v.trim().toLowerCase());
  const wrong = S.ask.filter((pos, i) => typed[i] !== S.words[pos]).map((p) => p + 1);
  if (wrong.length) {
    say('check-out', `Word ${wrong.join(' and word ')} does not match. Look at your paper, or show the words again.`);
    return false;
  }
  say('check-out', '');
  $('i-w1').value = '';
  $('i-w2').value = '';
  S.saved = true;
  S.ask = null;
  $('save-check').hidden = true;
  $('save-done').hidden = false;
  setStep('k-save', 'done');
  unlock();
  return true;
}

function showAgain() {
  $('save-check').hidden = true;
  $('save-show').hidden = false;
}

/** The visitor's own browser wallet: it holds the key; the page sends it the SDK's typed data. */
function walletSigner(provider, address, name) {
  const signTyped = async (primary, req) => {
    const sig = await provider.request({ method: 'eth_signTypedData_v4', params: [address, sdk.typedData(primary, req)] });
    if (sdk.recover(sdk.typedDataDigest(primary, req), sig).toLowerCase() !== address.toLowerCase()) throw new Error('the wallet signed something else');
    return sig;
  };
  return {
    kind: `browser wallet (${name})`,
    wallet: true,
    provider,
    address,
    signTypedData: signTyped,
    signEnvelope: async (primary, req) => sdk.envelopeFromSignature(primary, req, address, await signTyped(primary, req)),
  };
}

/** The key from the words, held in WASM memory: never stored, never exported. */
function tabSigner() {
  const key = sdk.TabKey.fromSeedWords(S.words.join(' '));
  return {
    kind: 'key from your words, in this tab',
    wallet: false,
    address: key.address(),
    signTypedData: async (primary, req) => key.signTypedData(primary, req),
    signEnvelope: async (primary, req) => key.signEnvelope(primary, req),
    // The multichain card's own transactions (mc.js): EIP-1559, signed here, sent through /rpc/<chain id>.
    signTx: async (tx) => key.signTx(tx),
  };
}

const wallets = new Map();
function discoverWallets() {
  window.addEventListener('eip6963:announceProvider', (e) => {
    const d = e.detail;
    if (d && d.info && d.provider && !wallets.has(d.info.uuid)) {
      wallets.set(d.info.uuid, d);
      renderWallets();
    }
  });
  window.dispatchEvent(new Event('eip6963:requestProvider'));
}

function renderWallets() {
  const box = $('wallets');
  box.replaceChildren();
  const list = [...wallets.values()];
  if (list.length === 0 && window.ethereum) list.push({ info: { name: 'injected wallet', uuid: 'legacy' }, provider: window.ethereum });
  for (const w of list) {
    const b = el('button', `connect ${w.info.name}`, { type: 'button', 'data-wallet': w.info.uuid });
    b.addEventListener('click', () => {
      busy = connectWallet(w).catch(fail).then(() => {
        if (G.on) guide();
      });
    });
    box.append(b);
  }
  if (list.length === 0) box.append(el('p', 'No browser wallet found in this browser: use the key from your words.', { class: 'why' }));
}

async function connectWallet(w) {
  const [address] = await w.provider.request({ method: 'eth_requestAccounts' });
  const chain = Number(await w.provider.request({ method: 'eth_chainId' }));
  if (chain !== cfg.chainId) {
    // Wallets refuse typed data whose chainId is not the active chain's.
    await w.provider.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: '0x' + cfg.chainId.toString(16) }] });
  }
  setSigner(walletSigner(w.provider, sdk.checksumAddress(address), w.info.name));
}

function setSigner(s) {
  S.signer = s;
  $('who').textContent = `EVM side: ${s.kind}\n${grouped(s.address)}`;
  setStep('k-evm', 'done', s.wallet ? 'wallet' : 'tab key');
  renderTargets();
  unlock();
}

function renderTargets() {
  const rows = [];
  const a = S.signer && S.signer.address;
  rows.push(['EVM address', a ? grouped(a) : 'not chosen yet', 'everything sent to it: the EVM side is public']);
  let zaddr = 'not made yet';
  if (Z.address) zaddr = `${Z.address}\nbirthday height ${Z.birthday}`;
  else if (S.words) zaddr = zcOn() ? 'deriving it in this tab…' : 'not in this build: it needs the browser Zcash wallet and the light-server bridge (W2, W3), which this local test leaves out';
  rows.push(['shielded address on our Zcash test chain', zaddr, 'nothing: payments to it are shielded']);
  const recvNow = !S.exit ? 'made with each exit' : S.exit.laneP
    ? `receiver root ${S.exit.order.recvRoot}: 256 one-time shielded addresses of your wallet, handed sealed to the house executor for its LP`
    : `receiver root ${S.exit.order.recvRoot} (a stand-in receiver in this test)`;
  rows.push(['one-time receivers for an exit', recvNow, 'the root, in the order']);
  if (cfg.badge) rows.push(['tester badge (optional)', 'only if you ask for one after a trip: a badge that can\'t be sold or moved, at an address you choose', 'the badge, its address, the trip key that signed it, the badge that invited it and the feedback\'s hash; the feedback text stays with the house']);
  const tb = $('targets').tBodies[0];
  tb.replaceChildren(...rows.map(([w, y, s]) => {
    const tr = el('tr');
    tr.append(el('td', w, { 'data-h': 'target' }), el('td', y, { 'data-h': 'yours', class: 'addr' }), el('td', s, { 'data-h': 'others see' }));
    return tr;
  }));
}

// ------------------------------------------------------------------ bridge

function unlock() {
  const open = S.saved && !!S.signer;
  $('bridge-locked').hidden = open;
  if (!S.saved) $('bridge-locked').textContent = 'The bridge opens once your keys are saved (step 3). The explorer is open meanwhile.';
  else if (!S.signer) $('bridge-locked').textContent = 'Choose your EVM side first (step 2): a browser wallet or the key from your words.';
  for (const id of ['b-coins', 'b-exit', 'b-entry']) $(id).disabled = !open;
  // Every greyed button says why, under it (the founder's request of 2026-12-07).
  const no = open ? '' : !S.saved ? 'Opens once your keys are saved (step 3).' : 'Opens once your EVM side is chosen (step 2).';
  for (const id of ['b-coins', 'b-exit', 'b-entry']) why(id, no);
  if (!open) why('b-withdraw', no);
  if (!S.exit) $('cancel-why').textContent = 'Nothing to cancel: an exit made in this tab shows here while no provider has filled it.';
  entryGate();
  poolsUnlock();
  $('b-zweb').disabled = !open || !PINS['pkg/zweb/p00r_zweb_bg.wasm'];
  if (open) {
    setStep('s-coins', 'now');
    setStep('s-exit', 'now');
    setStep('s-entry', 'now');
    refreshMine().catch(fail);
  }
}

/** The bridge back (step 7) pays from this tab's shielded notes when the build pays a real fill
 *  from the tab (the joined entry): greyed, with the reason, until the scan shows a note. */
function entryGate() {
  if (!(S.saved && S.signer) || !(zcOn() && cfg.receivers)) return;
  const has = !!Z.state && Z.state.notes.some((n) => n.spent === null && !n.pending);
  const sending = !!Z.state && Z.state.notes.some((n) => n.spent === null && n.pending);
  const no = !Z.state ? 'Your wallet in this tab is still reading our Zcash test chain.'
    : has ? '' : sending ? 'A payment from this tab is on its way; its change is spendable once a block holds it.'
      : 'No shielded test ZEC in this tab yet: bridge out first (step 6); the bridge back pays from it.';
  $('b-entry').textContent = R.offered && R.offered.decision === 'pay' ? 'pay the LP from this tab' : 'sign the reserve';
  $('b-entry').disabled = !!no || backBusy;
  why('b-entry', no);
}

async function balance() {
  return word(cfg.zzec, 'balanceOf', { owner: S.signer.address });
}

async function coins() {
  const out = [];
  if (!dev && cfg.standIn && cfg.standIn.faucetZat) {
    // The local test's gate stands in for the code-gated faucet (B3): the tab asks, the gate pays,
    // and the tab shows the balance arriving.
    const want = BigInt(cfg.standIn.faucetZat);
    const before = await balance();
    setStep('s-coins', 'wait', 'asking');
    await report({ section: 'faucet', faucetWanted: true, address: S.signer.address });
    // TEST ONLY, the rehearsal (EXIT_STANDIN=1, DECISIONS 2026-12-05): its stand-in's test faucet
    // sends this address one fixed drop; in the local tests the gate pays instead.
    if (cfg.standIn.faucet) await askFaucetStandIn();
    const who = cfg.standIn.faucet ? 'in this test the rehearsal\'s stand-in pays it' : 'in this local test the gate stands in for it';
    let b = before;
    for (let i = 0; i < 600 && b < before + want; i++) {
      $('coins-out').textContent = `asked the faucet (${who}) · your balance ${zz(b)} test zZEC · ${clock2(i / 2)}`;
      await sleep(500);
      b = await balance();
    }
    if (b < before + want) throw new Error('the faucet sent nothing in 5 minutes');
    $('coins-out').textContent = `arrived: ${zz(b - before)} test zZEC · your balance ${zz(b)} test zZEC`;
    setStep('s-coins', 'done');
    return;
  }
  // The code-gated faucet (B3): every build but the local test's, and the local test's when its
  // gate gave the tab a code (config.json's `faucet`).
  if (faucetBase() && (!dev || faucetCodeNow() || F.zec)) return faucetCoins();
  const rc = await dev.faucet(S.signer.address, 30000000n);
  out.push(`faucet (dev stand-in for the code-gated faucet, B3): 0.30000000 test zZEC, ${rc.transactionHash}`);
  const b = await balance();
  out.push(`your balance: ${zz(b)} test zZEC`);
  $('coins-out').textContent = out.join('\n');
  setStep('s-coins', 'done');
  await check('coins', 'the faucet pays the visitor test zZEC (balance read)', b >= 30000000n, zz(b));
}

/** TEST ONLY, local and LAN testing (the rehearsal's EXIT_STANDIN=1): asks the stand-in's test
 * faucet for this tab's one drop of test zZEC. A refusal (a second drop for the same address, a
 * stand-in not running) stops the step with its reason rather than waiting five minutes. */
async function askFaucetStandIn() {
  const r = await fetch(cfg.standIn.faucet, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ address: S.signer.address }) });
  if (!r.ok) throw new Error(`the test faucet did not pay: ${(await r.json().catch(() => ({}))).error || `HTTP ${r.status}`}`);
}

// ------------------------------------------------------------------ the code-gated faucet (B3)
//
// infra/faucet/README.md. The code comes from the visitor's link (`#r=<code>`, read once and taken
// out of the address bar) or is typed in; it is held in memory only. The faucet is on this origin
// (/faucet/, Caddy's `handle_path`). Its `GET /v1/info` decides the path:
// - a role paid at redemption (the demo's `user`; DECISIONS 2026-11-30 F12: the code is the gate):
//   one `POST /v1/redeem {code, role, to}`;
// - otherwise a worker role (`light`, `lp`: the private testnet's faucet): a key made for this code
//   in WASM (sdk.FaucetKey) redeems it, asks for a challenge, mines the Argon2id proof of work in
//   slices (sdk.FaucetMiner, held to the worker's bounds) and claims with the address sealed to the
//   faucet's hybrid key. Every body comes from the faucet crate's own code, compiled to WASM.
// Then the ticket is followed to `sent` and the balance read until the coins arrive.

// `invite`: the invitation's code, kept in memory after the faucet spends it, because the pool
// relayer and the swap desk take the same code (the pools page prefills its field with it).
// `zec`: a worker code's ZEC claim not made yet ({key, it, zat}; its key in WASM memory only);
// `evmLine`: what the test zZEC claim said, kept above the ZEC claim's lines.
// `p00l`: the p00l gift's notes sent with the claim ({text, digest, g}), until the p00l shows them.
const F = { code: null, invite: null, zec: null, evmLine: '', p00l: null, p00lWhy: '' };

/** The faucet's base path: config.json's `faucet`; outside the local test, this site's /faucet. */
function faucetBase() {
  return cfg.faucet || (dev ? null : '../faucet');
}

/** Takes a code from the address (`#r=<code>`) into memory and the fragment out of the address. */
function faucetReadLink() {
  if (!/^#r=/.test(location.hash)) return;
  const c = codeIn(location.href);
  history.replaceState(null, '', location.pathname + location.search);
  if (!c) return;
  F.code = c;
  F.invite = c;
  $('i-code').value = c;
  poolsCode();
}

/** The pools page's code field: the invitation's code, unless the visitor typed one there. */
function poolsCode() {
  if (F.invite && !$('i-pcode').value.trim()) $('i-pcode').value = F.invite;
}

/** The code to redeem: what is in the field (a code or a link with one), else the link's. */
/** A code from whatever was pasted or typed: phones add invisible characters, capitals and the
 * surrounding chat text (the founder's first phone test, 2026-12-07); 'poor-' typed with letters o
 * is read as p00r-. Falls back to the SDK's parser (a link with #r=). */
function codeIn(text) {
  // With its spaces first, so the next word cannot add a 33rd hex character; then without them.
  const t = String(text || '').normalize('NFKC').replace(/[\u200B-\u200D\u2060\uFEFF]/g, '');
  const s = t.replace(/\s/g, '');
  const re = /p[0o]{2}r-([0-9a-f]{32})(?![0-9a-f])/i;
  const m = t.match(re) || s.match(re);
  return m ? `p00r-${m[1].toLowerCase()}` : sdk.faucetCode(s);
}

function faucetCodeNow() {
  const t = $('i-code').value.trim();
  return t ? codeIn(t) : F.code;
}

/** The code field: shown while there is a faucet to ask and the coins are not in; in guided mode
 * on the coins step only. */
function faucetCodeShow() {
  const want = !!(cfg && faucetBase()) && (!dev || !!F.code) && !F.zec && $('s-coins').querySelector('.st').dataset.s !== 'done';
  $('coins-code').hidden = !want || (G.on && G.step !== 2);
}

// What each refusal means to a visitor (the faucet's error codes; nothing else from it is shown).
const FAUCET_SAYS = {
  unknown_code: 'the faucet does not know this code, or it was used already: each code pays once',
  bad_code: 'that is not a faucet code: p00r- and 32 characters 0-9 and a-f',
  no_slot_for_role: 'this code has no place left to redeem',
  tree_full: 'the invitations this code belongs to are all used',
  already_registered: 'this code was redeemed already',
  run_ended: 'the demo\'s run has ended: the faucet gives no new coins',
  rate_limited: 'the faucet is taking many requests; try again in a few minutes',
  busy: 'the faucet is busy; try again in a minute',
  cap_reached: 'the faucet has paid what it can for today; try again tomorrow (UTC)',
  daily_cap_reached: 'the faucet has paid what it can for today; try again tomorrow (UTC)',
  float_low: 'the faucet is low on test coins; the project tops it up by hand, try again later',
  bad_address: 'the faucet refused your address',
  bad_pow: 'the faucet did not accept the proof of work; ask again',
  stale_ts: 'this device\'s clock is more than two minutes off; set it and ask again',
  not_invited: 'the faucet does not know this tab\'s key for your code; ask the project for a new code',
  role_not_paid: 'your code\'s role is not paid in this kind of coin',
  replayed_request: 'the faucet saw this request already; ask again',
};

class FaucetRefusal extends Error {
  constructor(code, extra = '') {
    super(`${FAUCET_SAYS[code] || `the faucet refused (${code})`}${extra}`);
    this.code = code;
  }
}

async function faucetFetch(path, body) {
  let r;
  try {
    r = await fetch(`${faucetBase()}${path}`, body === undefined ? {} : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
  } catch {
    throw new Error('the faucet is not reachable from this page');
  }
  const j = await r.json().catch(() => null);
  if (!j) throw new Error(`the faucet is not reachable from this page (HTTP ${r.status})`);
  if (!r.ok) {
    const code = /^[a-z_]{1,40}$/.test(j.error || '') ? j.error : 'unknown';
    const when = code === 'run_ended' && Number.isSafeInteger(j.run_ends_at) ? ` (${new Date(j.run_ends_at * 1000).toISOString().slice(0, 16).replace('T', ' ')} UTC)` : '';
    throw new FaucetRefusal(code, when);
  }
  return j;
}

const unixNow = () => Math.floor(Date.now() / 1000);

async function faucetCoins() {
  const show = (t) => ($('coins-out').textContent = t);
  faucetCodeShow();
  // The code's test zZEC came and its shielded test ZEC did not: ask for that only.
  if (F.zec) {
    setStep('s-coins', 'wait', 'asking');
    try {
      await faucetZec(show);
    } catch (e) {
      setStep('s-coins', 'bad');
      show(`${F.evmLine ? `${F.evmLine}\n` : ''}Not paid: ${e.message}.`);
      throw e;
    }
    setStep('s-coins', 'done');
    faucetCodeShow();
    return;
  }
  const code = faucetCodeNow();
  if (!code) {
    setStep('s-coins', 'next');
    show($('i-code').value.trim() ? FAUCET_SAYS.bad_code : 'Enter the code from your invitation, or paste the link it came in.');
    $('i-code').focus();
    return;
  }
  const me = S.signer.address;
  setStep('s-coins', 'wait', 'asking');
  const t0 = Date.now();
  F.evmLine = '';
  F.p00lWhy = '';
  try {
    show('reading the faucet…');
    const info = await faucetFetch('/v1/info');
    const [before, ethBefore] = [await balance(), BigInt(await rpc('eth_getBalance', [me, 'latest']))];
    // A role paid at redemption first (the demo's); a code without a slot there is a worker code.
    let ticket = null;
    let paidAtRedeem = false;
    for (const [role] of Object.entries(info.roles || {}).filter(([, r]) => r.at_redeem)) {
      show('redeeming your code…');
      try {
        ticket = (await faucetFetch('/v1/redeem', JSON.stringify({ code, role, to: me }))).ticket;
        paidAtRedeem = true;
        break;
      } catch (e) {
        if (!(e instanceof FaucetRefusal && e.code === 'no_slot_for_role')) throw e;
      }
    }
    // A worker code's ZEC is claimed with the same key after the test zZEC; held in F.zec from
    // here, so a stop on the way leaves it for the same button to ask again.
    if (!ticket) ({ ticket, zec: F.zec } = await faucetMined(info, code, show));
    // Spent at the faucet: the field and the link's copy go; the pools' relayer takes it still.
    F.code = null;
    F.invite = code;
    poolsCode();
    $('i-code').value = '';
    const txids = await faucetTicket(ticket, show);
    let b = before;
    for (let i = 0; i < 300 && b <= before; i++) {
      show(`the faucet sent it (${txids.map(short).join(', ')}); waiting for the chain · your balance ${zz(b)} test zZEC · ${clock2(i)}`);
      await sleep(1000);
      b = await balance();
    }
    if (b <= before) throw new Error('the faucet sent the coins but none arrived in 5 minutes');
    const eth = BigInt(await rpc('eth_getBalance', [me, 'latest'])) - ethBefore;
    const gas = eth > 0n ? ` and ${(Number(eth) / 1e18).toFixed(6)} test ETH for gas` : '';
    F.evmLine = `arrived: ${zz(b - before)} test zZEC${gas} · your balance ${zz(b)} test zZEC\n${txids.join('\n')}`;
    show(F.evmLine);
    tabNote('faucet evm: code to coins', `${((Date.now() - t0) / 1000).toFixed(0)} s`);
    if (F.p00l) await p00lLanded(show, t0);
    else if (F.p00lWhy) show((F.evmLine += `\nno p00l notes asked for with this claim: your p00l wallet could not make them (${F.p00lWhy}); deposit in the p00ls instead`));
    if (F.zec) await faucetZec(show);
    setStep('s-coins', 'done');
    faucetCodeShow();
    if (q.get('auto')) await check('coins', `the code-gated faucet pays the visitor (${paidAtRedeem ? 'paid at redemption' : 'proof of work, sealed claim'}; balance read)`, b > before, zz(b - before));
  } catch (e) {
    setStep('s-coins', 'bad');
    if (e instanceof FaucetRefusal && e.code === 'unknown_code') {
      F.code = null;
      $('i-code').value = '';
    }
    show(`${F.evmLine ? `${F.evmLine}\n` : ''}Not paid: ${e.message}.`);
    faucetCodeShow();
    throw e;
  }
}

/** A worker role's path: {ticket, zec}. The key exists for this one code, in WASM memory only;
 *  when the role pays ZEC too and this tab has a shielded wallet, it is kept (`zec`) for that
 *  claim: one code, one key, both kinds (infra/faucet/README.md: a key claims each kind once a
 *  day; roles light and lp pay both). */
async function faucetMined(info, code, show) {
  const key = new sdk.FaucetKey();
  let kept = false;
  try {
    const it = JSON.stringify(info);
    // The code's role is not known to the tab: the lightest worker role first.
    const roles = Object.entries(info.roles || {}).filter(([, r]) => !r.at_redeem && Number(r.evm) > 0)
      .sort((a, b) => Number(a[1].evm) - Number(b[1].evm) || Number(a[1].zec) - Number(b[1].zec)).map(([n]) => n);
    if (!roles.length) throw new FaucetRefusal('no_slot_for_role');
    show('redeeming your code…');
    let role = null;
    for (const r of roles) {
      try {
        await faucetFetch('/v1/redeem', key.redeemBody(it, code, r, unixNow()));
        role = r;
        break;
      } catch (e) {
        if (!(e instanceof FaucetRefusal && e.code === 'no_slot_for_role')) throw e;
      }
    }
    if (!role) throw new FaucetRefusal('no_slot_for_role');
    // The p00l gift: this tab's p00l wallet makes the notes while the proof of work runs.
    const gift = p00lGift(info, role);
    const notes = gift ? p00lNotes(gift) : null;
    const ticket = await faucetPow(key, it, 'evm', S.signer.address, show, notes);
    const zat = faucetZat(info, role);
    if (zat > 0n && zcOn() && !dev) { // the local test's faucet pays ZEC to a mock: not asked there
      kept = true;
      return { ticket, zec: { key, it, zat } };
    }
    return { ticket, zec: null };
  } finally {
    if (!kept) key.free();
  }
}

/** The ZEC a role's claim pays: the faucet's base amount times the role's multiple; 0n for none. */
function faucetZat(info, role) {
  const r = (info.roles || {})[role];
  const k = info.kinds && info.kinds.zec;
  if (!r || !k || !(Number(r.zec) > 0)) return 0n;
  const a = (k.amounts || []).find((x) => x.currency === 'ZEC') || (k.amounts || [])[0];
  return a ? BigInt(a.value) * BigInt(r.zec) : 0n;
}

/** One kind's claim: a challenge, its Argon2id proof of work mined in slices in this tab, and the
 *  claim with `to` sealed to the faucet's key. With `notes` (a promise of the p00l gift's notes,
 *  or of null), the signed `to` names their SHA-256 and the claim carries them sealed to the same
 *  key (`p00l_sealed`). The ticket. */
async function faucetPow(key, it, kind, to, show, notes = null) {
  const what = kind === 'zec' ? 'shielded test ZEC' : 'test zZEC';
  show(`asking for a proof-of-work challenge for your ${what}…`);
  const ch = await faucetFetch('/v1/challenge', key.challengeBody(it, kind, unixNow()));
  const miner = new sdk.FaucetMiner(JSON.stringify(ch));
  const t0 = performance.now();
  const until = t0 + Math.max(0, Number(ch.expires_in || 0) - 15) * 1000;
  let nonce;
  try {
    // One Argon2id hash a slice (16 MiB at the faucet's default), then the page breathes.
    while ((nonce = miner.step(1)) === undefined) {
      if (miner.exhausted()) throw new Error('the proof of work found nothing in 32 times the expected tries; ask again');
      if (performance.now() > until) throw new Error('the proof of work ran past its challenge; ask again');
      const s = (performance.now() - t0) / 1000;
      const n = miner.tried();
      if (n % 4 === 0) show(`proof of work in this tab for your ${what}: ${n} tries of about ${miner.expected()} expected · ${clock2(s)}${n >= 8 ? ` · about ${Math.round(s / n * 1000)} ms a try` : ''}`);
      await sleep(0);
    }
    tabNote(`faucet ${kind}: proof of work`, `${miner.tried()} tries in ${((performance.now() - t0) / 1000).toFixed(1)} s`);
  } finally {
    miner.free();
  }
  const made = notes ? await notes : null;
  show(`proof of work done in ${clock2((performance.now() - t0) / 1000)}; claiming your ${what}${made ? ' and your p00l notes' : ''}, sealed to the faucet's key…`);
  let body = key.claimBody(it, JSON.stringify(ch), nonce, kind, made ? `${to}#p00l=${made.digest}` : to);
  if (made) {
    // Appended as text: the body's u64 nonce does not survive a JSON.parse round trip.
    const i = JSON.parse(it);
    const box = sdk.sealFor(i.seal_pub, `p00rtal-seal-v1/faucet/${i.faucet_id}/p00l`, made.text, crypto.getRandomValues(new Uint8Array(64)));
    body = `${body.replace(/\}\s*$/, '')},"p00l_sealed":"${[...box].map((b) => b.toString(16).padStart(2, '0')).join('')}"}`;
  }
  const ticket = (await faucetFetch('/v1/claim', body)).ticket;
  if (kind === 'evm') F.p00l = made;
  return ticket;
}

// ------------------------------------------------------------------ the p00l gift (DECISIONS 2026-12-08)
//
// A claim also lands notes inside the p00l (the faucet's `p00l` in /v1/info): a little tzZEC for
// the relayer's fees and small amounts of the other assets, so the swaps and sends need no deposit.
// This tab's p00l wallet makes each note to itself (the pool module's depositNote: the note's P
// and ciphertext); the faucet's EVM key deposits them. The faucet never sees the p00l address,
// only what each deposit's public event shows.

/** The faucet's gift for this build's p00l and `role`, or null (no gift, another p00l, a
 *  withdraw-only build, a role without it). */
function p00lGift(info, role) {
  const g = info.p00l;
  const P = cfg.pool;
  if (!g || !P || P.withdrawOnly || !Array.isArray(g.notes) || !g.notes.length || !(g.roles || []).includes(role)) return null;
  if (String(g.pool).toLowerCase() !== String(P.address).toLowerCase() || Number(g.chain_id) !== Number(cfg.chainId)) return null;
  return g;
}

/** The gift's notes made in this tab's p00l wallet (opened here if it is not yet): the text the
 *  faucet opens and its SHA-256, which the signed `to` names. Null, with the reason kept for the
 *  step's line, if the wallet cannot make them: the claim then goes without them. */
async function p00lNotes(g) {
  const t0 = performance.now();
  try {
    const p = await poolsOpen();
    const notes = [];
    for (const n of g.notes) {
      const r = await p.ask({ cmd: 'depositNote', name: 'me', asset: Number(n.asset), amount: String(n.amount) });
      notes.push({ asset: Number(n.asset), amount: String(n.amount), p: r.p, ct: r.ciphertext });
    }
    const text = JSON.stringify({ v: 1, notes });
    const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
    tabNote('faucet p00l: notes made', `${notes.length} in ${Math.round(performance.now() - t0)} ms, the p00l module included`);
    return { text, digest: [...d].map((b) => b.toString(16).padStart(2, '0')).join(''), g };
  } catch (e) {
    F.p00lWhy = e.message || String(e);
    return null;
  }
}

/** What the gift's notes hold, per asset: "0.0118 tzZEC, 25 pUSD, …". */
function p00lSum(p, g) {
  const by = new Map();
  for (const n of g.notes) by.set(Number(n.asset), (by.get(Number(n.asset)) || 0n) + BigInt(n.amount));
  return [...by].map(([id, v]) => {
    const a = p.byId(id);
    return a ? `${p.fmt(v, a.decimals)} ${a.symbol}` : `${v} of asset ${id}`;
  });
}

/** After the claim's payout: reads the p00l until this tab's wallet holds the gift's notes (the
 *  faucet deposited them in the same payout), then says so under the step and on the p00ls card. */
async function p00lLanded(show, t0) {
  const made = F.p00l;
  F.p00l = null;
  const p = await poolsOpen();
  const want = new Map();
  for (const n of made.g.notes) want.set(String(n.asset), (want.get(String(n.asset)) || 0n) + BigInt(n.amount));
  const holds = (st) => [...want].every(([a, v]) => BigInt(st.balance[a] || '0') >= v);
  let st = await p.sync();
  for (let i = 1; i <= 60 && !holds(st); i++) {
    show(`${F.evmLine}\nyour p00l notes were deposited with your coins; your p00l wallet in this tab is reading the p00l for them · ${clock2(i * 2)}`);
    await sleep(2000);
    st = await p.sync();
  }
  const got = holds(st);
  const what = p00lSum(p, made.g).join(', ');
  const line = got
    ? `your p00l holds ${what}: test assets with no value, ready to swap or send inside the p00l, no deposit needed`
    : `the faucet deposited ${what} in the p00l for you; your p00l wallet has not found them in 2 minutes and reads again when the p00ls open`;
  F.evmLine += `\n${line}`;
  show(F.evmLine);
  if (got) {
    tabNote('faucet p00l: code to notes in the p00l', `${((Date.now() - t0) / 1000).toFixed(0)} s`);
    G.pnote = line;
    if (G.ptab === 'deposit') G.ptab = deskHere() ? 'swap' : 'send';
    if (G.on) gpDraw();
  }
  if (q.get('auto')) await check('coins', `the faucet's claim landed the p00l notes for this tab's p00l wallet (${made.g.notes.length} notes; no deposit from the tab)`, got, what);
}

/** TEST ONLY, the p00l gift's gate (web/app/run-gift.sh, ?auto=gift with the code in #r=): a fresh
 *  tab makes its words, asks the faucet once, finds the gift's notes in its p00l wallet, and sends
 *  inside the p00l with no deposit of its own: pUSD with change (its fee a whole small tzZEC note
 *  of the gift, so no fee note is made first), then tzZEC. */
async function autoGift() {
  const t0 = Date.now();
  location.hash = 'trip';
  await click('b-make');
  await click('b-tabkey');
  await click('b-written');
  const [wa, wb] = S.ask;
  $('i-w1').value = S.words[wa];
  $('i-w2').value = S.words[wb];
  await click('b-check');
  await check('keys', 'words made, tab key chosen, keys saved', S.saved && S.signer, S.signer.address);
  await click('b-coins');
  const done = $('s-coins').querySelector('.st').dataset.s === 'done';
  await check('coins', 'one claim with the code: the coins and the p00l notes', done && /your p00l holds /.test($('coins-out').textContent), $('coins-out').textContent.split('\n').pop());
  const claimS = (Date.now() - t0) / 1000;
  const p = await poolsOpen();
  const st = await p.sync();
  const notes = st.notes.filter((n) => !n.spent && n.value !== '0');
  const g = (await faucetFetch('/v1/info')).p00l;
  const want = g.notes.map((n) => `${n.asset}:${n.amount}`).sort().join(',');
  const have = notes.map((n) => `${n.asset}:${n.value}`).sort().join(',');
  await check('pools', 'the p00l wallet holds exactly the gift\'s notes, spendable at once', have === want && notes.length === g.notes.length, `${notes.length} notes: ${p00lSum(p, g).join(', ')}`);
  const eth0 = BigInt(await rpc('eth_getBalance', [S.signer.address, 'latest']));
  const friend = await p.friend('friend');
  const lines = [];
  const out = (l) => lines.push(l);
  const usd = p.byId(2);
  const FA = p.feeAsset;
  const t1 = Date.now();
  const tr = await p.transfer(usd, 10_000_000n, friend, out);
  const fs = await p.sync('friend');
  await p.folded(out);
  const firstS = (Date.now() - t1) / 1000;
  await check('pools', `a send of 10 pUSD inside the p00l (change kept), its fee a whole small ${FA.symbol} note of the gift: no fee note made first, no deposit`, tr.rc.status === '0x1' && !tr.made && tr.relays === 1 && fs.balance[usd.id] === '10000000',
    `fee ${p.fmt(tr.fee, FA.decimals)} ${FA.symbol}, ${tr.gas.toLocaleString('en')} gas paid by the house, proof ${tr.r.proveMs} ms, ${firstS.toFixed(1)} s from the press to the friend's note`);
  const tz = await p.transfer(FA, 200_000n, friend, out);
  const fs2 = await p.sync('friend');
  await check('pools', `a send of 0.002 ${FA.symbol} inside the p00l, from the gift's larger note`, tz.rc.status === '0x1' && fs2.balance[FA.id] === '200000', `fee ${p.fmt(tz.fee, FA.decimals)} ${FA.symbol}`);
  const end = await p.sync();
  const eth1 = BigInt(await rpc('eth_getBalance', [S.signer.address, 'latest']));
  await check('pools', 'no deposit or gas from the tab: its EVM address\'s test ETH is what the faucet sent, untouched', eth0 > 0n && eth1 === eth0, `${eth1} wei`);
  await report({ section: 'timing', gift: { claim_s: claimS, firstSend_s: firstS, total_s: (Date.now() - t0) / 1000, notes: g.notes.length, left: Object.fromEntries(cfg.pool.assets.map((a) => [a.symbol, p.fmt(end.balance[a.id] || '0', a.decimals)])), fees: [p.fmt(tr.fee, FA.decimals), p.fmt(tz.fee, FA.decimals)], tabNotes: Object.fromEntries(TAB.notes) } });
  await report({ log: lines });
}

/** The code's shielded test ZEC (F.zec: the key kept from its test zZEC claim), claimed to this
 *  tab's shielded address, then followed until the wallet in this tab finds the note. A claim
 *  that did not go in keeps the key, so the same button asks again; once it is in, the key goes. */
async function faucetZec(show) {
  const z = F.zec;
  const head = F.evmLine ? `${F.evmLine}\n` : '';
  const say = (t) => show(head + t);
  for (let i = 0; !(Z.address && Z.last) && i < 240; i++) {
    say('waiting for the wallet in this tab: it is still making your shielded address and reading our chain');
    await sleep(500);
  }
  if (!Z.address) throw new Error('your test zZEC came; your shielded test ZEC waits for the wallet in this tab, which has no address yet. Ask again in a minute');
  const before = Z.last ? BigInt(Z.last.state.total) : 0n;
  let ticket;
  try {
    ticket = await faucetPow(z.key, z.it, 'zec', Z.address, say);
  } catch (e) {
    throw new Error(`your test zZEC came; your shielded test ZEC did not: ${e.message}. Ask again with the same button`);
  }
  // The claim is in: its challenge is spent whatever comes next, so the key goes now.
  F.zec = null;
  z.key.free();
  await faucetTicket(ticket, say);
  const t0 = Date.now();
  say(`the faucet sent ${zec(z.zat)} shielded test ZEC to your shielded address; waiting for our chain to mine it and your wallet to find it (usually a minute or two)`);
  try {
    const m = await zcUntil((x) => BigInt(x.state.total) > before, 15 * 60000);
    G.zecGot = BigInt(m.state.total) - before;
    tabNote('faucet zec: found by the wallet', `${((Date.now() - t0) / 1000).toFixed(0)} s after it was sent`);
    say(`arrived: ${zec(G.zecGot)} shielded test ZEC, found by your wallet in this tab after ${clock2((Date.now() - t0) / 1000)}`);
  } catch {
    say(`the faucet sent ${zec(z.zat)} shielded test ZEC; your wallet has not found it in 15 minutes and keeps looking while this tab is open`);
  }
}

/** Follows a ticket to `sent`; its transaction ids. */
async function faucetTicket(ticket, show) {
  const words = { verifying: 'the faucet is checking the proof of work', queued: 'the payout is queued', sending: 'the faucet is sending it' };
  for (let i = 0; i < 300; i++) {
    const s = await faucetFetch('/v1/status', JSON.stringify({ ticket }));
    if (s.state === 'sent') return (s.txids || []).filter((t) => /^0x[0-9a-f]{64}$/i.test(t));
    if (s.state === 'rejected') throw new FaucetRefusal(/^[a-z_]{1,40}$/.test(s.reason || '') ? s.reason : 'unknown');
    if (s.state === 'failed') throw new Error('the payout failed on the faucet\'s side; ask again later');
    show(`${words[s.state] || s.state} · ${clock2(i)}`);
    await sleep(1000);
  }
  throw new Error('the faucet did not send the payout in 5 minutes');
}

async function exit() {
  const me = S.signer.address;
  const lines = [];
  const out = (l) => {
    lines.push(l);
    $('exit-out').textContent = lines.join('\n');
  };
  const amount = parseZz($('i-exit').value);
  const bal = await balance();
  if (bal < amount) throw new Error(`you hold ${zz(bal)} test zZEC, less than ${zz(amount)}: get test coins first`);
  // C3: the exit's receivers are this tab's own one-time shielded addresses (Lane P), which the
  // house LP pays; else (the local tests, where a stand-in pays) a Lane T stand-in root.
  const lp = laneP();
  if (lp && (amount < EXIT_FILL.min || amount > EXIT_FILL.max)) throw new Error(`on the test network the house LP pays an exit in one fill of ${zz(EXIT_FILL.min)} to ${zz(EXIT_FILL.max)} test zZEC: choose an amount in that range`);
  if (lp && !Z.address) throw new Error('make your keys first: the exit\'s receivers come from your shielded wallet in this tab');
  setStep('s-exit', 'wait', 'signing');
  trip('trip-exit', 0, { wait: true });
  const recv = lp ? await zcAsk({ cmd: 'receivers' }, 'receivers', 120000) : null;
  const zBefore = lp ? BigInt((await zcUntil(() => true)).state.total) : null;
  if (recv) out(`made 256 one-time receivers for this exit in your wallet (shielded addresses of your own account); their root ${short(recv.root)} goes in the order`);
  const t = await now();
  // Lane P: the smallest minimum fill the escrow allows (its 256 receivers cover the amount), so
  // an LP whose largest fill is below the amount can still take part of it.
  const order = { direction: 0, locker: me, taker: ZERO, amount: String(amount), minFill: String(lp ? (amount + 255n) / 256n : amount / 4n), recvRoot: lp ? recv.root : sdk.laneTRoot('tmC5VisitorStandInReceiverAddr0', rand32()), expiry: String(t + 3600), nonce: String(t), agent: ZERO };
  const share = await small(cfg.escrow, 'premiumShareBps', 16);
  const quote = sdk.feeQuote(sdk.feeGas().open, await gasPrice(), share, String(bal - amount));
  if (quote.maxFee === null) throw new Error('no executor would take this order at today\'s gas price');
  // Before you sign: what you receive and the fee share, with a warning above FEE_WARN_BPS.
  const tq = await tripQuote('out', amount, bal);
  if (tq) {
    const l = quoteLines('out', amount, tq);
    out(`before you sign: ${l.get}${l.warn ? `. ${l.warn}` : ''}`);
  }
  const nonce = await freeNonce(me);
  const deadline = t + 600;
  const permit = { owner: me, spender: cfg.escrow, value: String(amount + BigInt(quote.maxFee)), nonce: sdk.decodeWord(await read(cfg.zzec, 'permitNonce', { owner: me })), deadline: String(deadline) };
  const psig = await S.signer.signTypedData('Permit', { domain: { chainId: cfg.chainId, verifyingContract: cfg.zzec, name: cfg.tokenName }, message: permit });
  const req = { domain: { chainId: cfg.chainId, verifyingContract: cfg.escrow }, message: { order, premium: { startBps: 0, endBps: 0, duration: 0 }, ...intentFields(quote, nonce, deadline) } };
  const envelope = await S.signer.signEnvelope('OpenIntent', req);
  const checked = sdk.verifyEnvelope(envelope, cfg.chainId, cfg.escrow, await now());
  out(`signed by ${S.signer.kind}: a permit for ${zz(permit.value)} and an exit order of ${zz(amount)} (fee at most ${zz(quote.maxFee)})`);
  await check('exit', `Permit and OpenIntent signed (${S.signer.kind}); the SDK verifies the envelope`, checked.signer === me && checked.kind === 'open', checked.digest);
  setStep('s-exit', 'wait');
  const rcp = await viaExecutor({ v: 1, kind: 'permit', message: permit, sig: psig }, out);
  await check('exit', 'the token accepts the permit (Approval decoded)', decode(rcp.logs).some((e) => e.event === 'Approval' && e.owner === me && e.value === permit.value), rcp.transactionHash);
  // The receivers ride beside the open intent, sealed to the executor's key; it writes them for
  // the house LP once they open the order's root, and the chain sees the root only.
  const item = itemFromEnvelope(envelope);
  if (recv) item.receivers = recv.file;
  const rc = await viaExecutor(item, out);
  const ev = decode(rc.logs);
  const orderId = sdk.orderId(cfg.chainId, cfg.escrow, order);
  const ok = ev.some((e) => e.event === 'IntentExecuted' && e.signer === me && e.nonce === nonce) && ev.some((e) => e.event === 'OrderOpened' && e.orderId === orderId && e.order.locker === me);
  await check('exit', 'the escrow accepts openWithSig (IntentExecuted signer = visitor, OrderOpened id = SDK orderId)', ok, rc.transactionHash);
  const os = sdk.decodeOrder(await read(cfg.escrow, 'getOrder', { orderId }), await now());
  out(`exit order ${short(orderId)}: ${os.phase}, ${zz(os.available)} test zZEC waiting for an LP; expires ${new Date(Number(order.expiry) * 1000).toISOString().slice(11, 16)} UTC chain time`);
  await check('exit', 'the visitor tracks the order (getOrder decoded: Open)', os.phase === 'Open' && os.available === String(amount), orderId);
  S.exit = { orderId, order, laneP: lp, block: Number(rc.blockNumber), lockedAt: Date.now(), timing: {} };
  setStep('s-exit', 'done', 'locked');
  trip('trip-exit', 1);
  if (lp) {
    S.exit.paid = trackExit(zBefore);
    S.exit.paid.catch(() => {});
  }
  // A payment is coming (the house LP's, or a local test's stand-in): look for it in the mempool.
  if (zcOn() && (lp || cfg.standIn || cfg.speedrun) && Z.last) watchMempool(lp ? zBefore : BigInt(Z.last.state.total));
  const watching = 'Your wallet in this tab watches our Zcash chain: when ';
  $('exit-zec').textContent = !zcOn()
    ? 'Seeing the shielded test ZEC arrive needs the wallet in this tab and the light-server bridge (W2, W3), which this build leaves out, so no LP pays here.'
    : lp
      ? `${watching}the house LP pays one of this exit's one-time receivers, the test ZEC shows up under "your shielded test ZEC" above. Only this tab and the LP know those addresses; the chain holds their root. If no LP pays within the hour, the order expires and its zZEC can be returned to you as a credit.`
      : dev || outServed()
        ? `${watching}a provider pays, the test ZEC shows up under "your shielded test ZEC" above. In this local test the exit names a stand-in receiver, so ${dev ? 'no LP pays it.' : 'a test stand-in pays your address instead.'}`
        : `${watching}a provider pays, the test ZEC shows up above. This build cannot hand your receivers to the executor sealed, so the exit names a stand-in receiver and no LP pays it: the order expires after an hour and its zZEC can be returned to you as a credit.`;
  setStep('s-cancel', 'now');
  $('b-cancel').disabled = false;
  $('cancel-why').textContent = S.signer.wallet
    ? 'Your wallet sends the cancel itself and pays its gas.'
    : 'A key in this tab signs typed data only; raw transactions stay in the SDK\'s command line for now (DECISIONS 2026-12-01), and the relayed cancel is a next step (B21). Your exit expires after an hour; then anyone may return its zZEC to you as a credit.' + (dev ? ' In this local test the button moves the chain\'s clock past the expiry and the house returns it.' : '');
  if (!S.signer.wallet && !dev) $('b-cancel').disabled = true;
  renderTargets();
  await refreshMine();
}

// Model §1.3 and §6 item 4 (founder decision 2026-12-09, 3c): the LP's payment is shown from the
// mempool as "seen, confirming", one Zcash block (25 s mean) before the scan finds it in a block.
// A display rule only: "received" still waits for the block and the scan, and nothing seen is
// spendable. The tab asks the bridge for the whole mempool (GET /zc/v1/mempool, the same request
// from every tab) and finds its own notes in it by trial decryption in the worker, so no server
// is asked about this exit or learns which transaction is this tab's.
const SEEN_LOOK_MS = 3000;
const SEEN_LINE = 'seen in our chain\'s mempool, not yet in a block: not spendable until it is mined and your wallet finds it';

/** Looks at the mempool every SEEN_LOOK_MS while exit S.exit waits for its payment: once notes
 *  received by this wallet (not change) there add up to the locked amount, the strip says "seen,
 *  confirming" and S.exit.timing.seen_s is set (seconds from the lock); received_s once the scan
 *  holds the payment. Stops then, when the strip leaves "paid" (a cancel), after an hour, or when
 *  this build's bridge or wallet has no mempool look. `before`: the wallet's total at the lock. */
function watchMempool(before) {
  const ex = S.exit;
  const locked = BigInt(ex.order.amount);
  const box = $('trip-exit');
  delete box.dataset.seen;
  let received = false;
  zcUntil((m) => BigInt(m.state.total) >= before + locked, 3600000)
    .then(() => {
      received = true;
      if (S.exit !== ex) return;
      ex.timing.received_s = (Date.now() - ex.lockedAt) / 1000;
      if (box.dataset.seen) {
        delete box.dataset.seen;
        // Nobody else moved this strip on (a local test's plain exit): back to its stages.
        if (box.dataset.at === '1' && box.querySelector('.trip-words').textContent.includes('mempool')) trip('trip-exit', 1, { wait: box.hasAttribute('data-wait') });
      }
    })
    .catch(() => {});
  const stop = () => received || S.exit !== ex || box.dataset.at !== '1' || Date.now() - ex.lockedAt > 3600000;
  (async () => {
    while (!stop()) {
      const r = await zcAsk({ cmd: 'mempool' }, 'mempool', 30000).catch(() => null);
      if (stop()) return;
      // An older bridge (404) or wallet: no look to make; the step waits for the block as before.
      if (r && r.error && /mempool: 404|no mempool_seen/.test(r.error)) return;
      const sum = r && !r.error ? r.seen.filter((n) => !n.change).reduce((a, n) => a + BigInt(n.value), 0n) : 0n;
      if (sum >= locked) {
        ex.timing.seen_s = (Date.now() - ex.lockedAt) / 1000;
        tabNote('bridge out: seen in the mempool', `${ex.timing.seen_s.toFixed(0)} s after the lock`);
        box.dataset.seen = '1';
        const [a, b, c] = STAGES.exit;
        trip('trip-exit', 1, { wait: { line: SEEN_LINE }, words: `[x] ${a}   [x] ${b}: seen in the mempool, confirming   [ ] ${c}` });
        $('exit-zec').textContent = `Seen: ${zec(sum)} shielded test ZEC to this exit's receivers is in our Zcash chain's mempool. It is not spendable yet: it counts once a block holds it and your wallet finds it there (one block, about 25 s on average).`;
        return;
      }
      await sleep(SEEN_LOOK_MS);
    }
  })();
}

/** C3: follows an exit made with this tab's receivers. "Paid on the Zcash side" once the wallet
 *  holds the locked amount more than it did before the exit (the LP pays the fill amounts to
 *  the exit's receivers, which the wallet's incoming viewing key finds); "received" once the
 *  escrow settles the fills that paid it, as the bridge back reads its fill. Resolves with the
 *  ZEC that arrived, at the payment; the strip moves on to "received" by itself. */
function trackExit(before) {
  const { orderId, order, block } = S.exit;
  const locked = BigInt(order.amount);
  trip('trip-exit', 1, { wait: true });
  return zcUntil((m) => BigInt(m.state.total) >= before + locked, 3600000).then((m) => {
    const got = BigInt(m.state.total) - before;
    trip('trip-exit', 2, { wait: true, result: `${zec(got)} shielded test ZEC in this tab` });
    $('exit-zec').textContent = `Paid on the Zcash side: ${zec(got)} shielded test ZEC arrived in your wallet in this tab. The exit is complete once the escrow settles the LP's claim; this tab keeps watching.`;
    exitSettled(orderId, locked, block)
      .then((ok) => {
        if (!ok) return;
        trip('trip-exit', 3, { done: true, result: `${zec(got)} shielded test ZEC; the LP's claim settled` });
        $('exit-zec').textContent = `Received: ${zec(got)} shielded test ZEC in your wallet in this tab, and the escrow settled the LP's claim.`;
      })
      .catch(() => {});
    return got;
  });
}

/** Whether the escrow settled fills of exit `orderId` for its whole amount (FillReserved from the
 *  open's block on, then getFill), read every 30 s for up to three hours. */
async function exitSettled(orderId, locked, from) {
  const until = Date.now() + 3 * 3600000;
  while (Date.now() < until) {
    await sleep(30000);
    const fills = (await escrowEvents(from)).filter((e) => e.event === 'FillReserved' && e.orderId === orderId);
    let settled = 0n;
    for (const e of fills) {
      const f = sdk.decodeFill(await read(cfg.escrow, 'getFill', { fillId: e.fillId }));
      if (f.status === 'Settled') settled += BigInt(f.amount);
    }
    if (settled >= locked) return true;
  }
  return false;
}

async function cancel() {
  const me = S.signer.address;
  const lines = [];
  const out = (l) => {
    lines.push(l);
    $('cancel-out').textContent = lines.join('\n');
  };
  const { orderId } = S.exit;
  setStep('s-cancel', 'wait');
  let rc;
  if (S.signer.wallet) {
    const hash = await S.signer.provider.request({ method: 'eth_sendTransaction', params: [{ from: me, to: cfg.escrow, data: sdk.calldata('cancel', { orderId }) }] });
    out(`cancel sent by your wallet: ${hash}`);
    rc = await receipt(hash);
  } else {
    await dev.fastForward(3601);
    rc = await dev.reclaim(orderId);
    out(`local test: the chain's clock moved past the expiry; the house sent reclaimExpired ${rc.transactionHash}`);
  }
  const ev = decode(rc.logs).find((e) => e.event === 'OrderCancelled' && e.orderId === orderId);
  out(ev ? `cancelled: ${zz(ev.returned)} test zZEC credited to you in the escrow` : 'no OrderCancelled event');
  if (ev) trip('trip-exit', 0, { words: `[x] cancelled: ${zz(ev.returned)} test zZEC came back to you, as a credit to withdraw` });
  await check('cancel', `the escrow returns the exit's zZEC as a credit (${S.signer.wallet ? 'cancel by the wallet' : 'reclaimExpired after expiry'}; OrderCancelled decoded)`, !!ev && ev.returned === S.exit.order.amount, rc.status === '0x1' ? rc.transactionHash : 'reverted');
  $('b-cancel').disabled = true;
  $('b-withdraw').disabled = false;
  await refreshMine();
}

async function withdraw() {
  const me = S.signer.address;
  const lines = [$('cancel-out').textContent];
  const out = (l) => {
    lines.push(l);
    $('cancel-out').textContent = lines.join('\n');
  };
  const credit = await word(cfg.escrow, 'zzecCredit', { owner: me });
  if (credit === 0n) throw new Error('you have no credit in the escrow');
  const share = await small(cfg.escrow, 'premiumShareBps', 16);
  const quote = sdk.feeQuote(sdk.feeGas().withdraw, await gasPrice(), share, String(credit));
  if (quote.maxFee === null) throw new Error('no executor would take this withdrawal at today\'s gas price');
  const t = await now();
  const nonce = await freeNonce(me);
  const req = { domain: { chainId: cfg.chainId, verifyingContract: cfg.escrow }, message: { owner: me, to: me, amount: String(credit), ...intentFields(quote, nonce, t + 600) } };
  const envelope = await S.signer.signEnvelope('WithdrawIntent', req);
  const checked = sdk.verifyEnvelope(envelope, cfg.chainId, cfg.escrow, t);
  out(`signed a withdrawal of ${zz(credit)} (fee at most ${zz(quote.maxFee)})`);
  await check('withdraw', `WithdrawIntent signed (${S.signer.kind}); the SDK verifies the envelope`, checked.signer === me && checked.kind === 'withdraw', checked.digest);
  const before = await balance();
  const rc = await viaExecutor(itemFromEnvelope(envelope), out);
  const ev = decode(rc.logs).find((e) => e.event === 'Withdrawn' && e.from === me && e.to === me);
  const after = await balance();
  out(ev ? `withdrawn: ${zz(ev.zzec)} test zZEC back in your address; balance ${zz(after)}` : 'no Withdrawn event');
  if (ev) trip('trip-exit', 0, { done: true, words: `[x] withdrawn: ${zz(ev.zzec)} test zZEC back in your address` });
  await check('withdraw', 'the escrow accepts withdrawZzecWithSig (Withdrawn decoded, balance up, credit 0)', !!ev && after - before === BigInt(ev.zzec) && (await word(cfg.escrow, 'zzecCredit', { owner: me })) === 0n, rc.transactionHash);
  $('b-withdraw').disabled = true;
  setStep('s-cancel', 'done');
  await refreshMine();
  // The RPC behind the tab may lag a block behind the executor's receipt: read once more.
  setTimeout(() => refreshMine().catch(() => {}), 8000);
}

/** Receiver files this tab found published (recvRoot -> true): a root's file never goes away. */
const recvSeen = new Map();
const recvPublished = async (root) => {
  if (!recvSeen.get(root)) recvSeen.set(root, await fetch(`/receivers/${root}.json`, { cache: 'no-store' }).then((r) => r.ok).catch(() => false));
  return recvSeen.get(root);
};

// The escrow's recent logs for finding an open order (the CLI's escrow.rs OrderWindow): read back
// from the head in ranges of up to 50,000 blocks (a public Base Sepolia node's limit; halved on a
// refusal, down to logChunk), stopping at the first range with a usable order or at the lookback
// (the house entry keeper's 6 h order life, ENTRY_KEEP_TTL; config.json orderLookbackS moves it;
// the escrow sets no upper bound on an order's expiry). Later looks read the blocks since. Before
// 2026-12-09 the tab read the escrow's logs from its deploy block: 1.1 M blocks, 228 ranges.
// Every order found is read on chain (getOrder) before it is offered.
const ORDER_SCAN_CHUNK = 50000;
const OW = { lo: null, hi: null, logs: [], chunk: null };

async function orderLogs(a, b) {
  const got = [];
  for (let x = a; x <= b;) {
    const e = Math.min(b, x + OW.chunk - 1);
    try {
      got.push(...(OW.chunk > logChunk()
        ? await rpc('eth_getLogs', [{ address: cfg.escrow, fromBlock: `0x${x.toString(16)}`, toBlock: `0x${e.toString(16)}` }])
        : await getLogsRetry({ address: cfg.escrow }, x, e)));
      x = e + 1;
    } catch (err) {
      if (OW.chunk <= logChunk()) throw err;
      OW.chunk = Math.max(logChunk(), Math.floor(OW.chunk / 2));
    }
  }
  return got;
}

/** The oldest block worth reading for an open order at `head` (time `t`): the lookback in blocks
 *  from the block time over the last 10,000 blocks; never before the deploy block. */
async function orderBound(head, t) {
  const floor = cfg.fromBlock || 0;
  const probe = Math.max(floor, head - 10000);
  let spb = 0.2;
  if (probe < head) {
    const tp = Number((await rpc('eth_getBlockByNumber', [`0x${probe.toString(16)}`, false])).timestamp);
    const s = (t - tp) / (head - probe);
    if (s > 0) spb = Math.min(s, 60);
  }
  const lookback = Number(cfg.orderLookbackS) > 0 ? Number(cfg.orderLookbackS) : 21600;
  return Math.max(floor, head - Math.ceil((lookback + 900) / spb));
}

/** Every open order the tab could reserve from (any amount), from the escrow's recent events and
 *  its state; the first look stops at the newest range that holds one (with room for `amount`,
 *  when given). */
async function openOrders(amount) {
  const t = await now();
  const head = parseInt(await rpc('eth_blockNumber'), 16);
  if (OW.hi === null) {
    const bound = await orderBound(head, t);
    Object.assign(OW, { lo: head + 1, hi: head, logs: [], chunk: Math.max(logChunk(), ORDER_SCAN_CHUNK) });
    const found = [];
    while (OW.lo > bound) {
      const b = OW.lo - 1;
      const a = Math.max(bound, b - OW.chunk + 1);
      const logs = await orderLogs(a, b);
      OW.logs = [...logs, ...OW.logs];
      OW.lo = a;
      found.push(...(await usableOrders(decode(logs), t)));
      if (amount === undefined ? found.length : (await entryOrders(amount, found)).length) break;
    }
    return sortOrders(found);
  }
  const again = Math.max(OW.lo, Math.min(OW.hi, head) - REORG + 1);
  OW.logs = OW.logs.filter((l) => Number(l.blockNumber) < again);
  if (head >= again) OW.logs.push(...(await orderLogs(again, head)));
  OW.hi = head;
  return usableOrders(decode(OW.logs), t);
}

/** The open orders among `events` the tab could reserve from, each read on chain. */
async function usableOrders(events, t) {
  // Any open order that is not the visitor's own: the escrow's direction is a premium tag (0: the
  // locker pays it, 1: the filler), and the tab reserves with no premium, so the house's exit
  // offers (direction 0) serve as well as an LP's entry order (direction 1). Found in the private
  // testnet: nothing on Base Sepolia opens direction 1, so the bridge back waited for ever.
  const me = S.signer.address.toLowerCase();
  // An order's expiry is in its OrderOpened event and never moves: only the orders still open for
  // 10 more minutes are read (getOrder). Before 2026-12-08 the tab read every order since the
  // deploy, one at a time: two days of house offers (one every 10 min from each of two house
  // users, about 600) over Tor kept a fresh visitor at "finding an LP" for minutes.
  const live = events.filter((e) => e.event === 'OrderOpened' && !(e.order.locker && e.order.locker.toLowerCase() === me)
    && !(e.order.taker && e.order.taker !== ZERO && e.order.taker.toLowerCase() !== me) && Number(e.order.expiry) > t + 600);
  const found = [];
  for (let i = 0; i < live.length; i += 6) {
    const got = await Promise.all(live.slice(i, i + 6).map(async (e) => ({ orderId: e.orderId, os: sdk.decodeOrder(await read(cfg.escrow, 'getOrder', { orderId: e.orderId }), t) })));
    for (const g of got) {
      if (g.os.phase !== 'Open' || Number(g.os.expiry) <= t + 600 || BigInt(g.os.available) === 0n) continue;
      // The tab pays the order's receivers: only an order whose receivers are published here.
      if (zcOn() && cfg.receivers && !(await recvPublished(g.os.recvRoot))) continue;
      found.push(g);
    }
  }
  return sortOrders(found);
}

/** Direction 1 first (an LP's entry order: the house keeper's), then the soonest to expire. */
const sortOrders = (found) => found.sort((a, b) => (b.os.direction === 1) - (a.os.direction === 1) || Number(a.os.expiry) - Number(b.os.expiry));

/** Open entry orders with room for `amount` (and `all`, every open order, for the line when none has). */
async function entryOrders(amount, all) {
  const open = all || (await openOrders(amount));
  return open.filter((g) => BigInt(g.os.available) >= amount && BigInt(g.os.minFill) <= amount);
}

/** The house keeper's refill period in minutes (config entryKeep.refillMin), or null without one. */
const refillMin = () => (cfg.entryKeep && Number(cfg.entryKeep.refillMin)) || null;

/** How long the bridge back waits for an LP's entry order: the first look again after 2 s, each
 *  wait twice the last up to 30 s, for at most 20 minutes in all (DECISIONS 2026-12-05). */
const ENTRY_WAIT = { firstMs: 2000, maxMs: 30000, totalMs: 20 * 60000 };

/** No open entry order with room for `amount` yet: look again with a bounded backoff, showing
 *  "waiting for an order" and a button that stops waiting (the step then stops, and its button
 *  starts it again). Resolves to {orders, looks, ms, shown, first} once an order has room. */
async function waitForEntryOrder(amount, said = '') {
  const t0 = Date.now();
  const line = $('entry-wait');
  const stop = $('b-entry-stop');
  let stopped = false;
  let wake = () => {};
  stop.onclick = () => {
    stopped = true;
    wake();
  };
  stop.hidden = false;
  line.hidden = false;
  setStep('s-entry', 'wait', 'waiting for an order from a provider');
  trip('trip-entry', 0, { wait: true, words: said ? `[>] ${said}` : `[>] waiting for an order with room for ${zz(amount)} test zZEC   [ ] reserved   [ ] paid   [ ] proven   [ ] received` });
  let delay = ENTRY_WAIT.firstMs;
  let looks = 1;
  let first = '';
  try {
    for (;;) {
      if (Date.now() - t0 + delay > ENTRY_WAIT.totalMs) {
        throw new Error(`no LP opened an entry order with room for ${zz(amount)} in ${ENTRY_WAIT.totalMs / 60000} minutes; try a smaller amount or later`);
      }
      const next = Date.now() + delay;
      while (!stopped && Date.now() < next) {
        line.textContent = `waiting for an order from a provider · ${said || `none with room for ${zz(amount)} test zZEC yet`} · looked ${looks} time${looks === 1 ? '' : 's'} · next look in ${Math.ceil((next - Date.now()) / 1000)} s · ${clock2((Date.now() - t0) / 1000)}`;
        first ||= line.textContent;
        await new Promise((r) => {
          wake = r;
          setTimeout(r, Math.min(1000, next - Date.now()));
        });
      }
      if (stopped) throw new Error('you stopped waiting for an order; start the bridge back again to look anew');
      looks++;
      const all = await openOrders();
      const orders = await entryOrders(amount, all);
      if (!orders.length) said = noOrderLine(amount, all.map((g) => g.os), { refillMin: refillMin(), fmt: zz });
      if (orders.length) return { orders, looks, ms: Date.now() - t0, shown: first.startsWith('waiting for an order'), first };
      delay = Math.min(delay * 2, ENTRY_WAIT.maxMs);
    }
  } finally {
    stop.hidden = true;
    stop.onclick = null;
    line.hidden = true;
    line.textContent = '';
  }
}

async function entry() {
  const me = S.signer.address;
  const lines = [];
  const out = (l) => {
    lines.push(l);
    $('entry-out').textContent = lines.join('\n');
  };
  const amount = parseZz($('i-entry').value);
  // Before anything is signed: what you receive and the fee share, with a warning above
  // FEE_WARN_BPS; refused only when the fees take the whole payout.
  const tq = await tripQuote('back', amount);
  const ql = quoteLines('back', amount, tq);
  if (tq.payout <= 0n) throw new Error(`${ql.get}: raise the amount. ${ql.warn}`);
  out(`before you sign: ${ql.get}${ql.warn ? `. ${ql.warn}` : ''}`);
  E.quote = { amount: String(amount), payout: String(tq.payout), bps: String(tq.bps), line: ql.get };
  setStep('s-entry', 'wait', 'finding an LP');
  trip('trip-entry', 0, { wait: true });
  // The gate's retry test (web/app/run.sh, &entrywait=1): the house LP opens its order only after
  // the page has looked once and found none, so the page must wait and look again.
  const waitTest = !!dev && q.get('entrywait') === '1';
  const all = await openOrders(amount);
  let orders = await entryOrders(amount, all);
  if (orders.length === 0 && dev && !waitTest) {
    const s = await dev.seedEntryOrder();
    out(`local test: the house LP opened an entry order ${short(s.orderId)} (${s.tx})`);
    orders = await entryOrders(amount);
  }
  if (orders.length === 0) {
    if (waitTest) {
      setTimeout(() => dev.seedEntryOrder().then((s) => out(`local test: the house LP opened an entry order ${short(s.orderId)} (${s.tx}) while the page waited`)).catch(fail), 5000);
    }
    // Said at once, never a silent wait (the founder's 2026-12-08 test B sat at "finding an LP"):
    // what is on offer, how often the house refills its own, and a smaller amount that fits now.
    const said = noOrderLine(amount, all.map((g) => g.os), { refillMin: refillMin(), fmt: zz });
    out(said);
    const w = await waitForEntryOrder(amount, said);
    orders = w.orders;
    out(`an LP's entry order opened while you waited: found on look ${w.looks}, after ${Math.round(w.ms / 1000)} s`);
    if (waitTest) {
      await check('entry', 'no entry order at first: the page shows "waiting for an order" with a stop button, looks again with a bounded backoff, and goes on when the LP opens one',
        w.looks >= 2 && w.shown && orders.length > 0, `${w.looks} looks over ${w.ms} ms; "${w.first}"`);
    }
  }
  trip('trip-entry', 0, { wait: true });
  const { orderId } = orders[0];
  out(`LP entry order ${short(orderId)}: ${zz(orders[0].os.available)} available`);
  const protocolFee = BigInt(await small(cfg.escrow, 'protocolFeeBps', 16));
  const payout = amount - (amount * protocolFee) / 10000n;
  const share = await small(cfg.escrow, 'premiumShareBps', 16);
  const quote = sdk.feeQuote(sdk.feeGas().reserveAll, await gasPrice(), share, String(payout));
  if (quote.maxFee === null) throw new Error('no executor would take this reserve at today\'s gas price');
  const t = await now();
  const nonce = await freeNonce(me);
  const req = { domain: { chainId: cfg.chainId, verifyingContract: cfg.escrow }, message: { orderId, amount: String(amount), beneficiary: me, premiumBps: 0, ...intentFields(quote, nonce, t + 600) } };
  const envelope = await S.signer.signEnvelope('ReserveIntent', req);
  const checked = sdk.verifyEnvelope(envelope, cfg.chainId, cfg.escrow, await now());
  out(`signed a reserve of ${zz(amount)} for yourself (fee at most ${zz(quote.maxFee)})`);
  await check('entry', `ReserveIntent signed (${S.signer.kind}); the SDK verifies the envelope`, checked.signer === me && checked.kind === 'reserve', checked.digest);
  setStep('s-entry', 'wait');
  const rc = await viaExecutor(itemFromEnvelope(envelope), out);
  const ev = decode(rc.logs);
  const executed = ev.some((e) => e.event === 'IntentExecuted' && e.signer === me && e.nonce === nonce);
  const fill = ev.find((e) => e.event === 'FillReserved' && e.beneficiary === me && e.orderId === orderId);
  await check('entry', 'the escrow accepts reserveWithSig (IntentExecuted signer = visitor, FillReserved beneficiary = visitor)', executed && !!fill, rc.transactionHash);
  if (!fill) throw new Error('no FillReserved for you in the receipt');
  const f = sdk.decodeFill(await read(cfg.escrow, 'getFill', { fillId: fill.fillId }));
  out(`fill ${fill.fillId}: ${f.status}, ${zz(f.amount)} test zZEC reserved for you; pay the LP by Zcash height ${f.hPay}`);
  await check('entry', 'the visitor tracks the fill (getFill decoded: Reserved)', f.status === 'Reserved' && f.beneficiary === me && f.amount === String(amount), `fill ${fill.fillId}`);
  S.fill = { fillId: fill.fillId, orderId, f };
  R.done.add(fill.fillId); // this tab drives it: a later read of the fills must not resume it too
  if (dev) {
    // The no-front line's chain reads (web/app/run.sh; DECISIONS 2026-12-05): the challenge window
    // and the claim's settle slot by their selectors on this escrow; a fill with no claim yet has
    // no settle time; the time in the visitor's own clock.
    const w = await challengeWindowS();
    const slot = await claimSlotOf(fill.fillId);
    const none = await settleAt(fill.fillId);
    const at = (await now()) + Number(w);
    const line = noFrontLine(at);
    await check('entry', 'no front: the page reads the claim\'s settle time on chain (challengeWindow, claimSlot; none before a claim) and says "no fast payout offered; your zZEC arrives when the claim settles, about <local time>"',
      w > 0n && slot.notBefore === 0n && none === null && line === `no fast payout offered; your zZEC arrives when the claim settles, about ${localTime(at)}` && /\d/.test(localTime(at)),
      `challengeWindow ${w} s; claimSlot notBefore ${slot.notBefore}; settle time before a claim: ${none}; "${line}"`);
  }
  setStep('s-entry', 'done', 'reserved');
  trip('trip-entry', 1);
  if (zcOn() && cfg.receivers) {
    $('pay-what').textContent = `Next, this tab pays the provider ${zz(amount)} shielded test ZEC from your notes on our chain, to the receiver the fill names, with the fill's memo, before Zcash height ${f.hPay}. Then it proves that you paid (Lane P), and the house claims for you.`;
    await refreshMine();
    await entryJoin(out);
    return;
  }
  $('pay-what').textContent = zcOn()
    ? `Next, you pay the LP ${zz(amount)} shielded test ZEC with the fill's memo, from your notes on our chain. Paying this fill from the tab joins the entry later (W5): in this local test the fill is released when its window passes. What runs in this tab now: the practice payment below (a practice note no chain has, not sent), and, under it, a practice fill paid from a note your wallet found on our chain, sent to it.`
    : `Next, you pay the LP ${zz(amount)} shielded test ZEC with the fill's memo, from your notes on our chain. That needs the wallet in this tab and the light-server bridge (W2, W3), which this build leaves out, so nothing is paid in this local test and the fill is released when its window passes. What runs in this tab is the builder: from your words it derives your Zcash key, then builds, proves and signs a payment with a fill memo, on one thread (about a minute), against a practice note that no chain has. It is not sent.`;
  await refreshMine();
}

/** The tab's ticking line while the worker proves something. */
function ticker(id, what) {
  const t0 = Date.now();
  const tick = setInterval(() => {
    const s = Math.round((Date.now() - t0) / 1000);
    $(id).textContent = `${what} · ${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
  }, 1000);
  return () => clearInterval(tick);
}

/** A worker reply, or its error thrown. */
async function zcAsk(msg, type, timeoutMs) {
  Z.worker.postMessage(msg);
  const r = await zcNext(type, () => true, timeoutMs);
  if (r.type === 'error') throw new Error(r.error);
  return r;
}

/** The first final checkpoint above `h` on the light client: {id, height, root, at}, or null. */
async function finalAbove(h) {
  const [found, id, at] = sdk.decodeWords(await read(cfg.lightClient, 'firstFinalAbove', { h: String(h) }));
  if (BigInt(found) === 0n) return null;
  const [height, , root] = sdk.decodeWords(await read(cfg.lightClient, 'finalCheckpoint', { id: String(BigInt(id)) }));
  return { id: String(BigInt(id)), height: Number(BigInt(height)), root, at: Number(BigInt(at)) };
}

// The bridge back's wait for a front after its offer, bounded (USUAL.front: 4-8 s at the
// speedrun gate). Past it the page says plainly that no fast payout came (DECISIONS 2026-12-05).
const FRONT_WAIT_S = 180;

/** The escrow's challenge window (s) and a fill's slot in the settle-time queue, read on chain. */
async function challengeWindowS() {
  return BigInt(sdk.decodeWord(await ethCall(cfg.escrow, selector('challengeWindow()'))));
}
async function claimSlotOf(fillId) {
  const [capEnd, notBefore] = sdk.decodeWords(await ethCall(cfg.escrow, selector('claimSlot(uint256)') + uintArg(fillId)));
  return { capEnd: BigInt(capEnd), notBefore: BigInt(notBefore) };
}

/** When a fill's claim can settle (unix s, chain time), read on chain: a pending claim's
 *  postedAt plus the challenge window, not before its settle-time slot (claimSlot.notBefore; the
 *  anchor-capacity queue may add a little, hence "about"); a proven claim, now. Null when the
 *  fill has no live claim. */
async function settleAt(fillId) {
  const f = sdk.decodeFill(await read(cfg.escrow, 'getFill', { fillId }));
  if (f.status !== 'Reserved') return null;
  if (f.claimStatus === 'Proven') return now();
  if (f.claimStatus !== 'Pending') return null;
  const at = BigInt(f.postedAt) + (await challengeWindowS());
  const { notBefore } = await claimSlotOf(fillId);
  return Number(at > notBefore ? at : notBefore);
}

const localTime = (unixS) => new Date(unixS * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

/** What the visitor reads when no fronter bought the payout in FRONT_WAIT_S. */
function noFrontLine(at) {
  return `no fast payout offered; your zZEC arrives when the claim settles, ${at === null ? 'once its challenge window has passed' : `about ${localTime(at)}`}`;
}

/** No front: the claim is posted and pending, so the payout waits for it to settle (it lands as
 *  credit in the escrow, the visitor's to withdraw). The tracker stays before "received"; a
 *  watcher moves it on if a fronter buys late or the claim settles while the tab is open. */
async function noFront({ fillId, f, me, out, timing, t3 }) {
  timing.no_front_s = (Date.now() - t3) / 1000;
  const at = await settleAt(fillId);
  const line = noFrontLine(at);
  E.noFront = { fillId, settleAt: at, waited_s: timing.no_front_s };
  await check('entry', 'test zZEC received: the house fronter checked the claim (the Lane P proof) and the payer\'s opening, and bought the payout', false,
    `no front bought in ${FRONT_WAIT_S} s after the offer; the page says: ${line}`);
  out(line);
  setStep('s-entry', 'wait', at === null ? 'waiting for the claim to settle' : `settles about ${localTime(at)}`);
  trip('trip-entry', 3, { wait: true, words: `[x] reserved   [x] paid   [x] proven   [>] ${line}` });
  $('pay-what').textContent = `Paid from this tab: ${zz(f.amount)} shielded test ZEC to the provider's receiver ${f.leafIndex}, proven in this tab (Lane P), and claimed by the house for you. No fronter bought your payout, so it waits for the claim to settle; then your test zZEC is credit in the escrow, yours to withdraw.`;
  $('zweb-out').textContent = line;
  await refreshMine();
  E.watching = watchUnfronted({ fillId, me, at }).catch(() => {});
}

/** While the tab stays open after no front: a late front, or the claim settling, moves the
 *  tracker on; up to 30 minutes past the settle time. */
async function watchUnfronted({ fillId, me, at }) {
  const until = Math.max(Date.now(), (at || 0) * 1000) + 30 * 60000;
  while (Date.now() < until) {
    await sleep(10000);
    const holder = sdk.decodeAddress(await read(cfg.escrow, 'payoutHolder', { fillId }));
    const f = sdk.decodeFill(await read(cfg.escrow, 'getFill', { fillId }));
    if (holder.toLowerCase() !== me.toLowerCase()) {
      trip('trip-entry', 4, { done: true, result: 'a fronter bought your payout: test zZEC in your address' });
      $('zweb-out').textContent = 'fast payout after all: a fronter bought your payout, and the test zZEC is in your address.';
    } else if (f.status === 'Settled') {
      trip('trip-entry', 4, { done: true, result: 'the claim settled: test zZEC credit in the escrow' });
      $('zweb-out').textContent = 'the claim settled: your test zZEC is credit in the escrow, yours to withdraw.';
    } else if (f.status === 'Released') {
      trip('trip-entry', 3, { words: '[x] reserved   [x] paid   [x] proven   [ ] the claim did not settle: the fill was released' });
      $('zweb-out').textContent = 'the claim did not settle: the fill was released.';
    } else {
      continue;
    }
    setStep('s-entry', f.status === 'Released' ? 'bad' : 'done', f.status === 'Released' ? 'released' : 'zZEC received');
    await refreshMine();
    return;
  }
}

/** W5: the rest of the entry, after the reserve. The tab pays the fill's receiver from its notes
 *  with the fill memo (the escrow's fillBinding), proves the payment against a final checkpoint
 *  (Lane P), has the house executor post the claim (claimWithSig: the sponsor holds no kit for
 *  a payment this tab made), and sells the claim's payout to the house fronter for test zZEC now
 *  (front), handing it the dispute record so it can answer a challenge. The fill settles to the
 *  fronter after the challenge window. */
async function entryJoin(out) {
  const me = S.signer.address;
  const { fillId, orderId, f } = S.fill;
  const timing = (E.timing = {});
  const t0 = Date.now();
  // The receivers: from the LP's published file, checked against the order's root in the tab.
  const os = sdk.decodeOrder(await read(cfg.escrow, 'getOrder', { orderId }), await now());
  const rr = await fetch(`/receivers/${os.recvRoot}.json`);
  if (!rr.ok) throw new Error(`the LP's receivers for ${short(os.recvRoot)} are not published (${rr.status})`);
  const receivers = await rr.text();
  const binding = sdk.decodeBytes32(await read(cfg.escrow, 'fillBinding', { fillId }));
  setStep('s-entry', 'wait', 'paying the LP');
  trip('trip-entry', 1, { wait: 'pay' });
  const stop = ticker('zweb-out', `proving your payment to the provider in this tab`);
  let p;
  try {
    p = await zcAsk({ cmd: 'payfill', receivers, recvRoot: os.recvRoot, leaf: f.leafIndex, amount: Number(f.amount), binding, expiry: f.hPay }, 'paidfill', 900000);
  } finally {
    stop();
  }
  timing.pay = { key_ms: p.key_ms, prove_sign_ms: p.prove_sign_ms, wall_ms: Date.now() - t0 };
  const sent = p.sent && p.sent.code === 0;
  $('zweb-out').textContent = sent
    ? `sent: ${zz(f.amount)} test ZEC to receiver ${f.leafIndex} of the LP's order, memo bound to fill ${fillId}, expiring at Zcash height ${p.expiry}. ${p.tx_bytes} bytes, fee ${zec(p.fee)}, txid ${short(p.txid)}.`
    : `our chain refused it: ${p.sent && p.sent.message}`;
  await check('entry', 'the tab pays the fill: receivers checked against the order\'s root, the fill memo from the escrow\'s fillBinding, expiry hPay; accepted by our chain', sent,
    `txid ${p.txid}, leaf ${f.leafIndex}, ${f.amount} zat, expiry ${p.expiry}, proving key ${p.key_ms} ms, prove and sign ${p.prove_sign_ms} ms; send ${JSON.stringify(p.sent)}`);
  if (!sent) throw new Error('the chain refused the fill payment');
  if (R.offered && R.offered.fillId === fillId) R.offered = null; // paid: never offered again
  R.paid.add(fillId);
  out(`paid the LP from this tab: txid ${short(p.txid)}`);
  if (E.simReload === 'armed') {
    // TEST ONLY (run-entry.sh guided): a reload once the payment is mined; the page then resumes
    // from the chain (resumeCheck), as the founder's restored tab should have.
    await zcUntil((m) => m.fillMined >= 0, 900000);
    await simulateReload();
    return;
  }
  await entryAfterPay(out, p);
}

/** The entry after its payment: mined, anchored, proven (Lane P), claimed and fronted. `p` is
 *  the payment as pay_fill returns it, or as recover_fill finds it again after a reload (resume:
 *  txid, action, opening, tag, recv_salt, recv_path); the worker tracks its output either way. */
async function entryAfterPay(out, p) {
  const me = S.signer.address;
  const { fillId, f } = S.fill;
  const timing = (E.timing ||= {});

  // Mined, then a final checkpoint deep enough to anchor the proof.
  const t1 = Date.now();
  const mined = (await zcUntil((m) => m.fillMined >= 0, 900000)).fillMined;
  timing.mined_s = (Date.now() - t1) / 1000;
  await check('entry', 'the payment is mined before hPay; the tab finds its own output by cmx and keeps its witness', mined > 0 && mined <= f.hPay, `mined at ${mined}, hPay ${f.hPay}, seen ${timing.mined_s.toFixed(0)} s after sending`);
  out(`mined at Zcash height ${mined}`);
  const conf = await small(cfg.escrow, 'confirmations', 32);
  const need = Math.max(mined, f.reserveTip) + conf;
  // The scan keeps a tracked output's path for its last 512 blocks (p00r-zweb SNAPSHOTS): a
  // payment found again long after it was mined (resume) anchors on a final checkpoint within
  // them, not on the first one above it. For a payment made now this is just need - 1.
  const anchorFloor = () => Math.max(need - 1, (Z.state ? Number(Z.state.scanned) : 0) - 400);
  let cp = null;
  // W7b, proof of concept on test networks only: the house fronts a joined entry after a few
  // confirmations of this payment on its own node (blackpaper §5.6), before any proof. The tab
  // offers its payout to the house fronter with an early kit: no checkpoint and no proof yet,
  // only the payment's dispute record (the opening the fronter needs anyway). The Lane P proof
  // follows: this tab makes it while it is open, otherwise the house makes it from the opening.
  const confs = earlyN();
  if (earlyOn() && cfg.house.fronter) {
    const dispute = { fillId, lane: 1, tag: p.tag, txid: p.txid, index: p.action, opening: p.opening };
    setStep('s-entry', 'wait', `paying you ${earlyWhen()}`);
    trip('trip-entry', 2, { wait: confs === 0 ? 'early0' : 'early', words: `[x] reserved   [x] paid   [>] ${confs === 0 ? 'seen by the house on our chain' : `${confs} blocks on our chain`}   [ ] received` });
    const toHolder = BigInt(sdk.decodeWords(await read(cfg.escrow, 'settlementAmounts', { fillId }))[0]);
    // Open fronting: the cheapest live quote for this tier (transport.js pickQuote), else the
    // house fronter at 90 % as before.
    const tNow = await now();
    const quote = pickQuote(transport.quotes ? await transport.quotes() : [], { chainId: cfg.chainId, escrow: cfg.escrow, tier: String(confs), payout: toHolder, now: tNow });
    const offerTo = quote ? quote.fronter : cfg.house.fronter;
    const minOut = quote ? quote.minOut : (toHolder * 90n) / 100n;
    if (quote) out(`front quotes: the lowest for this payment is ${quote.bps} bps (${(quote.bps / 100).toFixed(2)}% of the payout), from ${offerTo}`);
    const auth = { fillId, holder: me, fronter: offerTo, asset: cfg.zzec, minOut: String(minOut), nonce: String(BigInt(rand32()) >> 8n), deadline: String(tNow + 900) };
    const sig = await S.signer.signTypedData('Front', { domain: { chainId: cfg.chainId, verifyingContract: cfg.escrow }, message: auth });
    const kit = { v: 1, fillId, checkpointId: 0, lane: 1, paymentTag: p.tag, data: '0x', dispute: frontRecord(dispute, p) };
    const before = await balance();
    // Not taken for a minute (the house cannot reach the chain: 503 chain_unavailable, retried by
    // the transport): the payment stands, and the usual way goes on instead of the run ending.
    const id = await transport.send({ v: 1, kind: 'front', message: auth, sig, kit }).catch((e) => {
      if (!(e && e.gaveUp)) throw e;
      out(`${e.message}; no early front this time: the usual way`);
      return null;
    });
    if (id) out(`front offer to ${quote ? `the fronter ${offerTo}` : 'the house fronter'} (id ${id}), before any proof: it pays ${confs === 0 ? 'as soon as your payment is in our chain\'s mempool (our house-mined test chain only)' : `once our chain has ${confs} blocks on your payment`}`);
    const t3 = Date.now();
    let holder = me;
    for (let i = 0; id && holder.toLowerCase() === me.toLowerCase(); i++) {
      await sleep(1000);
      holder = sdk.decodeAddress(await read(cfg.escrow, 'payoutHolder', { fillId }));
      if (holder.toLowerCase() !== me.toLowerCase() || i % 5 !== 4) continue;
      // No early front by the time a final checkpoint covers the payment: the usual way.
      cp = await finalAbove(anchorFloor());
      if (cp && cp.height >= need) break;
      if (Date.now() - t3 > 90 * 60000) throw new Error('no front and no final checkpoint in 90 minutes');
    }
    if (holder.toLowerCase() !== me.toLowerCase()) {
      const after = await balance();
      timing.front_s = (Date.now() - t3) / 1000;
      timing.early = confs;
      await check('entry', `test zZEC received early: the house fronter checked the payment on its own node (${confs === 0 ? 'in its mempool, 0 confirmations' : `${confs} confirmations`}), its opening and receiver, and bought the payout before any proof`,
        after > before && after - before >= minOut && holder.toLowerCase() === offerTo.toLowerCase(),
        `${zz(after - before)} test zZEC (payout ${zz(toHolder)}); the fronter ${holder}; ${timing.front_s.toFixed(0)} s after the offer`);
      out(`received ${zz(after - before)} test zZEC: the house bought your payout ${confs === 0 ? 'as soon as our chain had your payment' : `after ${confs} blocks`}`);
      E.fronted = { fillId, got: String(after - before), toHolder: String(toHolder), fronter: holder, early: true };
      setStep('s-entry', 'done', 'zZEC received');
      trip('trip-entry', 4, { done: true, result: `${zz(after - before)} test zZEC in your address` });
      $('pay-what').textContent = `Paid from this tab: ${zz(f.amount)} shielded test ZEC to the provider's receiver ${f.leafIndex}, and paid to you by the house ${confs === 0 ? 'as soon as our chain had it' : `after ${confs} blocks on our chain`}. The proof that you paid (Lane P) follows: this tab makes it while it stays open, otherwise the house makes it.`;
      $('zweb-out').textContent = `done: ${zz(after - before)} test zZEC in your address. This tab proves your payment for the house once our chain's checkpoint is final; you can close it, and the house proves it then.`;
      E.handing = handProof({ fillId, f, need, dispute, tag: p.tag, me }).catch((e) => report({ section: 'entry', handed: false, how: String((e && e.message) || e) }));
      await refreshMine();
      return;
    }
    if (id) out('no early front before a final checkpoint covered the payment: the usual way');
  }
  // On the test network a checkpoint is final only after the light client's challenge window
  // (1200 s), so the wait is said in minutes there, not in the local tests' seconds.
  const long = dev ? null : await finalWait().catch(() => null);
  trip('trip-entry', 2, { wait: long ? { line: `waiting for a final checkpoint of our chain on Base: ${long}` } : 'anchor' });
  setStep('s-entry', 'wait', long ? `waiting until the payment is final, ${long}` : 'waiting until the payment is final');
  // Up to 90 minutes by the clock: at the proof of concept's 25 s blocks and 20-minute window the
  // wait is 35 to 56 minutes from the block (W7), past the 30 that 900 looks used to allow.
  for (const until = Date.now() + 90 * 60000; Date.now() < until && !(cp && cp.height >= need);) {
    cp = await finalAbove(anchorFloor());
    if (!(cp && cp.height >= need)) await sleep(2000);
  }
  if (!(cp && cp.height >= need)) throw new Error(`no final checkpoint at or above Zcash height ${need} in 90 minutes`);
  await zcUntil((m) => m.state.scanned >= cp.height, 900000);
  timing.anchor_s = (Date.now() - t1) / 1000;
  out(`anchor: checkpoint ${cp.id} at Zcash height ${cp.height} (final on the light client)`);

  // The Lane P proof, in the tab.
  trip('trip-entry', 2, { wait: 'lanep' });
  const stop2 = ticker('zweb-out', 'proving in this tab that you paid (Lane P)');
  let c;
  try {
    c = await zcAsk({ cmd: 'claim', height: cp.height, root: cp.root }, 'claimed', 900000);
  } finally {
    stop2();
  }
  timing.lanep = { key_ms: c.key_ms, prove_ms: c.prove_ms, proof_bytes: c.proof_bytes };
  await check('entry', 'the Lane P proof built in the tab: the anchor root the light client holds equals the tab\'s own tree root at that height', /^0x[0-9a-f]+$/.test(c.data),
    `checkpoint ${cp.id} at ${cp.height}; proving key ${c.key_ms} ms, proof ${c.prove_ms} ms, ${c.proof_bytes} bytes; tag ${c.tag}`);

  // The claim. W5a (F30): the tab hands its claim kit (the signed ClaimIntent, the Lane P data
  // and the payer's dispute record) to the house executor, the fill's sponsor, which claims
  // within its head start with the bonds it posted at the reserve. Only if no claim is posted by
  // the end of the head start does the tab fall back to claimWithSig, which forfeits the
  // sponsor's bonds and posts fresh ones.
  const grace = await word(cfg.escrow, 'claimGrace');
  const dataHash = sdk.keccak256(c.data);
  const share = await small(cfg.escrow, 'premiumShareBps', 16);
  const dispute = { fillId, lane: 1, tag: c.tag, txid: p.txid, index: p.action, opening: p.opening };
  const signClaim = async () => {
    // claimAll: the executor of a claim intent also finalizes, and prices both (estimate +
    // FINALIZE_GAS, executor.rs); a maxFee for the claim alone was refused on 2026-12-08 ("needs a
    // fee of 65305 tzat … maxFee is 52940").
    const quote = sdk.feeQuote(sdk.feeGas().claimAll, await gasPrice(), share, String(f.amount));
    if (quote.maxFee === null) throw new Error('no executor would take this claim at today\'s gas price');
    const nonce = await freeNonce(me);
    const req = { domain: { chainId: cfg.chainId, verifyingContract: cfg.escrow }, message: { fillId, checkpointId: cp.id, lane: 1, paymentTag: c.tag, dataHash, ...intentFields(quote, nonce, (await now()) + 600) }, data: c.data };
    const envelope = await S.signer.signEnvelope('ClaimIntent', req);
    const checked = sdk.verifyEnvelope(envelope, cfg.chainId, cfg.escrow, await now());
    await check('entry', `ClaimIntent signed (${S.signer.kind}) with the Lane P data; the SDK verifies the envelope`, checked.signer === me && checked.kind === 'claim', checked.digest);
    return envelope;
  };
  setStep('s-entry', 'wait', 'claiming');
  trip('trip-entry', 3, { wait: 'claim' });
  const t2 = Date.now();
  const kitItem = { ...itemFromEnvelope(await signClaim()), kind: 'kit', dispute };
  const kitId = await transport.send(kitItem);
  out(`claim kit: handed to ${transport.name} (${kitId}); the sponsor claims within its head start`);
  if (transport.seal) {
    const l = transport.seal.last;
    await check('entry', 'the claim kit (with the payment\'s opening) left the tab sealed to the house\'s hybrid key (X25519 + ML-KEM-768); the endpoint opened and stored it', !!l && l.sealed > l.plain && /^kit-/.test(kitId),
      `${l && l.plain} B of JSON as a ${l && l.sealed} B box to key ${transport.seal.keyId}`);
  }
  // Wait for the sponsor's claim until its head start ends (fallbackOpensAt), and in any case
  // KIT_WAIT_S after the kit left: a resumed fill hands its kit after the head start ended
  // (resume.js claimStep).
  const kitAt = Date.now();
  let f2 = null;
  let opens = 0n;
  for (let i = 0; i < 900; i++) {
    f2 = sdk.decodeFill(await read(cfg.escrow, 'getFill', { fillId }));
    if (f2.claimStatus === 'None') opens = await word(cfg.escrow, 'fallbackOpensAt', { fillId });
    const step = claimStep(f2, { opens, chainNow: await now(), sinceKit: (Date.now() - kitAt) / 1000 });
    if (step !== 'wait') break;
    $('zweb-out').textContent = opens > 0n
      ? `the house is claiming for you with the kit; if it has not by ${new Date(Math.max(Number(opens) * 1000, kitAt + KIT_WAIT_S * 1000)).toISOString().slice(11, 19)} (UTC), this tab claims itself`
      : `waiting for the house to claim for you (after the first final checkpoint above Zcash height ${f.hProof})`;
    await sleep(1000);
  }
  let claimTx;
  // The house claimed for you: words, and no fallback (BadStatus on 2026-12-08 for fill 189,
  // which the house had claimed while the tab fell back).
  const houseClaimed = async () => {
    const said = claimedWords(await challengeWindowS());
    out(said);
    $('zweb-out').textContent = said;
    setStep('s-entry', 'wait', 'claimed by the house');
    trip('trip-entry', 3, { wait: true, words: `[x] reserved   [x] paid   [x] proven   [>] received: ${said}` });
    E.claim = { tx: null, by: f.filler, fallback: false, sponsor: f.filler, late: true };
    await refreshMine();
  };
  if (f2.claimStatus === 'None') {
    // Before any fallback, the fill's status once more: the house may have claimed meanwhile.
    f2 = sdk.decodeFill(await read(cfg.escrow, 'getFill', { fillId }));
    if (claimStep(f2, { opens, chainNow: await now(), sinceKit: KIT_WAIT_S }) === 'claimed') {
      await houseClaimed();
      return;
    }
    // The fallback: the head start passed, and the house held the kit KIT_WAIT_S, without a claim.
    out(`no claim from the house ${Math.round((Date.now() - kitAt) / 1000)} s after the kit and past its head start: the fallback claim (claimWithSig) forfeits its bonds`);
    let rc;
    try {
      rc = await viaExecutor(itemFromEnvelope(await signClaim()), out);
    } catch (e) {
      // Refused as BadStatus (or anything else) while the house's claim landed: say so, no error.
      const again = sdk.decodeFill(await read(cfg.escrow, 'getFill', { fillId }));
      if (claimStep(again, { opens, chainNow: await now(), sinceKit: KIT_WAIT_S }) === 'claimed' || isBadStatus(e)) {
        await houseClaimed();
        return;
      }
      throw e;
    }
    claimTx = rc.transactionHash;
    f2 = sdk.decodeFill(await read(cfg.escrow, 'getFill', { fillId }));
  }
  timing.claim_s = (Date.now() - t2) / 1000;
  const ev = (await escrowEvents()).filter((e) => e.fillId === fillId);
  const posted = ev.find((e) => e.event === 'ClaimPosted');
  const fb = ev.find((e) => e.event === 'FallbackClaimed');
  const by = posted ? (await rpc('eth_getTransactionReceipt', [posted.tx])).from : null;
  E.claim = { tx: posted && posted.tx, by, fallback: !!fb, sponsor: f.filler };
  await check('entry', 'the sponsor claims with the tab\'s kit within its head start (ClaimPosted Lane P with the tab\'s tag, sent by the house executor; no fallback claim; claim Pending)',
    !!posted && !fb && !claimTx && by && by.toLowerCase() === f.filler.toLowerCase() && posted.lane === 1 && posted.paymentTag === c.tag && f2.claimStatus === 'Pending',
    `${posted && posted.tx} from ${by}; ${fb ? 'FALLBACK claimWithSig' : 'no fallback'}; claims close ${grace} s after the first final checkpoint above hProof; posted ${timing.claim_s.toFixed(0)} s after the kit`);
  out(`claim posted by the sponsor (Lane P), pending its challenge window: ${posted && posted.tx}`);

  // The front: the payout sold now for test zZEC, with the dispute record for the fronter.
  const amounts = sdk.decodeWords(await read(cfg.escrow, 'settlementAmounts', { fillId }));
  const toHolder = BigInt(amounts[0]);
  if (E.quote) {
    // The payout the tab showed before signing (tripQuote), against the escrow's.
    const est = BigInt(E.quote.payout);
    const off = est > toHolder ? est - toHolder : toHolder - est;
    await check('entry', 'before signing, the tab said what you receive and the fee share ("you receive about … (fees about …% of the amount, …)"); the payout it expected is within 1% of the amount of the escrow\'s settlementAmounts',
      /^you receive about [0-9.]+ test zZEC \(fees about [0-9.]+% of the amount, plus our chain's [0-9.]+ test ZEC network fee\)$/.test(E.quote.line) && off * 100n <= BigInt(E.quote.amount),
      `"${E.quote.line}"; expected ${zz(est)}, the escrow pays ${zz(toHolder)} to the holder`);
  }
  // Open fronting: addressed to the cheapest live 'final' quote, else open (fronter 0) at 90 % as before.
  const tNow = await now();
  const quote = pickQuote(transport.quotes ? await transport.quotes() : [], { chainId: cfg.chainId, escrow: cfg.escrow, tier: 'final', payout: toHolder, now: tNow });
  const minOut = quote ? quote.minOut : (toHolder * 90n) / 100n;
  if (quote) out(`front quotes: the lowest for your posted claim is ${quote.bps} bps (${(quote.bps / 100).toFixed(2)}% of the payout), from ${quote.fronter}`);
  const fnonce = BigInt(rand32()) >> 8n;
  const auth = { fillId, holder: me, fronter: quote ? quote.fronter : ZERO, asset: cfg.zzec, minOut: String(minOut), nonce: String(fnonce), deadline: String(tNow + 900) };
  const sig = await S.signer.signTypedData('Front', { domain: { chainId: cfg.chainId, verifyingContract: cfg.escrow }, message: auth });
  const kit = { v: 1, fillId, checkpointId: Number(cp.id), lane: 1, paymentTag: c.tag, data: c.data, dispute: frontRecord(dispute, p) };
  await check('entry', 'the front offer\'s kit carries the payer\'s dispute record with its receiver leaf (v2: the opening, the leaf\'s salt and path), so a fronter without the LP\'s receivers file can check it against the order\'s root',
    kit.dispute.v === 2 && /^[0-9a-f]{128}$/.test(kit.dispute.opening) && /^[0-9a-f]{64}$/.test(kit.dispute.recvSalt) && kit.dispute.recvPath.length === 8 && kit.dispute.recvPath.every((h) => /^[0-9a-f]{64}$/.test(h)),
    `record v${kit.dispute.v}, ${kit.dispute.recvPath ? kit.dispute.recvPath.length : 0} path nodes; sealed with the offer`);
  const before = await balance();
  // Not taken for a minute (503 chain_unavailable, retried by the transport): no fast payout this
  // time, the claim settles to you; never the end of the run.
  const id = await transport.send({ v: 1, kind: 'front', message: auth, sig, kit }).catch((e) => {
    if (!(e && e.gaveUp)) throw e;
    out(`${e.message}; no fast payout offered this time`);
    return null;
  });
  if (id) out(`front offer: sent to ${transport.name} (id ${id}); at least ${zz(minOut)} of the ${zz(toHolder)} payout`);
  setStep('s-entry', 'wait', 'paying you');
  trip('trip-entry', 3, { wait: 'front' });
  const t3 = Date.now();
  let holder = me;
  for (const until = t3 + FRONT_WAIT_S * 1000; id && holder.toLowerCase() === me.toLowerCase() && Date.now() < until;) {
    await sleep(1000);
    holder = sdk.decodeAddress(await read(cfg.escrow, 'payoutHolder', { fillId }));
  }
  if (holder.toLowerCase() === me.toLowerCase()) {
    await noFront({ fillId, f, me, out, timing, t3 });
    return;
  }
  const after = await balance();
  timing.front_s = (Date.now() - t3) / 1000;
  await check('entry', 'test zZEC received: the house fronter checked the claim (the Lane P proof) and the payer\'s opening, and bought the payout', holder.toLowerCase() !== me.toLowerCase() && after > before && after - before >= minOut,
    `${zz(after - before)} test zZEC to ${me} (payout ${zz(toHolder)}); the fronter ${holder}; ${timing.front_s.toFixed(0)} s after the offer`);
  out(`fast payout: received ${zz(after - before)} test zZEC, the fronter bought your payout`);
  E.fronted = { fillId, got: String(after - before), toHolder: String(toHolder), fronter: holder };
  setStep('s-entry', 'done', 'zZEC received');
  trip('trip-entry', 4, { done: true, result: `${zz(after - before)} test zZEC in your address` });
  $('pay-what').textContent = `Paid from this tab: ${zz(f.amount)} shielded test ZEC to the provider's receiver ${f.leafIndex}, proven in this tab (Lane P), claimed by the house for you, and paid to you now by the house.`;
  $('zweb-out').textContent = `fast payout: ${zz(after - before)} test zZEC in your address now; a fronter bought your claim's payout. It collects the claim later, once the time to object to it (the challenge window) has passed.`;
  await refreshMine();
}

/** The payer's dispute record for a front offer's kit (PQ15, v2): the payment's opening plus its
 *  receiver leaf's salt and path (from the tab's payment, `pay_fill`'s recv_salt and recv_path).
 *  A fronter buys a pending Lane P claim only once the opening holds against the claim's
 *  statement, receiver leaf included; with a v1 record it must find the order's receivers file
 *  itself, and the house fronter holds only some LPs' files (the founder's run of 2026-12-07:
 *  "shielded fill without the payer's dispute opening", so no fast payout). The fronter checks
 *  the path against the order's recvRoot on chain: it trusts nothing more than before. A kit for
 *  the sponsor (kind 'kit') keeps v1: the endpoint takes exactly the six fields there. */
function frontRecord(dispute, p) {
  if (!(typeof p.recv_salt === 'string' && Array.isArray(p.recv_path))) return dispute;
  return { ...dispute, v: 2, recvSalt: p.recv_salt, recvPath: p.recv_path };
}

/** W7b: after an early front, while this tab stays open: wait for a final checkpoint that covers
 *  the payment, prove Lane P here, and hand the claim kit (a signed ClaimIntent, never executed,
 *  plus the dispute record) to the house executor's endpoint, which passes it to the fronter, the
 *  fill's claimant now. If the tab closes first, the house proves from the opening it holds.
 *  Reported as information, not as a check: the house's own proof is the fallback. */
async function handProof({ fillId, f, need, dispute, tag, me }) {
  const t1 = Date.now();
  let cp = null;
  for (const until = Date.now() + 90 * 60000; Date.now() < until && !(cp && cp.height >= need);) {
    cp = await finalAbove(need - 1);
    if (!(cp && cp.height >= need)) await sleep(5000);
  }
  if (!(cp && cp.height >= need)) throw new Error(`no final checkpoint at or above Zcash height ${need} in 90 minutes`);
  await zcUntil((m) => m.state.scanned >= cp.height, 900000);
  const anchor_s = (Date.now() - t1) / 1000;
  const c = await zcAsk({ cmd: 'claim', height: cp.height, root: cp.root }, 'claimed', 900000);
  if (c.tag !== tag) throw new Error('the proof\'s tag is not the payment\'s');
  const share = await small(cfg.escrow, 'premiumShareBps', 16);
  const quote = sdk.feeQuote(sdk.feeGas().claimAll, await gasPrice(), share, String(f.amount));
  if (quote.maxFee === null) throw new Error('no fee quote for the claim intent');
  const req = { domain: { chainId: cfg.chainId, verifyingContract: cfg.escrow }, message: { fillId, checkpointId: cp.id, lane: 1, paymentTag: c.tag, dataHash: sdk.keccak256(c.data), ...intentFields(quote, await freeNonce(me), (await now()) + 600) }, data: c.data };
  const envelope = await S.signer.signEnvelope('ClaimIntent', req);
  const id = await transport.send({ ...itemFromEnvelope(envelope), kind: 'kit', dispute });
  $('zweb-out').textContent = `done. This tab proved your payment (Lane P) and handed the proof to the house (${id}), which claims with it.`;
  await report({ section: 'entry', handed: true, how: `kit ${id}: checkpoint ${cp.id} at ${cp.height}, ${anchor_s.toFixed(0)} s after the front, proof ${c.prove_ms} ms` });
}

// ------------------------------------------------------------------ the bridge back, resumed

// A bridge back outlives its tab (the founder's test of 2026-12-08: a reload after paying fill
// 172 left "finding an LP", an empty amount and no claim). Nothing is stored (build.py --check):
// after a reload, or words restored in another tab, the fills come back from the escrow
// (refreshMine) and the payment from the wallet's scan (resume.js payCandidates, then the
// worker's findfill with the account's outgoing viewing key). Then, for the newest entry fill
// of this key still reserved without a claim (resume.js resumeDecision):
// - paid from this key: prove it here (Lane P) and claim, as if the tab had never closed;
// - not paid, the pay window open: "pay the LP from this tab", with the fill's amount;
// - not paid by its pay-by height: said, with what happens to the reservation; nothing to do.
// The guided card and the advanced step read the same R and drive the same functions.
const R = { fills: [], offered: null, running: null, done: new Set(), checked: new Set(), paid: new Set() };
const backOnce = oneAtATime();
let backBusy = false;

/** The bridge back's log lines (the advanced step's #entry-out), appended. */
function entryLog() {
  const lines = $('entry-out').textContent ? $('entry-out').textContent.split('\n') : [];
  return (l) => {
    lines.push(l);
    $('entry-out').textContent = lines.join('\n');
  };
}

/** The bridge back's button, guided or advanced: a resumed fill's payment if one is offered,
 *  else a new reserve. One at a time (BUG 2 of 2026-12-08: two presses signed two reserves): a
 *  second press while one runs waits for it and signs nothing. */
function backAction() {
  return backOnce(async () => {
    backBusy = true;
    $('b-entry').disabled = true;
    try {
      if (R.offered && R.offered.decision === 'pay') await resumePay();
      else await entry();
    } finally {
      backBusy = false;
      $('b-entry').disabled = false;
      entryGate();
    }
  }, () => entryLog()('a bridge back from this tab is on its way already: waiting for it, nothing signed again'));
}

/** The order's published receivers and the fill's binding, as the payment and its proof need. */
async function fillContext(fillId, orderId) {
  const os = sdk.decodeOrder(await read(cfg.escrow, 'getOrder', { orderId }), await now());
  const rr = await fetch(`/receivers/${os.recvRoot}.json`);
  if (!rr.ok) throw new Error(`the LP's receivers for ${short(os.recvRoot)} are not published (${rr.status})`);
  return { os, receivers: await rr.text(), binding: sdk.decodeBytes32(await read(cfg.escrow, 'fillBinding', { fillId })) };
}

/** Looks at this key's entry fills once the wallet has scanned to the tip (refreshMine and each
 *  scan call it): the newest one still reserved without a claim, not driven by this tab, is
 *  resumed. Quiet when there is nothing to do. */
function resumeCheck() {
  if (!(zcOn() && cfg.receivers && S.signer && Z.last && Z.state) || backBusy || R.running || G.busy) return;
  const me = S.signer.address;
  const next = R.fills.filter((x) => x.f.status === 'Reserved' && x.f.claimStatus === 'None' && !R.done.has(x.fillId) && !R.checked.has(x.fillId)
    && x.f.beneficiary.toLowerCase() === me.toLowerCase()).sort((a, b) => Number(b.fillId) - Number(a.fillId))[0];
  if (!next) return;
  R.checked.add(next.fillId);
  R.running = resumeFill(next).catch((e) => fail(e)).finally(() => {
    R.running = null;
  });
}

/** One fill, resumed (see above). Returns the decision. */
async function resumeFill({ fillId, orderId, f }) {
  const me = S.signer.address;
  const out = entryLog();
  const holder = sdk.decodeAddress(await read(cfg.escrow, 'payoutHolder', { fillId }));
  const sold = holder.toLowerCase() !== me.toLowerCase();
  const cands = payCandidates(Z.state.notes, f);
  let found = { found: false };
  if (cands.length && !sold) {
    const ctx = await fillContext(fillId, orderId);
    found = await zcAsk({ cmd: 'findfill', candidates: cands, receivers: ctx.receivers, recvRoot: ctx.os.recvRoot, leaf: f.leafIndex, amount: Number(f.amount), binding: ctx.binding }, 'foundfill', 900000);
  }
  const closed = BigInt(sdk.decodeWord(await ethCall(cfg.escrow, selector('claimsClosed(uint256)') + uintArg(fillId)))) !== 0n;
  const decision = resumeDecision(f, { paid: found.found, zTip: Z.state.scanned, sold, closed });
  if (found.found) R.paid.add(fillId);
  await report({ section: 'resume', check: `fill ${fillId}: ${decision}`, ok: true, how: `candidates ${cands.length}, found ${!!found.found}, our chain at ${Z.state.scanned}, hPay ${f.hPay}`, decision, fillId, found: !!found.found });
  if (!decision) return null;
  S.fill = { fillId, orderId, f };
  R.offered = { fillId, orderId, f, decision };
  $('i-entry').value = zz(f.amount).replace(/0+$/, '').replace(/\.$/, '');
  E.quote = null; // the quote before signing belongs to a reserve made in this tab
  trip('trip-entry', decision === 'prove' ? 2 : decision === 'claimed' ? 3 : 1, { wait: decision === 'prove' || decision === 'claimed', words: resumeWords(decision, f) });
  $('pay-what').textContent = resumeText(R.offered);
  if (G.on) guide();
  if (decision === 'claimed') {
    out(`fill ${fillId}: ${sold ? 'its payout was bought by a fronter; the house proves your payment from the record it holds' : 'its claim is posted'}`);
    setStep('s-entry', 'wait', sold ? 'paid to you; the house proves it' : 'claim posted');
    R.done.add(fillId);
    return decision;
  }
  if (decision === 'closed') {
    out(`fill ${fillId}: paid (transaction ${short(found.txid)}), but claims on it closed before one was posted`);
    setStep('s-entry', 'bad', 'claims closed');
    R.done.add(fillId);
    return decision;
  }
  if (decision === 'lapsed') {
    out(`fill ${fillId}: not paid by Zcash height ${f.hPay}; the reservation lapses`);
    setStep('s-entry', 'bad', 'not paid in time');
    R.done.add(fillId);
    return decision;
  }
  if (decision === 'pay') {
    out(`fill ${fillId}: reserved for you, not paid yet: pay the LP by Zcash height ${f.hPay} (our chain is at ${Z.state.scanned})`);
    setStep('s-entry', 'now', `fill ${fillId}: pay the LP`);
    entryGate();
    return decision;
  }
  // Paid from this key: the payment was found again; prove it and claim.
  E.resumed = { fillId, txid: found.txid, height: found.height, candidates: cands.length, at: Date.now() };
  out(`fill ${fillId}: your payment found again in transaction ${short(found.txid)} (mined at Zcash height ${found.height}): proving it in this tab`);
  setStep('s-entry', 'wait', 'paid: proving');
  R.done.add(fillId);
  await backOnce(async () => {
    backBusy = true;
    try {
      await entryAfterPay(out, found);
      R.offered = null;
      G.back = true;
    } finally {
      backBusy = false;
      if (G.on) guide();
    }
  });
  return decision;
}

/** TEST ONLY: what a reload loses, lost in place (the guided gate's reload-after-pay step): the
 *  wallet worker with the payment and its tracked output, the fill this tab drove, the bridge
 *  back's state and its amount; then the wallet opens again from the words, as after a reload. */
async function simulateReload() {
  E.simReload = 'reloaded';
  Z.worker.terminate();
  Z.worker = null;
  Z.last = null;
  Z.state = null;
  Z.waiters.length = 0;
  S.fill = null;
  R.done.clear();
  R.checked.clear();
  R.offered = null;
  trip('trip-entry', 0);
  setStep('s-entry', 'now');
  $('i-entry').value = '';
  $('entry-out').textContent = '';
  zcOpen(Z.birthday);
}

/** The bridge back after a reload: pays the offered fill from this tab, then proves and claims. */
async function resumePay() {
  const { fillId, orderId, f } = R.offered;
  // Looked at again just before paying: a payment mined since the offer is not paid twice.
  const cands = Z.state ? payCandidates(Z.state.notes, f) : [];
  if (cands.length) {
    const ctx = await fillContext(fillId, orderId);
    const again = await zcAsk({ cmd: 'findfill', candidates: cands, receivers: ctx.receivers, recvRoot: ctx.os.recvRoot, leaf: f.leafIndex, amount: Number(f.amount), binding: ctx.binding }, 'foundfill', 900000);
    if (again.found) {
      R.offered = null;
      R.checked.delete(fillId);
      throw new Error(`fill ${fillId} is paid already (transaction ${short(again.txid)}): not paid twice; this tab proves that payment now`);
    }
  }
  S.fill = { fillId, orderId, f };
  R.done.add(fillId);
  await entryJoin(entryLog());
  R.offered = null;
}

/** The step's explanation for a resumed fill, the same words in both views. */
function resumeText(r) {
  const { fillId, f, decision } = r;
  const amt = zz(f.amount);
  if (decision === 'prove') return `Fill ${fillId}: you paid the LP ${amt} shielded test ZEC from these words before this tab was reloaded. This tab found that payment again on our chain and now proves it (Lane P); the house then claims for you and pays you test zZEC. Keep the tab open until it arrives.`;
  if (decision === 'pay') return `Fill ${fillId} is reserved for you: ${amt} test zZEC from the LP once you pay it ${amt} shielded test ZEC, from this tab, by Zcash height ${f.hPay}. Press "pay the LP from this tab"; then this tab proves your payment and the house pays you. If you paid it from another tab a moment ago, wait for the next block of our chain instead: this tab finds a payment once a block holds it.`;
  if (decision === 'lapsed') return `Fill ${fillId} was reserved for you, but nothing was paid for it by Zcash height ${f.hPay}, so no ZEC left your wallet for it. The reservation lapses: once its claim window closes, anyone can release the fill; its test zZEC go back to the LP's order, and the bonds posted with the reserve (the house's, as the fill's sponsor) are forfeited. Nothing to do here; a new bridge back starts with a new reserve.`;
  if (decision === 'closed') return `Fill ${fillId}: you paid the LP ${amt} shielded test ZEC from these words, but claims on this fill closed before one was posted (the proof is made in the tab, and no tab was open to make it in time). The escrow takes no claim after that: the fill is released, its test zZEC go back to the LP's order, and the bonds posted with the reserve are forfeited; the payment stays with the LP. Nothing to do here.`;
  return `Fill ${fillId}: paid, and its claim (or its payout) is with the house already. Your activity below follows it.`;
}

// The policy requires Trusted Types for script URLs where the browser enforces them: one policy
// that admits the builder's worker file and nothing else.
const tt = window.trustedTypes && window.trustedTypes.createPolicy('p00rtal-app', {
  createScriptURL: (u) => {
    if (u !== 'zweb-worker.js' && u !== 'zc-worker.js' && u !== 'pool-worker.js') throw new Error(`script URL ${u} is not allowed`);
    return u;
  },
});
const workerUrl = (u) => (tt ? tt.createScriptURL(u) : u);

async function practicePayment() {
  if (!S.words) throw new Error('make or restore your words first');
  const seed = sdk.seedBytes(S.words.join(' '));
  const t0 = Date.now();
  const line = (s) => {
    $('zweb-out').textContent = s;
  };
  const tick = setInterval(() => {
    const s = Math.round((Date.now() - t0) / 1000);
    line(`proving a practice payment · about a minute on this device · ${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`);
  }, 1000);
  try {
    const w = new Worker(workerUrl('zweb-worker.js'), { type: 'module' });
    const r = await new Promise((resolve, reject) => {
      w.onmessage = (e) => {
        if (e.data.stage === 'done') resolve(e.data);
        else if (e.data.stage === 'error') reject(new Error(e.data.error));
      };
      w.onerror = (e) => reject(new Error(e.message || 'the builder worker failed'));
      w.postMessage(seed, [seed.buffer]);
    });
    w.terminate();
    clearInterval(tick);
    line(`built in this tab: a ${r.tx_bytes}-byte shielded transaction, fee ${r.fee} zat, txid ${short(r.txid)}; proving key ${(r.key_ms / 1000).toFixed(1)} s, proof and signatures ${(r.prove_sign_ms / 1000).toFixed(1)} s. A practice note, so it is not sent.`);
    await check('zcash', 'the browser builder (p00r-zweb) builds, proves and signs a payment from the visitor\'s words in a worker (practice note; not sent)', r.tx_bytes > 0 && /^[0-9a-f]{64}$/.test(r.txid), `key ${r.key_ms} ms, prove+sign ${r.prove_sign_ms} ms, ${r.tx_bytes} bytes`);
  } finally {
    clearInterval(tick);
    if (seed.byteLength) seed.fill(0); // already moved to the worker (and wiped there) when transferred
  }
}

// ------------------------------------------------------------------ the Zcash wallet (W2, W3)

const zec = zz; // ZEC has 8 decimals too
const zcOn = () => !!(cfg && cfg.zc && PINS['pkg/zweb/p00r_zweb_bg.wasm']);
// How often the wallet looks for new blocks: 5 s unless config.json says (W7: our chain's blocks
// come every 25 s, so a 10 s look added 5 s on average to each payment the visitor waits for).
const zcPoll = () => cfg.zcPoll || 5;
// The fill binding of the practice fill payment: a fixed test value (a real fill's comes from the escrow).
const PRACTICE_BINDING = '42'.repeat(32);
const PRACTICE_ZAT = 100000; // 0.001 test ZEC

/** Resolves when the worker next posts a message of `type` that `pred` accepts. */
function zcNext(type, pred = () => true, timeoutMs = 600000) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`no ${type} from the wallet in ${timeoutMs / 1000} s`)), timeoutMs);
    Z.waiters.push({ type, pred, resolve: (m) => { clearTimeout(t); resolve(m); } });
  });
}

function zcOpen(birthday) {
  if (Z.worker) Z.worker.terminate();
  Z.address = null;
  Z.state = null;
  Z.seen.clear();
  setStep('k-zc', 'wait', 'deriving');
  const w = new Worker(workerUrl('zc-worker.js'), { type: 'module' });
  Z.worker = w;
  w.onmessage = (e) => zcMessage(e.data).catch(fail);
  w.onerror = (e) => fail(new Error(e.message || 'the wallet worker failed'));
  const seed = sdk.seedBytes(S.words.join(' '));
  w.postMessage({ cmd: 'open', seed, birthday }, [seed.buffer]);
}

async function zcMessage(m) {
  if (m.type === 'opened') {
    Z.address = m.address;
    Z.birthday = m.birthday;
    Z.chunk = m.chunk;
    const a = m.address;
    const box = $('zc-addr');
    box.replaceChildren(el('span', a), el('br'), el('span', 'check by eye: '), el('b', a.slice(0, 8)), el('span', ' … '), el('b', a.slice(-8)));
    $('zc-bday').textContent = `birthday height ${m.birthday} (our chain's tip was ${m.tip}); a scan starts at block ${Math.floor(m.birthday / m.chunk) * m.chunk}, the start of its ${m.chunk}-block chunk`;
    $('birthday').textContent = `birthday height: ${m.birthday}. Write it under the words: a scan from it finds your notes after a reload.`;
    showViewingKey(m);
    setStep('k-zc', 'wait', 'scanning');
    renderTargets();
    Z.worker.postMessage({ cmd: 'sync' });
    // The joined entry proves twice (the payment, then the claim): both keys are built now, while
    // the visitor writes the words down (design §2.3), after the first scan, so the balance
    // shows without waiting for them (W7).
    if (cfg.receivers) Z.worker.postMessage({ cmd: 'warm' });
    Z.worker.postMessage({ cmd: 'watch', seconds: zcPoll() });
  } else if (m.type === 'progress') {
    Z.progress = m;
    $('zc-news').textContent = `scanning our chain · block ${m.scanned} of ${m.tip}`;
    holdsDraw();
  } else if (m.type === 'synced') {
    Z.scans.push(m.scan);
    Z.last = m;
    zcRender(m);
    resumeCheck();
  } else if (m.type === 'foundfill') {
    zcRender({ state: m.state, tip: m.state.scanned });
  } else if (m.type === 'paid' || m.type === 'paidfill') {
    if (m.type === 'paid') Z.paid = m;
    zcRender({ state: m.state, tip: m.anchor_height });
  } else if (m.type === 'warmed') {
    Z.warmed = m;
  } else if (m.type === 'error') {
    $('zc-news').textContent = `the wallet stopped: ${m.error}`;
    if (m.cmd === 'sync') await report({ section: 'zcash', check: 'a scan failed', ok: false, how: m.error });
    else if (!Z.waiters.length) await fail(new Error(m.error));
  }
  for (const wt of Z.waiters.splice(0)) {
    if (wt.type === m.type && wt.pred(m)) wt.resolve(m);
    else if (m.type === 'error' && wt.type !== 'error') wt.resolve(m);
    else Z.waiters.push(wt);
  }
}

function zcRender(m) {
  const s = m.state;
  Z.state = s;
  setStep('k-zc', 'done', 'watching');
  const box = $('zc-tot');
  box.replaceChildren();
  for (const [label, v] of [['balance, test ZEC', zec(s.total)], ['spendable now', zec(s.spendable)], ['notes', String(s.unspent)], ['scanned to block', String(s.scanned)]]) {
    const d = el('div');
    d.append(el('span', label), el('b', v));
    box.append(d);
  }
  // New notes since the last render: "arrived".
  const fresh = s.notes.filter((n) => !Z.seen.has(`${n.height}/${n.value}/${n.change}`));
  for (const n of fresh) Z.seen.add(`${n.height}/${n.value}/${n.change}`);
  const arrived = fresh.filter((n) => !n.change);
  if (arrived.length && Z.scans.length > 1) {
    Z.arrived.push(...arrived.map((n) => ({ ...n, at: Date.now() })));
    $('zc-news').textContent = `test ZEC arrived: ${arrived.map((n) => `${zec(n.value)} at block ${n.height}`).join(', ')}`;
  } else if (Z.arrived.length) {
    const n = Z.arrived[Z.arrived.length - 1];
    $('zc-news').textContent = `test ZEC arrived: ${zec(n.value)} at block ${n.height} · checked to block ${s.scanned}`;
  } else {
    $('zc-news').textContent = s.total ? '' : `nothing yet: this tab checks our chain every ${zcPoll()} s, and test ZEC sent to your address shows up here`;
  }
  $('zc-notes').tBodies[0].replaceChildren(...(s.notes.length ? s.notes.map((n) => {
    const tr = el('tr');
    const st = n.spent !== null ? `spent at ${n.spent}` : n.pending ? 'spending: sent, not mined yet' : 'yours';
    [String(n.height), n.change ? 'change' : 'received', zec(n.value), st].forEach((v, i) => tr.append(el('td', v, { 'data-h': ['height', 'what', 'test ZEC', 'state'][i], ...(i === 2 ? { class: 'n' } : {}) })));
    return tr;
  }) : [(() => {
    const tr = el('tr');
    tr.append(el('td', 'no notes yet', { colspan: '4' }));
    return tr;
  })()]));
  const fee = 10000;
  const can = cfg.zcHouse && s.notes.some((n) => n.spent === null && !n.pending && n.value >= PRACTICE_ZAT + fee);
  $('b-zcpay').disabled = !can;
  entryGate();
  holdsDraw();
  // The card's spendable line and the bridge back's button follow each scan.
  if (G.on && !G.busy) {
    drawCard();
    markPrimary();
  }
}

async function zcPay() {
  if (!Z.worker || !cfg.zcHouse) throw new Error('no wallet or no house LP address in this build');
  const t0 = Date.now();
  const tick = setInterval(() => {
    const s = Math.round((Date.now() - t0) / 1000);
    $('zcpay-out').textContent = `proving your payment · about a minute on this device · ${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
  }, 1000);
  try {
    $('b-zcpay').disabled = true;
    Z.worker.postMessage({ cmd: 'pay', to: cfg.zcHouse, amount: PRACTICE_ZAT, binding: PRACTICE_BINDING });
    const r = await zcNext('paid');
    if (r.type === 'error') throw new Error(r.error);
    clearInterval(tick);
    const ok = r.sent && r.sent.code === 0;
    $('zcpay-out').textContent = ok
      ? `sent to our chain: ${zec(PRACTICE_ZAT)} test ZEC to the house LP with the fill memo, from your note at block ${r.anchor_height} or before. ${r.tx_bytes} bytes, fee ${zec(r.fee)}, txid ${short(r.txid)}; proving key ${(r.key_ms / 1000).toFixed(1)} s, proof and signatures ${(r.prove_sign_ms / 1000).toFixed(1)} s. It shows as spent here once a block holds it.`
      : `our chain refused it: ${r.sent && r.sent.message}`;
    return r;
  } finally {
    clearInterval(tick);
  }
}

/** Our chain's height for a fill's pay-by: the light-server bridge's tip, else the wallet's scan,
 *  else null (unknown: the fill's words say "pay by", never "lapsed"). */
async function zcHeight() {
  if (!zcOn()) return null;
  const t = await zcTip().then((x) => Number(x.tip), () => null);
  return t !== null && Number.isFinite(t) ? t : Z.state ? Number(Z.state.scanned) : null;
}

async function zcTip() {
  const r = await fetch('/zc/v1/info');
  if (!r.ok) throw new Error(`/zc/v1/info: ${r.status}`);
  return r.json();
}

/** Why a fill was released, in plain words, from the escrow's events about it (the contract's
 *  four ways: expireFill, slashClaim, a voided claim, releaseUnserved). */
function releaseReason(fillId, evs) {
  const of = evs.filter((e) => e.fillId !== undefined && String(e.fillId) === String(fillId));
  const has = (name) => of.some((e) => e.event === name);
  if (has('ReleasedUnserved')) return 'released: the order\'s agent never handed over the receiver to pay, so nothing was paid and the fill went back to its order';
  if (of.some((e) => e.event === 'FillReleased' && e.slashed)) return 'released: the claim was challenged and no proof came in time';
  if (has('ClaimVoided')) return 'released: the same payment had already settled another fill';
  if (!has('ClaimPosted')) return 'released: the claim window closed before a claim was posted';
  if (has('ClaimDropped')) return 'released: its claim was dropped with its checkpoint, and the claim window closed';
  return 'released: the claim did not settle';
}

/** A fill's state in words: reserved (pay by a height, or its claim's state), settled, or
 *  released with the reason. */
function fillWords(f, fillId, evs) {
  if (f.status === 'Released') return releaseReason(fillId, evs);
  if (f.status !== 'Reserved') return f.status.toLowerCase();
  return f.claimStatus === 'None' ? `reserved: pay by Zcash height ${f.hPay}` : `claim ${f.claimStatus.toLowerCase()}`;
}

let mineSeq = 0;
async function refreshMine() {
  if (!S.signer || BigInt(cfg.escrow) === 0n) return; // no escrow in this build (the pools' local test)
  // Reads can overlap (an action's own refresh, the summary's timer): only the latest one started
  // writes the page, so an older read can't put back a stale credit.
  const seq = ++mineSeq;
  const me = S.signer.address;
  const t = await now();
  const rows = [];
  const acts = []; // the same rows for guided mode's "your activity"
  const trips = { open: 0, rows: [], badge: null, settling: [] }; // for "what these words hold"
  const entryFills = []; // this key's entry fills, for the bridge back's resume (R)
  // The tab's key from words made here: nothing before their making (a wallet or restored words
  // may have older history: from the deploy).
  const born = !S.signer.wallet && S.bornAt ? await S.bornAt : null;
  const evs = await escrowEvents(born ?? undefined);
  const myOrders = new Set();
  let zTip; // our chain's height, read once and only for a fill reserved with no claim
  for (const e of evs) {
    if (e.event === 'OrderOpened' && e.order.locker === me) {
      myOrders.add(e.orderId);
      const os = sdk.decodeOrder(await read(cfg.escrow, 'getOrder', { orderId: e.orderId }), t);
      const phase = os.phase.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase();
      rows.push([e.order.direction === 0 ? 'exit order' : 'entry order', short(e.orderId), zz(e.order.amount), `${os.phase}, ${zz(os.available)} available`]);
      acts.push({ k: e.order.direction === 0 ? 'exit' : 'entry', what: e.order.direction === 0 ? `${zz(e.order.amount)} test zZEC → shielded test ZEC` : `entry order of ${zz(e.order.amount)} test zZEC`, id: short(e.orderId), state: phase, block: e.block });
      trips.rows.push(`${e.order.direction === 0 ? 'exit' : 'entry'} order ${short(e.orderId)}: ${phase}`);
      if (os.cancelled) trips.badge ||= `order ${short(e.orderId)}, cancelled`;
      else if (os.phase === 'Open') trips.open++;
    } else if (e.event === 'FillReserved' && (e.beneficiary === me || myOrders.has(e.orderId))) {
      const f = sdk.decodeFill(await read(cfg.escrow, 'getFill', { fillId: e.fillId }));
      const words = fillWords(f, e.fillId, evs);
      if (f.status === 'Settled') trips.badge ||= `fill ${e.fillId}, settled`;
      if (f.status === 'Reserved') trips.open++;
      // Paid but not settled yet (a claim posted, or the payout sold): the badge waits for it.
      if (f.status === 'Reserved' && f.claimStatus !== 'None') trips.settling.push(`${e.beneficiary !== me ? 'exit' : 'entry'} fill ${e.fillId}`);
      if (e.beneficiary !== me) {
        // A fill of the visitor's own exit order: a provider pays shielded test ZEC for it.
        rows.push(['exit fill', `fill ${e.fillId}`, zz(e.amount), words]);
        acts.push({ k: 'fill', what: `${zz(e.amount)} of your exit, paid in shielded test ZEC`, id: `fill ${e.fillId}`, state: words, block: e.block });
        trips.rows.push(`exit fill ${e.fillId}: ${words}`);
        continue;
      }
      entryFills.push({ fillId: e.fillId, orderId: e.orderId, f });
      const holder = sdk.decodeAddress(await read(cfg.escrow, 'payoutHolder', { fillId: e.fillId }));
      const sold = holder.toLowerCase() !== me.toLowerCase() ? '; payout sold to a fronter' : '';
      if (sold && f.status === 'Reserved' && f.claimStatus === 'None') trips.settling.push(`entry fill ${e.fillId}`);
      // Past its pay-by height with no payment found: lapsed, in the escrow's terms (resume.js).
      if (f.status === 'Reserved' && f.claimStatus === 'None' && zTip === undefined) zTip = await zcHeight();
      const st = entryFillState(f, { zTip, paid: R.paid.has(e.fillId) }) || words;
      const said = sold ? 'paid to you' : st.charAt(0).toLowerCase() + st.slice(1);
      rows.push(['entry fill', `fill ${e.fillId}`, zz(e.amount), st + sold]);
      // The guided list's chip keeps the first clause ("lapsed: not paid by Zcash height N"); the table says all.
      acts.push({ k: 'fill', what: `${zz(e.amount)} shielded test ZEC → test zZEC`, id: `fill ${e.fillId}`, state: said.startsWith('lapsed') ? said.split(';')[0] : said, block: e.block });
      trips.rows.push(`entry fill ${e.fillId}: ${said}`);
    } else if (e.event === 'Withdrawn' && e.from === me) {
      rows.push(['withdrawal', short(e.tx), zz(e.zzec), 'done']);
      acts.push({ k: 'withdrawal', what: `withdrew ${zz(e.zzec)} test zZEC`, id: short(e.tx), state: 'done', block: e.block });
    }
  }
  const credit = await word(cfg.escrow, 'zzecCredit', { owner: me });
  const bal = await balance();
  if (seq !== mineSeq || !S.signer || S.signer.address !== me) return;
  R.fills = entryFills;
  resumeCheck();
  await renderActs(acts).catch(() => {});
  if (credit > 0n) rows.push(['credit in the escrow', '', zz(credit), 'yours to withdraw']);
  // Credit from any source (a settled bridge back, a cancelled or expired exit) can be withdrawn,
  // not only credit from a cancel in this tab.
  if ($('b-withdraw')) {
    $('b-withdraw').disabled = credit === 0n;
    why('b-withdraw', credit === 0n ? NO_CREDIT : '');
    // Credit opens the step, so its button is marked where the visitor looks.
    const st = $('s-cancel').querySelector('.st').dataset.s;
    if (credit > 0n && (st === 'todo' || st === 'done')) setStep('s-cancel', 'now', `${zz(credit)} test zZEC to withdraw`);
  }
  rows.push(['your wallet balance', short(me), zz(bal), 'test zZEC']);
  const tb = $('mine').tBodies[0];
  tb.replaceChildren(...rows.map((r) => {
    const tr = el('tr');
    ['what', 'id', 'amount', 'state'].forEach((h, i) => tr.append(el('td', r[i], { 'data-h': h, ...(i === 2 ? { class: 'n' } : {}) })));
    return tr;
  }));
  Object.assign(H, { me, bal, credit, trips, failed: null });
  holdsDraw();
  holdsBadge(me).catch(() => {});
}

/** Guided mode's "your activity": newest first, each with its state and the chain time of its
 *  block (read only while guided mode is on; the advanced table above has no times). */
const blockTimes = new Map();
async function renderActs(acts) {
  const list = $('g-acts');
  if (!acts.length) return;
  const items = [];
  for (const a of [...acts].reverse()) {
    let when = `block ${a.block}`;
    if (G.on) {
      if (!blockTimes.has(a.block)) blockTimes.set(a.block, Number((await rpc('eth_getBlockByNumber', ['0x' + a.block.toString(16), false])).timestamp));
      when = `${new Date(blockTimes.get(a.block) * 1000).toISOString().slice(11, 16)} UTC chain time`;
    }
    const li = el('li', null, { 'data-k': a.k });
    const top = el('span', null, { class: 'act-what' });
    top.append(el('b', a.what), el('span', a.state, { class: 'chip', 'data-s': a.state }));
    li.append(top, el('span', `${a.id} · ${when}`, { class: 'act-sub' }));
    items.push(li);
  }
  list.replaceChildren(...items);
}

// ------------------------------------------------------------------ what these words hold

// The founder's request of 2026-12-07: once words are made or restored, the page shows what they
// hold, row by row as each read finishes, and greys every action not available yet with the
// reason, never hiding it. One record (H), filled by refreshMine (the address's test zZEC, its
// escrow credit, its orders and fills) and holdsBadge (the tester badge), with the wallet in the
// tab (Z.state: shielded test ZEC) and the p00ls' wallet once its view has scanned
// (pools.W.state); one element (#holds), which slots() moves under the guided card and back, so
// both modes show the same rows from the same reads. holdsDraw reads nothing: it draws H.
const H = { me: null, bal: null, credit: null, trips: null, badge: null, asked: null, failed: null };
const NO_CREDIT = 'Nothing to withdraw: credit comes from a cancelled or expired exit, or a bridge back whose claim settled to you.';
const holdRows = new Map();

/** The reason line under button `id` (made the first time it has one): `text`, hidden when empty. */
function why(id, text) {
  const b = $(id);
  let p = $(`${id}-why`);
  if (!p) {
    if (!text) return;
    p = el('p', null, { class: 'why', id: `${id}-why` });
    (b.parentElement.tagName === 'DIV' ? b.parentElement : b).after(p);
  }
  p.textContent = text;
  p.hidden = !text;
}

/** The tester badge's reads for "what these words hold": the badge this address holds, the one
 *  this key signed for, and whether minting is closed. */
async function holdsBadge(me) {
  if (!cfg.badge) return;
  const [held, signed, closed] = await Promise.all([badgeWord('badgeOf(address)', me), badgeWord('badgeBySigner(address)', me), badgeWord('closed()')]);
  if (!S.signer || S.signer.address !== me) return;
  H.badge = { held, signed, closed: closed !== 0n };
  holdsDraw();
}

/** Sets row `key` of the summary (made the first time): its label, its state (reading, done,
 *  off: not in this build or not for these words, later: not in this stage), its value, and its
 *  action, greyed with `no` as the reason when it has one. */
function holdSet(key, label, { s = 'done', v = '', act = null, go = null, no = '' } = {}) {
  let r = holdRows.get(key);
  if (!r) {
    const li = el('li', null, { 'data-k': key });
    r = { li, k: el('span', null, { class: 'h-k' }), v: el('span', null, { class: 'h-v' }), b: el('button', null, { type: 'button', class: 'h-go' }), why: el('p', null, { class: 'why' }), go: null };
    r.b.addEventListener('click', () => r.go && holdsGo(r.go));
    li.append(r.k, r.v, r.b, r.why);
    holdRows.set(key, r);
  }
  if (r.li.parentElement !== $('holds-list')) $('holds-list').append(r.li);
  r.li.dataset.s = s;
  r.li.setAttribute('aria-busy', String(s === 'reading'));
  r.k.textContent = label;
  r.v.textContent = s === 'reading' ? v || 'reading…' : v;
  r.go = go;
  r.b.hidden = !act;
  r.b.textContent = act || '';
  r.b.disabled = !!no || !go;
  r.why.textContent = no;
  r.why.hidden = !no;
}

/** Draws "what these words hold" from H, the wallet in the tab and the p00ls' wallet; greys the
 *  badge's button with its reason too. No reads, except the first refreshMine for a new key. */
/** Why the badge waits after a trip: which fills are paid but not settled, and when they settle
 *  (the founder's test of 2026-12-08: "After a trip…" alone, with fill 171 paid and fill 176
 *  waiting for finality, did not say to come back). */
function badgeWait(settling = []) {
  const base = 'After a trip: the badge needs a settled fill or a cancelled order of this key.';
  if (!settling.length) return base;
  const list = settling.length === 1 ? settling[0] : `${settling.slice(0, -1).join(', ')} and ${settling[settling.length - 1]}`;
  return `${base} ${list[0].toUpperCase()}${list.slice(1)} ${settling.length === 1 ? 'is' : 'are'} paid and settle${settling.length === 1 ? 's' : ''} once the payment is final on our Zcash test chain and the claim's window has passed, usually 20 to 40 minutes after the payment: come back then.`;
}

function holdsDraw() {
  if (!cfg || !$('holds')) return;
  $('holds').hidden = !S.words;
  if (!S.words) return;
  const me = S.signer ? S.signer.address : null;
  if (me && H.asked !== me && BigInt(cfg.escrow) !== 0n) {
    H.asked = me;
    refreshMine().catch(() => {
      H.failed = me;
      holdsDraw();
    });
  }
  const fresh = !!me && H.me === me;
  const reading = { s: 'reading', v: H.failed === me ? 'not read: the chain did not answer; this tab tries again in a minute' : '' };
  const noEvm = G.on ? 'Connect a wallet, or use the key from your words, first.' : 'Choose your EVM side first (step 2).';
  const noKeys = S.saved ? '' : G.on ? 'Save your keys first: type two of your words back.' : 'Save your keys first (step 3).';
  const escrow = BigInt(cfg.escrow) !== 0n;
  const net = netName();

  // test zZEC in the address
  const zl = `test zZEC in your address, ${net}`;
  if (!escrow) holdSet('zzec', zl, { s: 'off', v: 'no bridge in this build' });
  else if (!me) holdSet('zzec', zl, { s: 'off', v: 'no EVM side yet', act: 'bridge out', go: 'out', no: noEvm });
  else if (!fresh) holdSet('zzec', zl, { ...reading, act: 'bridge out', go: 'out', no: 'Waiting for the read.' });
  else if (H.bal === 0n) holdSet('zzec', zl, { v: zz(0n), act: 'get test coins', go: 'coins', no: noKeys });
  else holdSet('zzec', zl, { v: zz(H.bal), act: 'bridge out', go: 'out', no: noKeys || (outServed() ? '' : 'Bridge out is not served by this build: no provider would pay an exit made here.') });

  // credit in the escrow
  const cl = 'credit in the escrow, yours to withdraw';
  if (!escrow) holdSet('credit', cl, { s: 'off', v: 'no bridge in this build' });
  else if (!me) holdSet('credit', cl, { s: 'off', v: 'no EVM side yet', act: 'withdraw', go: 'withdraw', no: noEvm });
  else if (!fresh) holdSet('credit', cl, { ...reading, act: 'withdraw', go: 'withdraw', no: 'Waiting for the read.' });
  else holdSet('credit', cl, { v: `${zz(H.credit)} test zZEC`, act: 'withdraw', go: 'withdraw', no: H.credit === 0n ? NO_CREDIT : '' });

  // shielded test ZEC, from the scan in this tab
  const sl = 'shielded test ZEC, our Zcash test chain';
  const zs = Z.state;
  const spendable = zs ? BigInt(zs.spendable) : 0n;
  if (!zcOn()) holdSet('zec', sl, { s: 'off', v: 'not in this build: the wallet in the tab needs the light-server bridge' });
  else if (!zs) {
    const p = Z.progress;
    holdSet('zec', sl, { s: 'reading', v: p ? `reading… block ${p.scanned} of ${p.tip}` : 'reading…', act: 'bridge back', go: 'back', no: 'Waiting for your wallet in this tab to read our Zcash test chain.' });
  } else {
    const v = `${zec(spendable)} spendable${BigInt(zs.total) !== spendable ? ` of ${zec(zs.total)}` : ''} · ${zs.unspent} note${zs.unspent === 1 ? '' : 's'}`;
    const no = !me ? noEvm : noKeys || (spendable === 0n ? 'No shielded test ZEC in this tab yet: bridge out first; the bridge back pays from it.' : '');
    holdSet('zec', sl, { v, act: 'bridge back', go: 'back', no });
  }

  // notes in the p00ls, once the p00ls' view has scanned for them
  const pl = 'notes in the p00ls';
  let st = null;
  try {
    st = pools && pools.W && pools.W.state;
  } catch {
    st = null;
  }
  if (!cfg.pool) holdSet('p00ls', pl, { s: 'off', v: 'no p00ls in this build' });
  else if (st && st.balance) {
    const fmt = (v, d) => (pools.fmt ? pools.fmt(v, d) : String(v));
    const parts = (cfg.pool.assets || []).map((a) => {
      const n = (st.notes || []).filter((x) => !x.spent && x.asset === a.id && x.value !== '0').length;
      return `${a.symbol} ${fmt(st.balance[a.id] || '0', a.decimals)}${n ? ` (${n} note${n === 1 ? '' : 's'})` : ''}`;
    });
    const any = (cfg.pool.assets || []).some((a) => BigInt(st.balance[a.id] || '0') > 0n);
    holdSet('p00ls', pl, { v: parts.join(' · '), act: any ? 'spend in p00ls' : 'deposit in p00ls', go: 'pools' });
  } else {
    holdSet('p00ls', pl, { s: 'off', v: G.on ? 'not read yet: open your p00l wallet in the p00ls card to find your notes' : 'not read yet: the p00ls view finds your notes when you open it', act: 'open the p00ls', go: 'pools', no: !me ? noEvm : noKeys });
  }

  // orders and fills, with their state
  const tl = 'your orders and fills';
  const T = fresh ? H.trips : null;
  if (!escrow) holdSet('trips', tl, { s: 'off', v: 'no bridge in this build' });
  else if (!me) holdSet('trips', tl, { s: 'off', v: 'no EVM side yet' });
  else if (!T) holdSet('trips', tl, reading);
  else if (!T.rows.length) holdSet('trips', tl, { v: 'none yet', act: 'see your activity', go: 'activity', no: 'Nothing yet: your orders and fills show here after a trip.' });
  else {
    const last = T.rows.slice(-4).reverse();
    const more = T.rows.length > last.length ? `\n… and ${T.rows.length - last.length} older` : '';
    holdSet('trips', tl, { v: `${T.open} open\n${last.join('\n')}${more}`, act: 'see your activity', go: 'activity' });
  }

  // the tester badge (optional; only when config.json names one)
  const bl = 'tester badge (optional; it can\'t be sold or moved and has no value)';
  const B = fresh ? H.badge : null;
  let badgeNo = '';
  if (!cfg.badge) holdSet('badge', bl, { s: 'off', v: 'not in this build' });
  else if (!me) holdSet('badge', bl, { s: 'off', v: 'no EVM side yet', act: 'get a badge', go: 'badge', no: noEvm });
  else if (!B || !T) holdSet('badge', bl, { ...reading, act: 'get a badge', go: 'badge', no: 'Waiting for the read.' });
  else {
    const v = B.held ? `badge #${B.held} at this address` : B.signed ? `badge #${B.signed}, asked for by this key` : 'none yet';
    badgeNo = B.signed ? 'One badge per key: this key has one.' : B.closed ? 'Badge minting is closed.' : noKeys
      || (T.badge ? '' : badgeWait(T.settling));
    holdSet('badge', bl, { v, act: 'get a badge', go: 'badge', no: badgeNo });
  }
  if (cfg.badge && !BADGE.sent && !BADGE.busy && B) {
    $('b-badge').disabled = !!badgeNo;
    why('b-badge', badgeNo);
  }

  // planned, not in this stage
  if (mcOn() && cfg.mc.proofs === 'p2') {
    // The multichain card's journeys (mc.js): in this tab's memory once the card has read them.
    const js = mcv ? mcv.core.journeys : null;
    const open = js ? js.filter((x) => !x.status || x.status.phase !== 'claimed').length : 0;
    holdSet('later', `the multichain p00ls (${cfg.mc.spokes.map((x) => x.name).join(', ')})`, { s: js ? 'done' : 'off', v: js ? `${js.length} journey(s), ${open} on the way` : 'not read yet', act: 'between chains', go: 'chains', no: js ? '' : 'Open the "between chains" card to find your journeys.' });
  } else {
    holdSet('later', 'other chains, such as Arbitrum', { s: 'later', v: mcOn() ? 'in the CLI only on this build' : 'not in this stage', no: mcOn() ? 'moving between chains is in the CLI only on this build' : `This stage runs on ${cfg.chainId === 84532 ? 'the Base test network' : netName(true)} and our Zcash test chain only.` });
  }
}

/** A summary row's action: to the step or view where it is done. Guided mode keeps its card for
 *  the bridge's own steps; withdrawing is on the advanced page. */
function holdsGo(where) {
  if (where === 'chains') {
    if (G.on) {
      $('g-mcard').scrollIntoView({ block: 'start' });
      $('h-mcard').focus({ preventScroll: true });
      return;
    }
    location.hash = 'chains';
    return;
  }
  if (where === 'pools') {
    if (G.on && cfg.pool) {
      $('g-pcard').scrollIntoView({ block: 'start' });
      $('h-pcard').focus({ preventScroll: true });
      return;
    }
    location.hash = 'pools';
    return;
  }
  if (G.on && where !== 'withdraw') {
    if (where === 'out' || where === 'back') G.pick = where;
    guide();
    const box = where === 'activity' ? $('g-activity') : where === 'badge' ? $('badge') : $('g-card');
    box.scrollIntoView({ block: 'start' });
    const f = where === 'badge' ? $('i-badge-to') : where === 'activity' ? null : $('h-card');
    if (f) f.focus({ preventScroll: true });
    return;
  }
  const h = viewOf();
  if (G.on || (VIEWS[h] ? h : ALIAS[h] || 'trip') !== 'trip') location.hash = 'trip';
  const id = { out: 'b-exit', back: 'b-entry', coins: 'b-coins', withdraw: 'b-withdraw', activity: 'mine', badge: 'i-badge-to' }[where];
  setTimeout(() => {
    const t = $(id);
    const d = t.closest('details');
    if (d) d.open = true;
    t.scrollIntoView({ block: 'center' });
    if (!t.disabled) t.focus({ preventScroll: true });
  }, 60);
}

// ------------------------------------------------------------------ explorer

/** Whose event it is: the house's own addresses make it "simulated". */
function actor(e) {
  switch (e.event) {
    case 'OrderOpened': return e.order.locker;
    case 'FillReserved': return e.beneficiary;
    case 'IntentExecuted': return e.signer;
    case 'Withdrawn': return e.from;
    default: return null;
  }
}

/** The swap desk's demo swaps (B5c), from its public list; labelled demo, never added to the
 * bridge's totals. Returns the rows. */
async function refreshSwaps() {
  const on = !!(cfg.pool && cfg.pool.swap);
  $('ex-swaps-box').hidden = !on;
  if (!on) return [];
  const r = await fetch('/swapdesk/v1/swap/recent');
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(`the swap desk's list: ${j.error || r.status}`);
  const rows = j.swaps.map((s) => {
    const tr = el('tr');
    const label = el('span', `${s.pair} `);
    label.append(el('span', 'demo swap', { class: 'sim' }));
    tr.append(el('td', new Date(s.time * 1000).toISOString().slice(0, 19).replace('T', ' '), { 'data-h': 'time' }));
    const p = el('td', '', { 'data-h': 'pair' });
    p.append(label);
    tr.append(p, el('td', `${s.in} ${s.from}`, { 'data-h': 'in', class: 'n' }), el('td', s.late ? s.out : `${s.out} ${s.to}`, { 'data-h': 'out', class: 'n' }),
      el('td', `${(s.spreadBps / 100).toFixed(2)}%`, { 'data-h': 'spread', class: 'n' }), el('td', short(s.payout), { 'data-h': 'house payment' }));
    return tr;
  });
  $('ex-swaps').tBodies[0].replaceChildren(...(rows.length ? rows : [(() => {
    const tr = el('tr');
    tr.append(el('td', 'nothing yet', { colspan: '6' }));
    return tr;
  })()]));
  return j.swaps;
}

let explored = [];
let exEvents = null; // the escrow's decoded events from the last refresh, for the lookup
async function refreshExplorer() {
  // Each read says why it failed, in the explorer itself (the founder's test of 2026-12-08: the
  // tables stayed empty and the reason was nowhere in view); one failing read stops no other.
  $('ex-stats-note').textContent = 'reading the chain…';
  const swaps = await refreshSwaps().catch((e) => {
    $('ex-swaps-box').hidden = false;
    $('ex-swaps').tBodies[0].replaceChildren(el('tr', null));
    $('ex-swaps').tBodies[0].firstChild.append(el('td', `the swap desk's list could not be read: ${e.message || e}`, { colspan: '6' }));
    return [];
  });
  let evs;
  try {
    evs = await escrowEvents();
  } catch (e) {
    const why = `The escrow's events could not be read: ${e.message || e}. Press "refresh" to read them again.`;
    $('ex-src').textContent = why;
    $('ex-stats-note').textContent = why;
    throw e;
  }
  exEvents = evs;
  const lockers = new Map(evs.filter((e) => e.event === 'OrderOpened').map((e) => [e.orderId, e.order]));
  const house = new Set(Object.values(cfg.house).map((a) => a.toLowerCase()));
  const tot = { vis: { orders: 0, fills: 0, zz: 0n }, sim: { orders: 0, fills: 0, zz: 0n } };
  explored = [];
  for (const e of evs) {
    let who = actor(e);
    if (e.event === 'OrderCancelled') who = lockers.get(e.orderId)?.locker;
    if (!who || !['OrderOpened', 'FillReserved', 'OrderCancelled', 'Withdrawn'].includes(e.event)) continue;
    const sim = house.has(who.toLowerCase());
    const amount = e.event === 'OrderOpened' ? e.order.amount : e.event === 'FillReserved' ? e.amount : e.event === 'OrderCancelled' ? e.returned : e.zzec;
    const name = e.event === 'OrderOpened' ? (e.order.direction === 0 ? 'exit order opened' : 'entry order opened') : e.event === 'FillReserved' ? 'fill reserved' : e.event === 'OrderCancelled' ? 'order cancelled' : 'withdrawn';
    const id = e.fillId !== undefined ? `fill ${e.fillId}` : e.orderId || e.tx;
    const t = sim ? tot.sim : tot.vis;
    if (e.event === 'OrderOpened') t.orders++;
    if (e.event === 'FillReserved') {
      t.fills++;
      t.zz += BigInt(amount);
    }
    explored.push({ sim, cells: [String(e.block), name, id, short(who), zz(amount)], key: `${id} ${e.orderId || ''} ${who}`.toLowerCase() });
  }
  const box = $('ex-tot');
  box.replaceChildren();
  for (const [label, t] of [['visitors', tot.vis], ['house (simulated)', tot.sim]]) {
    const d = el('div');
    d.append(el('span', `${label}: orders · fills · zZEC filled`), el('b', `${t.orders} · ${t.fills} · ${zz(t.zz)}`));
    box.append(d);
  }
  $('ex-src').textContent = `Escrow ${cfg.escrow} on chain ${cfg.chainId}, read through our own /rpc in this tab. On the demo the page reads the indexer's static files instead (B8), so no visitor query reaches a server.`;
  if (zcOn()) {
    await zcTip().then((t) => {
      $('ex-zc').textContent = `Tip: block ${t.tip}, hash ${t.hash}, read through the light-server bridge on this site (/zc/). The block page (time, work, transaction count; no amounts, no addresses) is a next step (W2).`;
    }, (e) => {
      $('ex-zc').textContent = `The tip could not be read through the light-server bridge: ${e.message || e}.`;
    });
  }
  renderExplorer();
  const stats = await refreshStats(evs, house, swaps).catch((e) => {
    $('ex-stats-note').textContent = `The stats could not be read: ${e.message}`;
    return null;
  });
  return { tot, rows: explored, stats };
}

// ------------------------------------------------------------------ explorer: the stats (X5)

const median = (xs) => {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  return s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
};

/** The stats from the escrow's events `evs` (escrowEvents) alone, split visitors / house
 *  (simulated) by the fill's beneficiary, as the lists are; the reads that are not events
 *  (supply, the p00ls, block times, the checkpoint) come after, in refreshStats. Pure, so the
 *  gate can recompute it. */
function statsFromEvents(evs, house) {
  const isHouse = (a) => !!a && house.has(a.toLowerCase());
  const blank = () => ({
    reserved: 0, settled: 0, released: 0, volume: 0n, payout: 0n, settleBlocks: [],
    execFees: 0n, lpPremiums: 0n, integFees: 0n, protocolShares: 0n,
    posted: 0, challenged: 0, proven: 0, slashed: 0, voided: 0, dropped: 0, unserved: 0, fronted: 0,
    forfeits: 0, burnedEth: 0n, toPool: 0n,
  });
  const s = { vis: blank(), sim: blank() };
  const fills = new Map(); // fillId → { sim, amount, block }
  const side = (fillId) => (fills.get(fillId)?.sim ? s.sim : s.vis);
  let last = 0;
  for (const e of evs) {
    last = Math.max(last, e.block);
    switch (e.event) {
      case 'FillReserved': {
        const sim = isHouse(e.beneficiary);
        fills.set(e.fillId, { sim, amount: BigInt(e.amount), block: e.block, filler: e.filler });
        (sim ? s.sim : s.vis).reserved++;
        break;
      }
      case 'FillSettled': {
        const f = fills.get(e.fillId);
        const t = side(e.fillId);
        t.settled++;
        if (f) {
          t.volume += f.amount;
          t.payout += BigInt(e.toHolder);
          t.settleBlocks.push(e.block - f.block);
        }
        break;
      }
      case 'FillReleased': side(e.fillId).released++; break;
      case 'ReleasedUnserved': side(e.fillId).unserved++; break;
      case 'ClaimPosted': side(e.fillId).posted++; break;
      case 'ClaimChallenged': side(e.fillId).challenged++; break;
      case 'ClaimProven': side(e.fillId).proven++; break;
      case 'ClaimSlashed': side(e.fillId).slashed++; break;
      case 'ClaimVoided': side(e.fillId).voided++; break;
      case 'ClaimDropped': side(e.fillId).dropped++; break;
      case 'FillFronted': side(e.fillId).fronted++; break;
      case 'BondsForfeited': {
        const t = side(e.fillId);
        t.forfeits++;
        t.burnedEth += BigInt(e.burnedEth);
        t.toPool += BigInt(e.toPool);
        break;
      }
      // An intent is the house's when the house signed it (its own orders, fills and claims).
      case 'IntentExecuted': (isHouse(e.signer) ? s.sim : s.vis).execFees += BigInt(e.fee); break;
      case 'PremiumSettled': {
        const t = side(e.fillId);
        t.lpPremiums += BigInt(e.toLp);
        t.protocolShares += BigInt(e.share);
        break;
      }
      case 'FrontSpreadShared': side(e.fillId).protocolShares += BigInt(e.share); break;
      case 'IntentFeeShared': (isHouse(e.executor) ? s.sim : s.vis).protocolShares += BigInt(e.share); break;
      case 'IntegratorPaid': {
        const t = isHouse(e.integrator) ? s.sim : s.vis;
        t.integFees += BigInt(e.fee) - BigInt(e.share);
        t.protocolShares += BigInt(e.share);
        break;
      }
      default: break;
    }
  }
  return { ...s, fills, last };
}

/** The stats panel: statsFromEvents, plus supply, the p00ls, block time, the checkpoint lag,
 *  active roles and the swap desk's demo spreads. Returns what it drew, for the gate. */
async function refreshStats(evs, house, swaps) {
  const st = statsFromEvents(evs, house);
  const tip = await rpc('eth_getBlockByNumber', ['latest', false]);
  const tipN = Number(tip.number);
  // The average block time over the last 1,000 blocks (two block reads), for minutes.
  const back = Math.max(0, tipN - 1000);
  const old = back < tipN ? await rpc('eth_getBlockByNumber', ['0x' + back.toString(16), false]) : null;
  const blockS = old ? (Number(tip.timestamp) - Number(old.timestamp)) / (tipN - back) : null;
  const dayBlocks = blockS ? Math.round(86400 / blockS) : null;
  const mins = (blocks) => (blocks === null ? '–' : blockS ? `${(blocks * blockS / 60).toFixed(1)} min (${blocks} blocks)` : `${blocks} blocks`);
  // Active in the last day of blocks: distinct fillers (the LPs, who post the bonds) and
  // executors (who send the signed intents and claims).
  const recent = dayBlocks ? tipN - dayBlocks : 0;
  const active = { vis: { lps: new Set(), execs: new Set() }, sim: { lps: new Set(), execs: new Set() } };
  for (const e of evs) {
    if (e.block < recent) continue;
    if (e.event === 'FillReserved') active[st.fills.get(e.fillId)?.sim ? 'sim' : 'vis'].lps.add(e.filler.toLowerCase());
    if (e.event === 'IntentExecuted') active[house.has(e.signer.toLowerCase()) ? 'sim' : 'vis'].execs.add(e.executor.toLowerCase());
  }
  const row = (label, f) => [label, f(st.vis, 'vis'), f(st.sim, 'sim')];
  const rows = [
    row('fills reserved · settled · released', (t) => `${t.reserved} · ${t.settled} · ${t.released}`),
    row('volume settled, zZEC (fill amounts)', (t) => zz(t.volume)),
    row('settled fill amounts less their payouts, zZEC', (t) => zz(t.volume - t.payout)),
    row('fees earned by executors, zZEC (intent fees, before the protocol\'s share)', (t) => zz(t.execFees)),
    row('fees earned by LPs, zZEC (premiums)', (t) => zz(t.lpPremiums)),
    row('fees earned by integrators, zZEC', (t) => zz(t.integFees)),
    row('routed to the protocol, zZEC (the shares of fees, premiums and front spreads)', (t) => zz(t.protocolShares)),
    row('payouts fronted', (t) => String(t.fronted)),
    row('claims posted · challenged · proven · slashed', (t) => `${t.posted} · ${t.challenged} · ${t.proven} · ${t.slashed}`),
    row('claims voided · dropped; fills released unserved', (t) => `${t.voided} · ${t.dropped}; ${t.unserved}`),
    row('bonds forfeited: count · ETH burned · zZEC to the header pool', (t) => `${t.forfeits} · ${eth(t.burnedEth)} · ${zz(t.toPool)}`),
    row('time to settle, median from the reservation', (t) => mins(median(t.settleBlocks))),
    row(`active LPs · executors, last ${dayBlocks ? `${dayBlocks} blocks (about a day)` : 'day'}`, (t, k) => `${active[k].lps.size} · ${active[k].execs.size}`),
  ];
  $('ex-stats').tBodies[0].replaceChildren(...rows.map((r) => {
    const tr = el('tr');
    ['stat', 'visitors', 'house (simulated)'].forEach((h, i) => tr.append(el('td', r[i], { 'data-h': h, ...(i ? { class: 'n' } : {}) })));
    return tr;
  }));
  // Chain-wide reads: not split, since the chain does not say whose coins they are.
  const all = [];
  const supply = BigInt(sdk.decodeWord(await ethCall(cfg.zzec, selector('totalSupply()'))));
  const locked = await word(cfg.zzec, 'balanceOf', { owner: cfg.escrow });
  all.push(['test zZEC supply · in the escrow', `${zz(supply)} · ${zz(locked)}`]);
  if (zcOn()) {
    const [zt, lc] = await Promise.all([zcTip(), small(cfg.lightClient, 'tipHeight', 32)]);
    all.push(['checkpoint lag: our chain\'s tip − the light client\'s', `${zt.tip - lc} blocks (${zt.tip} − ${lc})`]);
  }
  if (cfg.pool && cfg.pool.address && cfg.pool.assets) {
    const held = await Promise.all(cfg.pool.assets.map(async (a) => `${fmtUnits(await word(a.token, 'balanceOf', { owner: cfg.pool.address }), a.decimals)} ${a.symbol}`));
    all.push(['in the p00ls (test tokens held by the pool contract)', held.join(' · ')]);
  }
  if (swaps && swaps.length) {
    const sp = swaps.map((x) => x.spreadBps);
    all.push(['swap desk: demo swaps · median spread', `${swaps.length} · ${(median(sp) / 100).toFixed(2)}%`]);
  }
  if (blockS) all.push(['block time, last 1,000 blocks', `${blockS.toFixed(2)} s`]);
  const box = $('ex-stats-all');
  box.replaceChildren(...all.map(([label, value]) => {
    const d = el('div');
    d.append(el('span', label), el('b', value));
    return d;
  }));
  $('ex-stats-note').textContent = `To block ${tipN}. "Settled fill amounts less their payouts": the protocol fee and the claim's executor fee, less or plus a premium the payout received or paid. A claim, a front and a forfeit count on the side of their fill. The supply, the escrow, the p00ls and the checkpoint are chain-wide, not split; the swap desk's swaps are demo swaps of the house.`;
  return { ...st, rows, all, tip: tipN };
}

/** A token amount with `d` decimals, all of them shown. */
function fmtUnits(v, d) {
  const s = BigInt(v).toString().padStart(d + 1, '0');
  return d ? `${s.slice(0, -d)}.${s.slice(-d)}` : s;
}

function renderExplorer() {
  const f = $('i-find').value.trim().toLowerCase();
  const me = S.signer && S.signer.address.toLowerCase();
  // The house's simulated list is long, so it stays folded; a search opens it to show its matches.
  if (f) $('ex-sim-box').open = true;
  for (const [tid, sim] of [['ex-vis', false], ['ex-sim', true]]) {
    const rows = explored.filter((r) => r.sim === sim && (!f || r.key.includes(f)));
    $(tid).tBodies[0].replaceChildren(...(rows.length ? rows.map((r) => {
      const tr = el('tr');
      ['block', 'event', 'id', 'who', 'zZEC'].forEach((h, i) => tr.append(el('td', r.cells[i], { 'data-h': h, ...(i === 4 ? { class: 'n' } : {}) })));
      if (sim) {
        const label = el('span', `${r.cells[1]} `);
        label.append(el('span', 'simulated', { class: 'sim' }));
        tr.cells[1].replaceChildren(label);
      } else if (me && r.key.includes(me)) {
        // This visitor's own rows (v0.2): found in the tab, from the address it holds.
        tr.classList.add('mine');
        const label = el('span', `${r.cells[1]} `);
        label.append(el('span', 'yours', { class: 'yours' }));
        tr.cells[1].replaceChildren(label);
      }
      return tr;
    }) : [(() => {
      const tr = el('tr');
      tr.append(el('td', f ? 'nothing matches' : 'nothing yet', { colspan: '5' }));
      return tr;
    })()]));
  }
}

// ------------------------------------------------------------------ explorer: the lookup

// One input (DECISIONS 2026-12-06, "the explorer gets lookups", item 1): an EVM address or a
// transaction id, read through this site's /rpc only. The query lives in the address's fragment
// (#explorer?q=…), which the browser never sends; only a well-formed address or transaction id
// is written there, never a Zcash address or key.
const ADDR = /^0x[0-9a-f]{40}$/i;
const TXID = /^0x[0-9a-f]{64}$/i;
const SHIELDED = /^(zs1|ztestsapling1|zregtestsapling1|u1|utest1|uregtest1|zxview|zxivk|uview|uivk|ufvk)/i;
const TRANSPARENT = /^(t[13m][1-9A-HJ-NP-Za-km-z]{30,40}|tex1[02-9ac-hj-np-z]{20,})$/;

/** Every escrow event's plain name (the explorer's words, and the claim and fill steps). */
function evName(e) {
  switch (e.event) {
    case 'OrderOpened': return e.order.direction === 0 ? 'exit order opened' : 'entry order opened';
    case 'OrderCancelled': return 'order cancelled';
    case 'OrderPremium': return 'order premium set';
    case 'FillReserved': return 'fill reserved';
    case 'LeafSent': return 'receiver sent';
    case 'ReleasedUnserved': return 'fill released (unserved)';
    case 'ClaimPosted': return `claim posted (lane ${'TPZ'[e.lane] || e.lane})`;
    case 'ClaimChallenged': return 'claim challenged';
    case 'ClaimProven': return 'claim proven';
    case 'ClaimSlashed': return 'claim slashed';
    case 'ClaimVoided': return 'claim voided';
    case 'ClaimDropped': return 'claim dropped';
    case 'FillSettled': return 'fill settled';
    case 'FillReleased': return e.slashed ? 'fill released, bonds slashed' : 'fill released';
    case 'FillFronted': return 'payout fronted';
    case 'FallbackClaimed': return 'fallback claim';
    case 'IntentExecuted': return 'intent executed';
    case 'NoncesInvalidated': return 'nonces invalidated';
    case 'Withdrawn': return 'withdrawn';
    case 'BondsForfeited': return 'bonds forfeited';
    case 'PremiumSettled': return 'premium paid to the LP';
    case 'IntegratorPaid': return 'integrator fee paid';
    case 'IntentFeeShared': return 'intent fee: protocol share';
    case 'FrontSpreadShared': return 'front spread: protocol share';
    case 'Transfer': return 'zZEC transfer';
    case 'Approval': return 'zZEC approval';
    default: return e.event;
  }
}

/** The zZEC an event moves, when it names one. */
function evAmount(e) {
  const v = { OrderOpened: e.order && e.order.amount, FillReserved: e.amount, OrderCancelled: e.returned, Withdrawn: e.zzec, FillSettled: e.toHolder, IntentExecuted: e.fee, Transfer: e.value,
    PremiumSettled: e.toLp, IntegratorPaid: e.fee, IntentFeeShared: e.share, FrontSpreadShared: e.share, BondsForfeited: e.toPool }[e.event];
  return v === undefined || v === null ? '' : zz(v);
}

const evId = (e) => (e.fillId !== undefined ? `fill ${e.fillId}` : e.orderId ? short(e.orderId) : short(e.tx));

/** Who an address is to this page: a house address, one of the contracts, or nobody known. */
function knownAs(a) {
  const x = a.toLowerCase();
  for (const [k, v] of Object.entries(cfg.house)) if (v.toLowerCase() === x) return `house ${k}`;
  const c = { escrow: cfg.escrow, 'test zZEC token': cfg.zzec, 'light client': cfg.lightClient, pool: cfg.pool && cfg.pool.address };
  for (const [k, v] of Object.entries(c)) if (v && v.toLowerCase() === x) return `the ${k}`;
  return null;
}
const named = (a) => (knownAs(a) ? `${short(a)} (${knownAs(a)})` : short(a));

/** The escrow's events the SDK's decoder leaves out (P00rtalEscrowBase.sol, its events): read by
 *  their topic, indexed fields from the topics, the rest one 32-byte word each from the data. */
const EXTRA = {
  'BondsForfeited(uint256,uint256,uint256)': ['BondsForfeited', ['fillId'], ['burnedEth', 'toPool']],
  'PremiumSettled(uint256,address,uint256,uint256)': ['PremiumSettled', ['fillId', 'lp'], ['toLp', 'share']],
  'IntegratorPaid(address,uint256,uint256)': ['IntegratorPaid', ['integrator'], ['fee', 'share']],
  'IntentFeeShared(address,uint256)': ['IntentFeeShared', ['executor'], ['share']],
  'FrontSpreadShared(uint256,uint256)': ['FrontSpreadShared', ['fillId'], ['share']],
};
let extraTopics = null;
function extraLog(l) {
  if (l.address.toLowerCase() !== cfg.escrow.toLowerCase()) return null;
  extraTopics ||= new Map(Object.entries(EXTRA).map(([sig, v]) => [sdk.keccak256(asciiHex(sig)), v]));
  const x = extraTopics.get(l.topics[0]);
  if (!x) return null;
  const [event, indexed, words] = x;
  const e = { event, block: Number(l.blockNumber), li: Number(l.logIndex), tx: l.transactionHash };
  indexed.forEach((k, i) => {
    const t = l.topics[i + 1];
    e[k] = k === 'fillId' ? String(BigInt(t)) : sdk.checksumAddress('0x' + t.slice(-40));
  });
  words.forEach((k, i) => {
    e[k] = String(BigInt('0x' + (l.data.slice(2 + 64 * i, 66 + 64 * i) || '0')));
  });
  return e;
}

/** Runs the lookup named in the address's fragment (#explorer?q=…), if it names one. */
async function lookFromAddress() {
  const m = /[?&]q=([^&]*)/.exec(location.hash);
  const v = m ? decodeURIComponent(m[1]) : '';
  if (v && v !== $('i-look').value.trim()) $('i-look').value = v;
  if (v) await look(v, false);
}

function lookSay(head, note = '') {
  $('ex-res').hidden = !head;
  $('ex-res-head').textContent = head;
  $('ex-res-note').textContent = note;
  $('ex-res-tot').replaceChildren();
  $('ex-res-t').hidden = true;
}

function lookTot(pairs) {
  for (const [label, value] of pairs) {
    const d = el('div');
    d.append(el('span', label), el('b', value));
    $('ex-res-tot').append(d);
  }
}

const LOOK_HEADS = ['block', 'event', 'id', 'role', 'zZEC'];
function lookRows(rows, heads = LOOK_HEADS) {
  $('ex-res-t').hidden = !rows.length;
  [...$('ex-res-t').tHead.rows[0].cells].forEach((th, i) => { th.textContent = heads[i]; });
  $('ex-res-t').tBodies[0].replaceChildren(...rows.map((r) => {
    const tr = el('tr');
    heads.forEach((h, i) => tr.append(el('td', r[i], { 'data-h': h, ...(i === 4 ? { class: 'n' } : {}) })));
    return tr;
  }));
}

/** What the input is: { kind: 'address' | 'tx' }, or { why }: one line on why it shows nothing. */
function lookKind(v) {
  if (ADDR.test(v)) return { kind: 'address' };
  if (TXID.test(v)) return { kind: 'tx' };
  if (UFVK.test(v)) return { kind: 'vkey' };
  if (/^uivk/i.test(v)) return { why: 'An incoming viewing key shows only what a wallet received, never its spends, so no balance. This check takes the full viewing key (uviewtest1…), which the save step shows by default.' };
  if (/^(zxview|zxivk)/i.test(v)) return { why: 'A Sapling viewing key: the wallet in this tab holds Ironwood notes only. Paste its unified full viewing key (uviewtest1…).' };
  if (/^uview1/i.test(v)) return { why: 'A mainnet viewing key: this explorer reads our Zcash test chain only. Nothing was sent anywhere.' };
  if (SHIELDED.test(v)) return { why: 'Shielded addresses show nothing, by design. A viewing key (uviewtest1…) shows that wallet\'s activity, in this tab only.' };
  if (TRANSPARENT.test(v)) return { why: 'Transparent Zcash lookups come with the Zcash block page.' };
  if (/^0x/i.test(v)) return { why: 'Not an address (0x and 40 hex digits) or a transaction id (0x and 64).' };
  return { why: `Paste an address or a transaction id on chain ${cfg.chainId} (0x…).` };
}

let lookSeq = 0;
/** The lookup of `text`; `keep`: write it into the fragment, so the address can be shared. */
async function look(text, keep) {
  // A viewing key may carry a birthday height after a space: "uviewtest1… 120000".
  const parts = text.trim().split(/\s+/);
  const vk = parts.length <= 2 && UFVK.test(parts[0]) && (parts.length === 1 || /^\d{1,9}$/.test(parts[1]));
  const v = vk ? parts[0] : text.replace(/\s+/g, '');
  const seq = ++lookSeq;
  if (V.worker) {
    V.worker.terminate(); // a newer lookup: the key's scan and its memory go
    V.worker = null;
  }
  const k = lookKind(v);
  // Only an address or a transaction id is ever written into the page's address; never a key.
  if (keep) history.replaceState(null, '', k.kind && k.kind !== 'vkey' ? `#explorer?q=${v}` : '#explorer');
  if (!v) return lookSay('');
  if (!k.kind) return lookSay(k.why);
  if (k.kind === 'vkey') return lookVkey(v, vk && parts[1] ? Number(parts[1]) : 0, seq);
  lookSay(`reading chain ${cfg.chainId}…`);
  try {
    if (!exEvents) await refreshExplorer();
    const r = k.kind === 'address' ? await lookAddress(v) : await lookTx(v);
    if (seq !== lookSeq) return; // a newer lookup started meanwhile
    lookSay(r.head, r.note);
    lookTot(r.tot || []);
    lookRows(r.rows || []);
  } catch (e) {
    if (seq === lookSeq) lookSay(`Could not read it: ${e.message}`);
  }
}

// ------------------------------------------------------------------ explorer: the viewing-key check (X2)

// DECISIONS 2026-12-06 ("the explorer gets lookups", item 2): a unified full viewing key pasted
// into the lookup is scanned in this tab only, by its own wallet worker (zc-worker.js, cmd
// 'view': p00r-zweb's ZView, which holds no spending key), through this site's /zc/ bridge, in
// the same fixed chunks every visitor asks for. The key is never sent and never put in the URL.
const UFVK = /^(uviewtest|uviewregtest)1[02-9ac-hj-np-z]{100,}$/i;
const V = { worker: null, last: null };
const VK_WARN = 'Checked in this tab only: the key was not sent anywhere. A viewing key cannot spend, but it shows this wallet\'s whole history to whoever holds it, forever.';

/** The check with `ufvk` from `birthday` (0: our chain's start). Resolves with the last scan. */
function lookVkey(ufvk, birthday, seq) {
  if (!zcOn()) {
    return lookSay('viewing-key check: coming', 'This build has no wallet for our Zcash test chain (or no light-server bridge), so it cannot scan with the key. Nothing was sent anywhere.');
  }
  lookSay('viewing-key check: starting the scan in this tab…', VK_WARN);
  return new Promise((resolve) => {
    const w = new Worker(workerUrl('zc-worker.js'), { type: 'module' });
    V.worker = w;
    let opened = null;
    let resumes = 0; // the explorer's own retries of a scan stopped by a cut chunk (below)
    const done = (m) => {
      w.terminate();
      if (V.worker === w) V.worker = null;
      resolve(m);
    };
    w.onerror = (e) => {
      if (seq === lookSeq) lookSay(`viewing-key check stopped: ${e.message || 'the worker failed'}`, VK_WARN);
      done(null);
    };
    w.onmessage = (e) => {
      const m = e.data;
      if (seq !== lookSeq) return done(null);
      if (m.type === 'viewing') {
        opened = m;
        lookSay(`viewing key of ${m.address}: scanning our chain from block ${Math.floor(m.birthday / m.chunk) * m.chunk}…`, vkNote(m));
        w.postMessage({ cmd: 'sync' });
      } else if (m.type === 'progress') {
        $('ex-res-head').textContent = `viewing key of ${opened.address}: scanning our chain · block ${m.scanned} of ${m.tip}`;
      } else if (m.type === 'synced') {
        const r = vkResult(opened, m);
        lookSay(r.head, r.note);
        lookTot(r.tot);
        lookRows(r.rows, ['height', 'note', 'kind', 'state', 'test ZEC']);
        V.last = { address: opened.address, ...m };
        done(V.last);
      } else if (m.type === 'error') {
        // The worker retries a cut chunk 3 times itself; if the scan still stops on one (a Tor
        // circuit dropping several reads in a row), resume it: nothing was changed by the failed
        // chunk, so the scan carries on from the block it reached. Up to 3 times.
        if (m.cmd === 'sync' && resumes < 3 && /truncated chunk|NetworkError|Failed to fetch|network error|Load failed/i.test(m.error)) {
          resumes++;
          $('ex-res-head').textContent = `viewing key of ${opened.address}: a chunk came cut on the way; reading it again (${resumes} of 3)…`;
          setTimeout(() => { if (seq === lookSeq && V.worker === w) w.postMessage({ cmd: 'sync' }); }, 2000 * resumes);
          return;
        }
        if (/no ZView/.test(m.error)) {
          lookSay('viewing-key check: coming', 'The wallet in this build cannot scan with a viewing key yet: it comes with the rebuilt browser wallet. Nothing was sent anywhere.');
        } else {
          lookSay(`viewing-key check stopped: ${m.error}`, opened ? vkNote(opened) : VK_WARN);
        }
        done(null);
      }
    };
    w.postMessage({ cmd: 'view', ufvk, birthday });
  });
}

/** The note under a viewing-key scan: the warning, and with no birthday height the hint that one
 *  scans less (the scan from our chain's start reads every chunk). */
function vkNote(o) {
  return o.birthday ? VK_WARN : `${VK_WARN} No birthday height given, so this scans from our chain's start: a birthday height after the key, after a space ("uviewtest1… 120000"), scans less.`;
}

/** What the scan found, for the lookup's head, totals and rows. */
function vkResult(o, m) {
  const st = m.state;
  const notes = st.notes;
  const recv = notes.filter((n) => !n.change);
  const sum = (a) => a.reduce((s, n) => s + BigInt(n.value), 0n);
  const spent = notes.filter((n) => n.spent !== null);
  const rows = [...notes].sort((a, b) => b.height - a.height).slice(0, 200).map((n) => [String(n.height), n.change ? 'change' : 'received', '', n.spent !== null ? `spent at ${n.spent}` : 'unspent', zec(n.value)]);
  return {
    head: `viewing key of ${o.address}: scanned our Zcash test chain to block ${st.scanned}`,
    tot: [['test ZEC, balance', zec(st.total)], ['received · change', `${zec(sum(recv))} · ${zec(sum(notes.filter((n) => n.change)))}`],
      ['notes · spent', `${notes.length} · ${spent.length}`]],
    rows,
    note: [VK_WARN, o.birthday ? `Scanned from block ${Math.floor(o.birthday / o.chunk) * o.chunk} (the chunk of the birthday height given); notes before it are not seen.` : 'Scanned from our chain\'s start; a birthday height after the key, after a space, scans less.',
      'Amounts sent to others are not shown: an output paid away carries no note for this key\'s wallet; it shows as a spend and the change. Test ZEC has no value.'].join(' '),
  };
}

const senders = new Map(); // a claim's transaction → its sender, from its receipt (read once)
const CLAIM_READS = 50; // receipts read a lookup, at most

/** An address: its test zZEC, its credit in the escrow, and the escrow's events that name it. */
async function lookAddress(a) {
  const x = a.toLowerCase();
  const [bal, zcred, ecred, ethBal] = await Promise.all([
    word(cfg.zzec, 'balanceOf', { owner: a }),
    word(cfg.escrow, 'zzecCredit', { owner: a }),
    word(cfg.escrow, 'ethCredit', { owner: a }),
    rpc('eth_getBalance', [a, 'latest']).then(BigInt),
  ]);
  // Fees earned (X5), from the events that pay a role: intent fees as executor (gross: the
  // protocol's share of them, IntentFeeShared, is not always booked to the executor's address),
  // premiums as LP, integrator fees after the protocol's share.
  const earned = { exec: 0n, lp: 0n, integ: 0n };
  const evs = exEvents;
  const orders = new Map(evs.filter((e) => e.event === 'OrderOpened').map((e) => [e.orderId, e.order]));
  // A claim names no claimant: it is the signer of an intent executed in the same transaction,
  // else the transaction's sender.
  const signers = new Map(evs.filter((e) => e.event === 'IntentExecuted').map((e) => [e.tx, e.signer]));
  let reads = 0;
  let unread = 0;
  const claimant = async (e) => {
    if (signers.has(e.tx)) return signers.get(e.tx);
    if (!senders.has(e.tx)) {
      if (reads >= CLAIM_READS) {
        unread++;
        return null;
      }
      reads++;
      senders.set(e.tx, (await rpc('eth_getTransactionReceipt', [e.tx])).from);
    }
    return senders.get(e.tx);
  };
  const is = (b) => !!b && b.toLowerCase() === x;
  const rows = [];
  const mineFills = new Set();
  const mineOrders = new Set();
  for (const e of evs) {
    const roles = [];
    const o = e.orderId && orders.get(e.orderId);
    switch (e.event) {
      case 'OrderOpened':
        if (is(e.order.locker)) roles.push('maker');
        if (is(e.order.taker)) roles.push('taker');
        if (is(e.order.agent)) roles.push('agent');
        break;
      case 'OrderCancelled': case 'OrderPremium':
        if (o && is(o.locker)) roles.push('maker');
        break;
      case 'FillReserved':
        if (is(e.filler)) roles.push('filler, posts the bonds');
        if (is(e.beneficiary)) roles.push('receives');
        if (o && is(o.locker)) roles.push('maker');
        break;
      case 'ClaimPosted': if (is(await claimant(e))) roles.push('claimant, posts the claim bond'); break;
      case 'ClaimChallenged': case 'ClaimSlashed': if (is(e.challenger)) roles.push('challenger'); break;
      case 'ClaimProven': if (is(e.responder)) roles.push('responder'); break;
      case 'FillFronted': if (is(e.fronter)) roles.push('fronter'); break;
      case 'FallbackClaimed': if (is(e.executor)) roles.push('claimant (fallback)'); break;
      case 'ReleasedUnserved': if (is(e.by)) roles.push('released it'); break;
      case 'IntentExecuted':
        if (is(e.signer)) roles.push('signer');
        if (is(e.executor)) {
          roles.push('executor');
          earned.exec += BigInt(e.fee);
        }
        break;
      case 'PremiumSettled':
        if (is(e.lp)) {
          roles.push('LP, earns the premium');
          earned.lp += BigInt(e.toLp);
        }
        break;
      case 'IntegratorPaid':
        if (is(e.integrator)) {
          roles.push('integrator');
          earned.integ += BigInt(e.fee) - BigInt(e.share);
        }
        break;
      case 'NoncesInvalidated': if (is(e.owner)) roles.push('owner'); break;
      case 'Withdrawn':
        if (is(e.from)) roles.push('from');
        if (is(e.to)) roles.push('to');
        break;
      default: break;
    }
    if (roles.length) {
      if (e.fillId !== undefined) mineFills.add(e.fillId);
      if (e.orderId) mineOrders.add(e.orderId);
    } else if (e.fillId !== undefined && mineFills.has(e.fillId)) {
      roles.push('its fill');
    } else if (e.event === 'FillReserved' && mineOrders.has(e.orderId)) {
      roles.push('on its order');
    }
    if (roles.length) rows.push([String(e.block), evName(e), evId(e), roles.join(', '), evAmount(e)]);
  }
  const count = (n) => rows.filter((r) => r[1].startsWith(n) && !/its fill|on its order/.test(r[3])).length;
  const who = knownAs(a);
  const shown = rows.slice(-200).reverse();
  return {
    head: `${a} on chain ${cfg.chainId}${who ? `: ${who}${who.startsWith('house') ? ', its activity simulated' : ''}` : ''}`,
    tot: [['test zZEC', zz(bal)], ['test ETH', eth(ethBal)], ['escrow credit: zZEC · ETH', `${zz(zcred)} · ${eth(ecred)}`],
      ['orders · fills · claims', `${count('exit order') + count('entry order')} · ${count('fill reserved')} · ${count('claim posted')}`],
      ...(earned.exec + earned.lp + earned.integ > 0n
        ? [['fees earned, zZEC: executor · LP premiums · integrator', `${zz(earned.exec)} · ${zz(earned.lp)} · ${zz(earned.integ)}`]] : [])],
    rows: shown,
    note: [rows.length ? (rows.length > shown.length ? `The latest ${shown.length} of ${rows.length} events, newest first.` : 'Newest first.') : 'No p00rtal activity.',
      'Test ETH and zZEC have no value. Fees earned: intent fees as executor (before the protocol\'s share), premiums paid to it as LP, integrator fees after the protocol\'s share.',
      unread ? `${unread} claims sent without an intent not checked for their claimant.` : ''].filter(Boolean).join(' '),
  };
}

/** Wei as ETH, 6 decimals. */
function eth(wei) {
  const s = BigInt(wei).toString().padStart(19, '0');
  return `${s.slice(0, -18)}.${s.slice(-18, -12)}`;
}

/** A transaction: its receipt's status and block, and the p00rtal events it emitted. */
async function lookTx(h) {
  const rc = await rpc('eth_getTransactionReceipt', [h]);
  if (!rc) return { head: `No transaction ${short(h)} on chain ${cfg.chainId}, or not mined yet.` };
  const b = await rpc('eth_getBlockByNumber', [rc.blockNumber, false]);
  const time = b ? `${new Date(Number(b.timestamp) * 1000).toISOString().slice(0, 19).replace('T', ' ')} UTC` : '';
  const evs = [...decode(rc.logs), ...rc.logs.map(extraLog).filter(Boolean)].sort((a, b) => a.li - b.li);
  const ours = new Set([cfg.escrow, cfg.zzec].map((x) => x.toLowerCase()));
  const other = rc.logs.filter((l) => !ours.has(l.address.toLowerCase())).length;
  const rows = evs.map((e) => {
    const who = e.event === 'OrderOpened' ? e.order.locker : e.event === 'FillReserved' ? e.filler
      : e.signer || e.from || e.owner || e.challenger || e.responder || e.fronter || e.executor || e.by || e.lp || e.integrator || '';
    return [String(e.block), evName(e), evId(e), who ? named(who) : '', evAmount(e)];
  });
  return {
    head: `${short(h)} on chain ${cfg.chainId}: ${rc.status === '0x1' ? 'succeeded' : 'reverted'}`,
    tot: [['block', `${Number(rc.blockNumber)}${time ? ` · ${time}` : ''}`], ['from', named(rc.from)], ['to', rc.to ? named(rc.to) : 'a new contract']],
    rows,
    note: [evs.length ? '' : 'No p00rtal event in it.', other ? `${other} other log${other === 1 ? '' : 's'}, not the escrow's or the token's.` : ''].filter(Boolean).join(' '),
  };
}

// ------------------------------------------------------------------ the tester badge (optional)

// The founder's decision of 2026-12-07 (it replaces the hidden-commitment step, whose contract,
// TesterRegistry, stays in the code but not on this page): after a trip, a tester may get a
// tester badge, a TesterBadge token (config.json's `badge`) that can't be sold or moved and has
// no value. The key that signed the trip signs `Badge` {recipient, feedbackHash, deadline, nonce};
// the house executor sends it (intent kind "badge"; no ETH) once it has checked, on chain, that
// this key used the bridge: the item names a settled fill of the key (as beneficiary or as the
// order's locker) or an order it cancelled, found here from the escrow's events. The optional
// feedback text travels with the item (sealed to the house's key when config.json publishes it),
// the executor keeps it as a text file named by its hash, and only keccak256(text) goes on chain.
// The founder's addition of the same day: an optional `referrer`, the id of the badge whose holder
// invited this tester (from the invitation link's `#b=<id>`, or typed), one level, a count only:
// the contract adds one to that badge's referralCount and records who invited whom; nothing is
// earned and nothing moves.
const BADGE = { warned: '', sent: null, ref: '' };
const MAX_FEEDBACK = 1000;
const word32 = (hex) => hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');

function badgeShow() {
  const open = !!(cfg && cfg.badge) && S.saved && !!S.signer && (!$('v-guided').hidden || !$('v-keys').hidden);
  $('badge').hidden = !open;
  if (open) $('badge-key').textContent = `${S.signer.address} (${S.signer.kind})`;
  if (open) {
    const n = [...$('i-badge-fb').value].length;
    $('badge-fb-count').textContent = `${n} of ${MAX_FEEDBACK} characters`;
  }
}

/** Takes a referrer from the address (`#b=<badge id>`, alone or after `#r=<code>&`) into the field
 *  and the fragment's `b=` out of the address; the faucet's code, if any, is left for its reader. */
function badgeReadLink() {
  const m = /^#(?:(.*)&)?b=([0-9]{1,10})(?:&(.*))?$/.exec(location.hash);
  if (!m) return;
  BADGE.ref = String(Number(m[2]));
  const rest = [m[1], m[3]].filter(Boolean).join('&');
  history.replaceState(null, '', location.pathname + location.search + (rest ? '#' + rest : ''));
  if ($('i-badge-ref') && !$('i-badge-ref').value.trim()) $('i-badge-ref').value = BADGE.ref;
}

/** The inviting badge typed (or from the link), checked against the badges minted: 0n for none. */
async function badgeReferrer() {
  const raw = $('i-badge-ref').value.trim().replace(/^#/, '');
  if (!raw || raw === '0') return 0n;
  if (!/^[1-9][0-9]{0,9}$/.test(raw)) throw new Error('the inviting badge is a number, like 12 (or leave it empty)');
  const id = BigInt(raw);
  if (id > (await badgeWord('totalSupply()'))) throw new Error(`there is no badge #${id} yet: check the number, or leave it empty`);
  return id;
}

/** A badge contract read: one word of `sig(address)` or `sig()`. */
async function badgeWord(sig, a) {
  return BigInt(sdk.decodeWords(await ethCall(cfg.badge, selector(sig) + (a ? word32(a) : '')))[0]);
}

/** This key's use of the bridge the executor can check with a getter or two: a settled fill it is
 *  the beneficiary of, a settled fill of an order it locked, or an order it cancelled. */
async function badgeActivity(me) {
  const born = !S.signer.wallet && S.bornAt ? await S.bornAt : null;
  const evs = await escrowEvents(born ?? undefined);
  const mine = new Set(evs.filter((e) => e.event === 'OrderOpened' && e.order.locker.toLowerCase() === me.toLowerCase()).map((e) => e.orderId));
  for (const e of evs) {
    if (e.event !== 'FillReserved' || !(e.beneficiary.toLowerCase() === me.toLowerCase() || mine.has(e.orderId))) continue;
    const f = sdk.decodeFill(await read(cfg.escrow, 'getFill', { fillId: e.fillId }));
    if (f.status === 'Settled') return { activity: { fillId: String(e.fillId) }, what: `fill ${e.fillId}, settled` };
  }
  const t = await now();
  for (const id of mine) {
    const os = sdk.decodeOrder(await read(cfg.escrow, 'getOrder', { orderId: id }), t);
    if (os.cancelled) return { activity: { orderId: id }, what: `order ${short(id)}, cancelled` };
  }
  return null;
}

/** The recipient typed, checked: refuses the zero address and the house's; warns (once) about the trip key. */
function badgeRecipient(me) {
  const raw = $('i-badge-to').value.trim();
  if (!ADDR.test(raw)) throw new Error('the recipient is not 0x and 40 hex digits');
  const to = sdk.checksumAddress(raw);
  if (BigInt(to) === 0n) throw new Error('the zero address cannot hold a badge');
  if (Object.values(cfg.house).some((h) => h && h.toLowerCase() === to.toLowerCase())) throw new Error('that is one of the house\'s addresses: they cannot hold a badge');
  if (to.toLowerCase() === me.toLowerCase() && BADGE.warned !== to) {
    BADGE.warned = to;
    throw new Error('that is the key that signs your trip. It works, but a separate address of your own is better: the badge then sits away from the tab\'s key. Click again to use it anyway');
  }
  return to;
}

/** Signs `Badge` with the trip key and has the house executor send it. */
async function badgeSend() {
  const me = S.signer.address;
  const lines = [];
  const out = (l) => {
    lines.push(l);
    say('badge-out', lines.join('\n'), 'out');
  };
  const to = badgeRecipient(me);
  const text = $('i-badge-fb').value.trim();
  if ([...text].length > MAX_FEEDBACK) throw new Error(`the feedback is longer than ${MAX_FEEDBACK} characters`);
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/.test(text)) throw new Error('the feedback holds a control character');
  if ((await badgeWord('closed()')) !== 0n) throw new Error('the badge minting is closed');
  if ((await badgeWord('badgeBySigner(address)', me)) !== 0n) throw new Error('this key has a badge already: one per key');
  if ((await badgeWord('badgeOf(address)', to)) !== 0n) throw new Error('that address holds a badge already: one per address');
  const referrer = await badgeReferrer();
  const act = await badgeActivity(me);
  if (!act) throw new Error('finish a trip first: the badge needs a settled fill of this key (into or out of shielded ZEC), or an order it cancelled');
  out(`your trip, for the house to check: ${act.what}`);
  const feedbackHash = text ? sdk.keccak256(asciiHex(text)) : '0x' + '0'.repeat(64);
  const nonce = String(BigInt(rand32()) >> 192n);
  const message = { recipient: to, feedbackHash, referrer: String(referrer), deadline: String((await now()) + 1800), nonce };
  const sig = await S.signer.signTypedData('Badge', { domain: { chainId: cfg.chainId, verifyingContract: cfg.badge }, message });
  out(`signed by ${S.signer.kind}: Badge, to ${short(to)}${referrer ? `, invited by badge #${referrer}` : ''}${text ? `, with the feedback's hash ${short(feedbackHash)}` : ', no feedback'}`);
  if (text) out(transport.sealed ? 'the feedback text goes to the house sealed to its key; only its hash goes on chain' : 'the feedback text goes to the house over this site\'s connection; only its hash goes on chain');
  $('b-badge').disabled = true;
  const item = { v: 1, kind: 'badge', message, sig, activity: act.activity };
  if (text) item.feedback = text;
  const rcp = await viaExecutor(item, out);
  const topic = sdk.keccak256(asciiHex('Minted(uint256,address,address,bytes32)'));
  const log = rcp.logs.find((l) => l.address.toLowerCase() === cfg.badge.toLowerCase() && l.topics[0] === topic && BigInt(l.topics[2]) === BigInt(to) && BigInt(l.topics[3]) === BigInt(me));
  // The receipt can come back from a node that has not caught up (84532 makes 200 ms blocks): ask the
  // badge contract itself for a few seconds before saying it is not there.
  let id = log ? BigInt(log.topics[1]) : 0n;
  for (let i = 0; !id && i < 10; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    id = await badgeWord('badgeOf(address)', to).catch(() => 0n);
  }
  if (!id) throw new Error('the badge contract does not show the badge yet: reload in a minute to check, or tell the project');
  BADGE.sent = { id, tx: rcp.transactionHash };
  out(`your tester badge: #${id}, held by ${to}. It can't be sold or moved and has no value.`);
  const a = el('a', 'see its transaction in the explorer', { href: `#explorer?q=${rcp.transactionHash}` });
  $('badge-out').append(document.createTextNode('\n'), a);
  // Its own invitation link: whoever gets a badge from it is counted as invited by this one.
  out(`to invite someone, add #b=${id} to the link you send them (one level, a count only; it earns nothing)`);
}

/** One call at start: the button, the counter, and the section's visibility (keys saved, on the trip's views). */
function badgeInit() {
  if (cfg.badge) cfg.badge = sdk.checksumAddress(cfg.badge);
  if (BADGE.ref && !$('i-badge-ref').value.trim()) $('i-badge-ref').value = BADGE.ref;
  $('b-badge').addEventListener('click', async () => {
    BADGE.busy = true;
    try {
      await badgeSend();
    } catch (e) {
      say('badge-out', `Not done: ${e.message}`, 'err');
      if (!BADGE.sent) $('b-badge').disabled = false;
    } finally {
      BADGE.busy = false;
      if (S.signer) holdsBadge(S.signer.address).catch(() => {});
    }
  });
  $('i-badge-fb').addEventListener('input', badgeShow);
  badgeShow();
  setInterval(badgeShow, 1000);
}

// ------------------------------------------------------------------ a report of this tab

// "copy a report of this tab": a plain-text summary a tester may paste to the project by choice.
// Made only when the button is clicked, copied to the clipboard and shown on the page, never sent:
// the site collects nothing. It holds the steps' states, the build's pins and switches, timings
// and the last error lines; every line read from the page goes through redact() first, so no
// words, keys, viewing keys, addresses, codes, transaction ids or ids that point at them stay.

/** A line from the page with whatever could name the visitor or their coins taken out. */
function redact(text) {
  let t = String(text);
  t = t.replace(/p00r-[0-9a-z]{6,}/gi, '<code>');
  t = t.replace(/0x[0-9a-f]+(?:…[0-9a-f]+)?/gi, '0x<hidden>');
  t = t.replace(/\b[0-9a-f]{12,}(?:…[0-9a-f]+)?\b/gi, '<hex>');
  t = t.replace(/\b[a-z]{1,16}1[02-9ac-hj-np-z]{20,}\b/gi, '<shielded address or key>'); // Bech32(m)
  t = t.replace(/\b[A-Za-z0-9+/=_-]{28,}/g, '<hidden>'); // base58 t-addresses, anything long
  t = t.replace(/\b(fill|order|receiver|leaf|block|height|heights|nonce|ticket|id)(\s+)#?\d+\b/gi, '$1$2<n>');
  if (S.words) {
    const mine = new Set(S.words);
    t = t.replace(/[a-z]+/g, (w) => (mine.has(w) ? '<w>' : w));
  }
  return t;
}

function tabReport() {
  const L = [];
  const add = (label, text) => {
    const v = String(text || '').trim();
    if (v) L.push(`${label}: ${redact(v).replace(/\n+/g, ' | ')}`);
  };
  const yes = (b) => (b ? 'yes' : 'no');
  L.push('p00rtal: a report of this tab, copied by the visitor. The site collects nothing; no words, keys, viewing keys, addresses or transaction ids are in it.');
  L.push(`made ${new Date().toISOString().slice(0, 16)} UTC · tab open ${clock2((Date.now() - TAB.t0) / 1000)} · ${G.on ? 'guided' : 'advanced'} mode`);
  L.push(`stage: ${($('status-line').querySelector('b') || {}).textContent || '?'}`);
  if (cfg) {
    L.push(`chain ${cfg.chainId} · executor ${transport ? transport.name : '?'} · sealed intents ${yes(transport && transport.seal)} · Zcash wallet in the tab ${yes(zcOn())} · published receivers ${yes(cfg.receivers)} · pools ${yes(cfg.pool)} · faucet ${yes(faucetBase())} · logChunk ${logChunk()} · zcPoll ${zcPoll()} s · earlyConfs ${earlyOn() ? cfg.earlyConfs : 'off'} · light client window ${finalWin === null ? 'not read' : `${finalWin} s`} · bridge out from the tab ${laneP() ? 'served (Lane P receivers from this tab)' : outServed() ? 'served by a test stand-in' : 'not served by this build'}`);
  }
  try {
    L.push(`sdk ${sdk.sdkVersion()}`);
  } catch {
    L.push('sdk not loaded');
  }
  L.push(`pins (SHA-256, first 16 hex): ${Object.entries(PINS).map(([k, v]) => `${k.replace(/^pkg\//, '')} ${String(v).slice(0, 16)}`).join(' · ')}`);
  L.push(`keys: words ${S.words ? 'in memory' : 'none'} · saved ${yes(S.saved)} · signer ${S.signer ? S.signer.kind : 'none'}`);
  if (zcOn()) {
    const zs = Z.state;
    L.push(`shielded wallet: ${Z.address ? 'open' : 'not open'} · scans ${Z.scans.length} · ${zs ? `scanned to the tip ${zs.scanned} · notes ${zs.unspent} · enough for the bridge back now ${yes(BigInt(zs.spendable) >= (amountIn('i-entry') || 0n) + BACK_FEE_ZAT)}` : 'not synced'}`);
    const sc = Z.scans.slice(-3).map((x) => (x ? `${x.blocks} blocks, ${x.chunks} chunks, ${x.ms} ms` : '')).filter(Boolean);
    if (sc.length) L.push(`last scans: ${sc.join(' · ')}`);
  }
  if (G.on || G.step > 1) {
    L.push(`guided: step ${G.step} of 6 · direction ${G.dir} · test zZEC from the faucet ${yes(G.coins !== null)} · its shielded test ZEC ${G.zecGot ? 'found' : F.zec ? 'owed, not claimed' : 'not seen'} · out ${G.out ? 'done' : '-'} · back ${G.back ? 'done' : '-'} · explorer ${G.seen ? 'seen' : '-'}`);
    add('card says', $('g-why').textContent);
    add('main button', [...$('g-act').querySelectorAll('button')].filter((b) => !b.hidden).map((b) => `${b.textContent}${b.disabled ? ' (disabled)' : ''}`).join(', '));
  }
  for (const li of document.querySelectorAll('ol.steps > li')) {
    const st = li.querySelector(':scope > .st');
    const title = li.querySelector('.step-title');
    if (st && title) L.push(`step ${title.textContent}: ${li.dataset.done ? `done ${li.dataset.done}× in this tab` : st.dataset.s}${st.textContent && st.textContent !== st.dataset.s ? ` (${redact(st.textContent)})` : ''}`);
  }
  for (const id of ['trip-exit', 'trip-entry']) {
    const b = $(id);
    if (!b || b.hidden) continue;
    add(`${id}, stage ${b.dataset.at}${b.hasAttribute('data-wait') ? ', waiting' : ''}${b.hasAttribute('data-done') ? ', done' : ''}`, `${b.querySelector('.trip-words').textContent} ${b.querySelector('.trip-time').textContent}`);
  }
  const t = [...TAB.notes].map(([k, v]) => `${k} ${v}`);
  if (E.timing) t.push(`bridge back ${JSON.stringify(E.timing)}`);
  if (S.exit && S.exit.timing && Object.keys(S.exit.timing).length) t.push(`bridge out ${JSON.stringify(S.exit.timing)}`);
  if (t.length) add('timings', t.join(' · '));
  for (const id of ['coins-out', 'exit-zec', 'entry-wait', 'zweb-out', 'zc-news', 'run']) add(id, $(id) && $(id).textContent);
  for (const e of TAB.errors) add(`error at ${clock2(e.s)}`, e.msg);
  return L.join('\n');
}

async function copyReport() {
  const text = tabReport();
  $('report-text').textContent = text;
  $('report-text').hidden = false;
  await navigator.clipboard.writeText(text);
  say('report-out', 'Copied. It is below as well: read it before you paste it anywhere.');
}

// ------------------------------------------------------------------ guided mode (v0.2, the dapp card of v0.3)

// The existing elements guided mode shows, moved into the card while it is on and put back (after
// a placeholder left where they were) for advanced mode. Same elements, same ids.
const SLOTS = {
  'g1-slot': ['save-show', 'save-check', 'save-done'],
  'g-restore-slot': ['restore'],
  'g-wallet-slot': ['wallets'],
  'g-from-slot': ['i-exit', 'i-entry'],
  'g-code-slot': ['coins-code'],
  'g-status-slot': ['coins-out', 'exit-zec', 'zweb-out'],
  'g-trips': ['trip-exit', 'trip-entry'],
  'g-zc-slot': ['zc-box'],
  'g-run-slot': ['run'],
  'g-holds-slot': ['holds'],
  // the p00ls card: the advanced p00ls view's own fields, lines and buttons
  'g-pamt-slot': ['i-pamount'],
  'g-passet-slot': ['i-passet'],
  'g-pmax-slot': ['pmax-line'],
  'g-pto-slot': ['pto-box'],
  'g-pswapto-slot': ['i-pswapto'],
  'g-pcode-slot': ['pcode-box'],
  'g-ppublic-slot': ['b-ppublic'],
  'g-ptrip-slot': ['pool-trip', 'pool-wait'],
  'g-pshort-slot': ['pool-short-core', 'preg-out'],
  'g-pmore-slot': ['pool-reg-box', 'pool-out'],
  // the names card: the advanced names view's fields, the publish button, the table and the log
  'g-nname-slot': ['i-nlabel', 'i-nlook'],
  'g-ncode-slot': ['ncode-box'],
  'g-npub-slot': ['b-npub'],
  'g-nmine-slot': ['names-mine', 'names-edit'],
  'g-nout-slot': ['names-out'],
};
const homes = new Map();
function slots(guided) {
  for (const [slot, ids] of Object.entries(SLOTS)) {
    for (const id of ids) {
      const n = $(id);
      if (!homes.has(id)) {
        const c = document.createComment(` ${id} `);
        n.before(c);
        homes.set(id, c);
      }
      if (guided) {
        if (n.parentElement !== $(slot)) $(slot).append(n);
      } else if (homes.get(id).nextSibling !== n && n.closest('#v-guided')) {
        // Only what guided mode moved goes home: an element advanced mode moved itself (a strip in
        // its step, the bridge back's strip in the p00ls view) stays where it is.
        homes.get(id).after(n);
      }
    }
  }
}

/** The first step not done yet: 1 to 5, or 6 when the whole trip is done. */
function guidedStep() {
  if (!(S.saved && S.signer)) return 1;
  // A bridge back found again after a reload (R): its step, whatever came before.
  if (R.offered && !G.back) return 4;
  // Coins already in the address (a returning visitor, words restored) count as step 2 done: an
  // invite code pays once, so asking for one again would stop the trip.
  const held = !!(G.q && typeof G.q.bal === 'bigint' && G.q.bal >= EXIT_FILL.min);
  if (((G.coins === null && !held) || F.zec) && !S.exit) return 2;
  if (G.out === null && outServed()) return 3;
  if (!G.back) return 4;
  if (!G.seen) return 5;
  return 6;
}

/** What step `n` just did, and why, in one plain sentence. */
function guidedSaid(n) {
  if (n === 1) {
    return S.signer && S.signer.wallet
      ? 'Your 24 words were made in this tab, and you typed two of them back. They make your shielded address on our Zcash test chain; your browser wallet signs on the Base test network. Nothing was sent anywhere.'
      : 'Your 24 words were made in this tab, and you typed two of them back. They make your key on the Base test network and your shielded address on our Zcash test chain. Nothing was sent anywhere.';
  }
  if (n === 2) {
    const zecLine = G.zecGot ? ` and ${zec(G.zecGot)} shielded test ZEC to your shielded address on our Zcash test chain, which the bridge back pays from` : '';
    return G.coins !== null ? `The faucet sent ${zz(G.coins)} test zZEC to your address on the Base test network${zecLine}. Test coins have no value.` : 'Your address holds test zZEC on the Base test network.';
  }
  if (n === 3) {
    if (!G.out) return '';
    return G.out.got !== null
      ? `You locked ${zz(G.out.locked)} test zZEC in an exit order on Base, and ${zec(G.out.got)} shielded test ZEC reached your address on our Zcash test chain. Your wallet in this tab found it by trying each new block against your keys: nobody else sees the amount or who received it.`
      : `You locked ${zz(G.out.locked)} test zZEC in an exit order on Base. This build has no Zcash wallet in the tab, so the shielded side is not shown here.`;
  }
  if (n === 4) {
    if (E.fronted && E.fronted.early) {
      return `You paid a provider shielded test ZEC from this tab, and the house bought your claim's payout ${earlyN() === 0 ? 'as soon as our Zcash test chain had your payment' : `after ${cfg.earlyConfs} blocks on our Zcash test chain`}, before any proof: ${zz(BigInt(E.fronted.got))} test zZEC are in your address now. The proof that you paid (Lane P) follows: this tab makes it while it stays open, otherwise the house makes it.`;
    }
    if (!E.fronted && E.noFront) {
      return `You paid a provider shielded test ZEC from this tab, proved it here (Lane P), and the house claimed it for you. ${noFrontLine(E.noFront.settleAt).replace(/^n/, 'N')}, as credit in the escrow, yours to withdraw.`;
    }
    return E.fronted
      ? `You paid a provider shielded test ZEC from this tab, proved it here (Lane P), and the house bought your claim's payout: ${zz(BigInt(E.fronted.got))} test zZEC are in your address now. The house collects the claim once the time to object to it has passed.`
      : 'You reserved test zZEC from a provider. Paying it from this tab needs the Zcash wallet and the light-server bridge, which this build leaves out, so the reservation is released when its window passes.';
  }
  if (n === 5) return 'Rows marked "yours" are your trip. The house\'s own activity is labelled simulated and kept apart from the visitors\' totals; on our Zcash test chain amounts and addresses are shielded, and that is the point.';
  return '';
}

/** The chain the page is on, for the header's badge and the card's legs. */
function netName(long) {
  if (cfg.chainId === 31337) return long ? 'local anvil 31337' : 'local anvil';
  if (cfg.chainId === 84532) return 'Base test';
  return long ? `${cfg.network} · ${cfg.chainId}` : cfg.network;
}

// How long each direction usually takes. With the changes of DECISIONS 2026-12-09 (the front at 0
// confirmations, the LP reserving new exits as it sees them), web/app/run-waits.sh after, 5 CLI
// runs each on a local stack with our chain's 25 s exponential blocks: bridge out 33.1 s median
// from signing to the ZEC mined and scanned (seen in the mempool at 14.9 s), bridge back 17.1 s
// from the start to the zZEC. Local, so no Tor round trips. At 3 confirmations (earlyConfs 3): the
// speedrun gate's 78.9 s (2026-12-03). Without the early front, the sum of the bridge back's USUAL
// medians (pay, anchor, Lane P, claim, front: 231 s). A guide, never a promise.
const TRIP_TIME = { out: 'about 35 s', back: 'about 20 s', back3: 'about 80 s', backProof: 'about 4 min' };
// The bridge back's payment fee on our chain, in zat: what guidedOut waits for above the amount.
const BACK_FEE_ZAT = 10000n;

// The fee share above which the tab warns before you sign, in either direction: 10% of the
// amount. The house's costs are its gas, about the same for every trip, so a small amount pays a
// large share. Only a payout of nothing or less is refused.
const FEE_WARN_BPS = 1000n;
// The tip the house executor pays over the base fee, as Base's nodes suggest it (0.001 gwei). The
// executor charges an intent's gas at base fee + tip (the worker's gas_price_paid); "fee at most"
// prices it at 2 x the base fee (gasPrice) plus 25% headroom. The founder's first bridge back
// (2026-12-07, base fee about 0.005 gwei) fits it: 0.002 test zZEC reserved, fee at most
// 0.00148235, paid out 0.00126789 (fees 37% of the amount); at base fee + tip the reserve's fee
// is 0.00071153 and the payout 0.00128347 (1.2% above what was paid).
const TIP_WEI = 1000000n;
// The house's entry orders on the test network: 0.001 to 0.01 test zZEC (ORDER_ZAT in
// infra/private-testnet/box-c.yaml), each taking one fill of a quarter of the order up to all of it.
const BACK_ORDER = { min: 100000n, max: 1000000n };
// The bridge back's default amount on the test network. At the founder's trip's gas the reserve's
// fee is about 0.00072 test zZEC whatever the amount, plus the 0.25% protocol fee: 37% at 0.002,
// under 10% from 0.0075; at 0.008 it is about 9.3%, so a rise of the base fee of up to ~8% keeps it
// under. 0.008 fits the house's fresh orders of 0.008 and more (about 1 in 4.5 of 0.001 to 0.01),
// and the 0.01 a guided bridge out brings covers it and our chain's 0.0001 network fee.
const BACK_DEFAULT = '0.008';

/** An amount for reading at a glance: three significant digits ("0.00128"). */
const about = (zat) => {
  const n = BigInt(zat);
  if (n <= 0n) return zz(n);
  return String(Number((Number(n) / 1e8).toPrecision(3)));
};

/** What a trip of `amount` (zat) is expected to pay you and what share of the amount goes in
 *  fees, before you sign: from the same quote as its "fee at most" (sdk.feeQuote, the executor's
 *  price model, the same gas units and cap), priced at what the executor charges (base fee +
 *  TIP_WEI) instead of the signing bound. Out: you lock `amount` plus the open's fee and receive
 *  `amount` in shielded test ZEC; the share is fee / amount. Back: you pay `amount` (plus our
 *  chain's network fee, BACK_FEE_ZAT, said apart) and receive the payout, the amount less the
 *  protocol fee and the reserve's fee; the share is (amount - payout) / amount (a fast payout's
 *  discount, under 1% at the house fronter's prices, comes on top). `bal`: the test zZEC balance
 *  (out only; null: unknown). Returns { maxFee, fee, payout, bps, min, pf }, where `min` is the
 *  smallest amount whose share is at most FEE_WARN_BPS at today's base fee (null: none), or null
 *  with no quote. */
async function tripQuote(dir, amount, bal = null) {
  const share = await small(cfg.escrow, 'premiumShareBps', 16);
  const base = BigInt((await rpc('eth_getBlockByNumber', ['latest', false])).baseFeePerGas);
  const T = FEE_WARN_BPS;
  const ceilDiv = (a, b) => (a + b - 1n) / b;
  const of = (fee) => (amount > 0n ? (fee * 10000n) / amount : 10000n);
  if (dir === 'out') {
    if (bal === null) return null;
    const cap = String(bal > amount ? bal - amount : 0n);
    const max = sdk.feeQuote(sdk.feeGas().open, String(2n * base), share, cap).maxFee;
    if (max === null) return null;
    const want = BigInt(sdk.feeQuote(sdk.feeGas().open, String(base + TIP_WEI), share, cap).want);
    const fee = want < BigInt(max) ? want : BigInt(max);
    // fee / a <= T / 10^4  <=>  a >= 10^4 fee / T
    return { maxFee: BigInt(max), fee, payout: amount, bps: of(fee), min: ceilDiv(10000n * fee, T), pf: 0n };
  }
  const pf = BigInt(await small(cfg.escrow, 'protocolFeeBps', 16));
  const gross = amount - (amount * pf) / 10000n;
  const cap = String(gross > 0n ? gross : 0n);
  const max = sdk.feeQuote(sdk.feeGas().reserveAll, String(2n * base), share, cap).maxFee;
  const want = BigInt(sdk.feeQuote(sdk.feeGas().reserveAll, String(base + TIP_WEI), share, cap).want);
  const fee = max === null || want < BigInt(max) ? want : BigInt(max);
  const payout = gross - fee;
  // (a pf / 10^4 + W) / a <= T / 10^4  <=>  a >= 10^4 W / (T - pf)
  const min = T > pf ? ceilDiv(10000n * fee, T - pf) : null;
  return { maxFee: max === null ? null : BigInt(max), fee, payout, bps: of(amount - payout), min, pf };
}

/** The lines a quote shows before signing: what you receive and the fee share, then, above
 *  FEE_WARN_BPS, a warning with the smallest amount under it (a suggestion; the tab still lets you
 *  sign). Back, the house's orders take at most BACK_ORDER.max: a larger minimum is said with the
 *  share at that largest amount. */
function quoteLines(dir, amount, tq) {
  const asset = dir === 'out' ? 'shielded test ZEC' : 'test zZEC';
  const pct = (bps) => `${bps < 10000n ? (Number(bps) / 100).toFixed(1).replace(/\.0$/, '') : Math.round(Number(bps) / 100)}%`;
  const round = (z) => ((z + 9999n) / 10000n) * 10000n; // up to 0.0001
  const net = dir === 'out' ? '' : `, plus our chain's ${about(BACK_FEE_ZAT)} test ZEC network fee`;
  if (dir !== 'out' && tq.payout <= 0n) {
    return { get: `at ${about(amount)} the fees (about ${about(amount - tq.payout)} test zZEC) take the whole payout`, warn: tq.min !== null ? `From ${about(round(tq.min))} test zZEC the fees are under ${pct(FEE_WARN_BPS)}.` : '' };
  }
  const get = `you receive about ${about(tq.payout)} ${asset} (fees about ${pct(tq.bps)} of the amount${net})`;
  if (tq.bps <= FEE_WARN_BPS) return { get, warn: '' };
  let warn = `Fees are above ${pct(FEE_WARN_BPS)} at this amount: the house's costs are about the same for every trip.`;
  if (tq.min === null) return { get, warn };
  const m = round(tq.min);
  if (dir !== 'out' && m > BACK_ORDER.max) {
    const a = BACK_ORDER.max;
    const atMax = (((a * tq.pf) / 10000n + tq.fee) * 10000n) / a;
    warn += ` At today's gas they fall under ${pct(FEE_WARN_BPS)} only from ${about(m)}, above the house's largest order (${about(a)}, about ${pct(atMax)} in fees).`;
  } else warn += ` From ${about(m)} test zZEC they are under ${pct(FEE_WARN_BPS)}.`;
  return { get, warn };
}

/** C3: whether an exit made here names this tab's own one-time shielded receivers (Lane P), which
 *  the house LP pays: the Zcash wallet in the tab, the house LPs' receivers in this build, and
 *  the sealed transport the receivers travel in to the executor. Where the local gates stand in
 *  for the faucet or the exit's LP (TEST ONLY: `standIn`, the rehearsal's EXIT_STANDIN and
 *  web/app/run-entry.sh; `speedrun`, run-speedrun.sh) the exit keeps a Lane T stand-in root as
 *  before, so a stand-in and an LP never both pay it. */
const laneP = () => !dev && !!cfg && zcOn() && !!cfg.receivers && !!(transport && transport.seal) && !cfg.standIn && !cfg.speedrun;
// The house LP's fill sizes (LP_MIN_FILL and LP_MAX_FILL in infra/rehearsal/compose.yaml and
// box-c.yaml, rehearsal.env.example): one exit is one fill of the house LP, which holds one live
// fill per order, so an exit is paid well within its hour.
const EXIT_FILL = { min: 25000n, max: 1000000n };

/** Whether a provider pays an exit made in this tab, on this build's chains: the local test's
 *  house (dev), the rehearsal's exit stand-in (TEST ONLY, standIn.exit; the local gate, standIn.gate), or the house LP, which
 *  pays the exit's Lane P receivers (laneP, roadmap C3). A build without them (no Zcash wallet,
 *  or no sealed transport) names a stand-in receiver that no LP pays: guided mode then shows
 *  the way out as not served here and makes the way back its trip. */
const outServed = () => !!dev || !!(cfg && cfg.standIn && (cfg.standIn.exit || cfg.standIn.gate)) || laneP();
const OUT_LATER = 'Bridge out is not served by this build: it has no Zcash wallet in the tab or no sealed transport for your receivers, so no provider would pay an exit made here. Switch to "back" for the trip that works now.';

/** The wait for a final checkpoint, in words, when the light client's challenge window is long
 *  (the test network's 1200 s: a checkpoint is final 20 minutes after it is posted, and posted
 *  some minutes after the block): "about 20–60 minutes on the test network"; null for a short
 *  window (the local tests' cut ones), where USUAL.anchor's seconds hold. Read once. */
let finalWin = null;
async function finalWait() {
  if (finalWin === null) finalWin = Number(BigInt(sdk.decodeWord(await ethCall(cfg.lightClient, selector('challengeWindow()')))));
  return finalWin >= 600 ? `about ${Math.round(finalWin / 60)}–${Math.round((2 * finalWin) / 60)} minutes on the test network` : null;
}

const amountIn = (id) => {
  try {
    return parseZz($(id).value);
  } catch {
    return null;
  }
};

/** The card's legs, button and lines for the direction and step now (no chain reads). */
function drawCard() {
  const out = G.dir === 'out';
  const zcName = 'our Zcash test chain';
  $('v-guided').dataset.dir = G.dir;
  $('v-guided').dataset.step = String(G.step);
  $('g-dir-out').setAttribute('aria-pressed', String(out));
  $('g-dir-back').setAttribute('aria-pressed', String(!out));
  $('i-exit').hidden = !out;
  $('i-entry').hidden = out;
  $('l-from-out').hidden = !out;
  $('l-from-back').hidden = out;
  $('g-from-chain').textContent = out ? netName() : zcName;
  $('g-to-chain').textContent = out ? zcName : netName();
  $('g-from-asset').textContent = out ? 'test zZEC' : 'shielded test ZEC';
  $('g-to-asset').textContent = out ? 'shielded test ZEC' : 'test zZEC';
  $('g-from-coin').src = `../brand/coin-${out ? 'zzec' : 'zec'}.svg`;
  $('g-to-coin').src = `../brand/coin-${out ? 'zec' : 'zzec'}.svg`;
  const a = amountIn(out ? 'i-exit' : 'i-entry');
  const q = G.q && G.q.dir === G.dir && G.q.amount === a ? G.q : null;
  // Out: the exit's provider pays the locker the order's amount in ZEC. Back: about the payout, the
  // amount less the protocol fee and the reserve's expected fee (tripQuote, read in cardRefresh).
  const tq = q && q.tq ? q.tq : null;
  if (a === null) $('g-to-amt').textContent = '—';
  else if (out) $('g-to-amt').textContent = zz(a);
  else $('g-to-amt').textContent = tq ? `about ${zz(tq.payout > 0n ? tq.payout : 0n)}` : `up to ${zz(a)}`;
  // What you receive and the fee share, before you sign; a warning above FEE_WARN_BPS.
  const ql = tq && a !== null && !(out && !outServed()) ? quoteLines(G.dir, a, tq) : null;
  $('g-share').hidden = !ql;
  $('g-share').textContent = ql ? `${ql.get[0].toUpperCase()}${ql.get.slice(1)}.${ql.warn ? ` ${ql.warn}` : ''}` : '';
  $('g-share').classList.toggle('warn', !!(ql && ql.warn));
  $('g-to-sub').textContent = out ? 'to your shielded address, found by your wallet in this tab' : 'to your address, paid by the house once your payment is seen';

  // One main button: the step now, in the direction shown. Where no provider pays an exit made
  // in this tab (outServed), the way out shows its button disabled, with the reason.
  const s = G.step;
  const served = outServed();
  const main = s === 1 ? 'g-wallet' : s === 2 ? 'g-coins' : out ? (s === 3 || !served ? 'g-out' : null) : s <= 4 ? 'g-back' : s === 5 ? 'g-see' : null;
  for (const id of ['g-wallet', 'g-coins', 'g-out', 'g-back', 'g-see']) $(id).hidden = id !== main;
  $('g-out').textContent = served ? 'bridge to shielded ZEC' : 'bridge out: not in this build';
  if (!G.busy) $('g-out').disabled = !served;
  // The way back pays from this tab's shielded notes (the joined entry): what it needs, and why
  // its button waits.
  const zbal = Z.state ? BigInt(Z.state.spendable) : null;
  const need = a === null ? null : a + BACK_FEE_ZAT;
  const backWait = !out && s === 4 && zcOn() && cfg.receivers ? (zbal === null ? 'sync' : need !== null && zbal < need ? 'low' : null) : null;
  // A payout of nothing or less: refused, not only warned (the fees take it all).
  const noPayout = !out && !!tq && tq.payout <= 0n;
  if (!G.busy) $('g-back').disabled = s < 4 || !!backWait || noPayout;
  // A bridge back found again after a reload (R, resumeFill): the advanced step's words and button.
  const res = !out && s === 4 && R.offered ? R.offered : null;
  $('g-back').textContent = res && res.decision === 'pay' ? 'pay the LP from this tab' : 'bridge back';
  if (res && !G.busy) $('g-back').disabled = res.decision === 'pay' ? !!backWait : res.decision === 'prove' || res.decision === 'claimed';
  const amt = a === null ? 'the amount' : zz(a);
  const early = earlyOn();
  const slow = !out && !early && G.finalWait ? G.finalWait : null;
  let why;
  if (s === 1) why = 'Connect a browser wallet, or make keys in this tab: 24 words that are your one backup for both sides of the trip.';
  else if (s === 2) {
    why = (served && !laneP()) || !zcOn()
      ? 'Get test zZEC from the faucet on the Base test network: the token there that stands for ZEC. Test coins have no value.'
      : 'Get test coins with the code from your invitation: test zZEC on the Base test network, and shielded test ZEC on our Zcash test chain for the bridge back. This tab works a short proof of work for each, about a minute each on a PC. Test coins have no value.';
  } else if (out && !served) why = OUT_LATER;
  else if (out && s === 3) why = `Lock ${amt} test zZEC on Base; a provider pays you shielded test ZEC on our Zcash test chain. You sign twice; the house sends your signed orders and pays the gas.`;
  else if (out) why = 'Your bridge out is done. Switch to "back" to bring shielded test ZEC back as test zZEC.';
  else if (s < 4) why = 'Bridge out first: the way back pays from the shielded test ZEC that the way out brings to this tab.';
  else if (s === 4 && backWait === 'sync') why = 'Your wallet in this tab is still reading our Zcash test chain; the bridge back opens once it shows your shielded test ZEC.';
  else if (s === 4 && backWait === 'low') {
    why = `The bridge back pays ${amt} shielded test ZEC and a ${zec(BACK_FEE_ZAT)} network fee from this tab; your wallet has ${zec(zbal)} spendable. ${served ? 'Bridge out first, or lower the amount.' : 'The shielded test ZEC from your code shows here once our chain mines it; or lower the amount.'}`;
  } else if (s === 4 && noPayout) {
    why = `${ql.get[0].toUpperCase()}${ql.get.slice(1)}: raise the amount. ${ql.warn}`;
  } else if (s === 4) {
    why = early
      ? `Pay ${amt} shielded test ZEC to a provider from this tab. On these test networks the house fronts your test zZEC on Base ${earlyWhen()} and settles with the provider afterwards: keep the tab open until it arrives.`
      : `Pay ${amt} shielded test ZEC to a provider from this tab; the tab proves your payment (Lane P) and the house pays you test zZEC on Base: keep the tab open until it arrives.`;
    if (!dev) why += ' It takes any open order whose receivers are published here, the house\'s included; finding one usually takes a few minutes.';
    if (slow) why += ` The proof waits for a final checkpoint of our chain on Base: ${slow}.`;
  } else if (s === 5) why = G.out ? 'Your round trip is done. The explorer, read from the chain, shows it with your rows marked.' : 'Your bridge back is done. The explorer, read from the chain, shows it with your rows marked.';
  else {
    why = G.out
      ? 'Round trip done: test zZEC went out to shielded test ZEC and came back, all from this tab. The explorer below shows it.'
      : 'Bridge back done: shielded test ZEC came back as test zZEC, all from this tab. The explorer below shows it.';
    if (cfg.pool) why += ' Next, the p00ls: shielded pools on Base for the test zZEC you hold, under advanced, p00ls.';
  }
  if (res && !(res.decision === 'pay' && backWait)) why = resumeText(res);
  $('g-why').textContent = why;
  const time = slow || `${out ? TRIP_TIME.out : early ? (earlyN() === 0 ? TRIP_TIME.back : TRIP_TIME.back3) : TRIP_TIME.backProof} in our runs`;
  const fee = q && q.fee !== null && q.fee !== undefined ? `fee ≤ ${zz(q.fee)} test zZEC` : 'fee: at most what you sign';
  $('g-fee').textContent = out && !served ? 'bridge out: not in this build' : `${fee} · the house pays the gas · ${time}`;
  // Balances, when known.
  // The card's last read, else the balance read for this signer by another read (cardRefresh's
  // own, or the "what these words hold" box's); "reading…" while a signer has none yet (the live
  // run of 2026-12-08 said "connect a wallet" after "save keys", with the tab's key in place).
  const me = S.signer ? S.signer.address : null;
  const bal = !me ? null : G.q && G.q.bal !== undefined && G.q.bal !== null && G.q.me === me ? G.q.bal : G.bal && G.bal.me === me ? G.bal.v : H.me === me && typeof H.bal === 'bigint' ? H.bal : null;
  if (out) $('g-from-sub').textContent = bal !== null ? `balance ${zz(bal)} test zZEC` : !me ? 'balance: connect a wallet to see it' : H.failed === me ? 'balance: not read yet (the chain did not answer); this tab reads it again' : 'balance: reading…';
  else $('g-from-sub').textContent = zbal !== null ? `spendable ${zec(zbal)} shielded test ZEC` : zcOn() ? 'spendable: make your keys to see it' : 'no Zcash wallet in this build';
  $('g-bal').textContent = bal === null ? '' : `${zz(bal)} test zZEC${zbal === null ? '' : ` · ${zec(zbal)} shielded test ZEC`}`;
}

/** The step tracker under the card, drawn from the direction's progress strip (trip()): a mark
 *  and a word for each stage, done, now or not yet. */
function drawTrack() {
  if (!G.on) return;
  const out = G.dir === 'out';
  const box = $(out ? 'trip-exit' : 'trip-entry');
  // "seen, confirming": the LP's payment is in the mempool, not yet in a block (watchMempool).
  const names = out ? ['locked', box.dataset.seen ? 'paid: seen, confirming' : 'paid', 'received'] : ['reserved', 'paid', earlyOn() ? earlyStage() : 'proven', 'received'];
  const at = box.hidden ? 0 : Number(box.dataset.at);
  const waiting = !box.hidden && box.hasAttribute('data-wait');
  $('g-track').replaceChildren(...names.map((n, i) => {
    const s = i < at ? 'done' : i === at && waiting ? 'now' : 'todo';
    const li = el('li', null, { 'data-s': s });
    if (s === 'now') li.setAttribute('aria-current', 'step');
    li.append(el('span', null, { class: 'dot', 'aria-hidden': 'true' }), el('span', n, { class: 'tn' }), el('span', ` (${{ done: 'done', now: 'now', todo: 'not yet' }[s]})`, { class: 'sr-only' }));
    return li;
  }));
  $('trip-exit').classList.toggle('g-off', !out);
  $('trip-entry').classList.toggle('g-off', out);
}

/** Reads for the card (balances, the fee bound, the payout), off the click's path; a preview only,
 *  so a failed read keeps the last numbers. */
let cardSeq = 0;
async function cardRefresh() {
  if (!G.on || !cfg) return;
  const seq = ++cardSeq;
  const dir = G.dir;
  try {
    const a = amountIn(dir === 'out' ? 'i-exit' : 'i-entry');
    const q = { dir, amount: a, fee: null, me: S.signer ? S.signer.address : null };
    q.bal = S.signer ? await balance() : null;
    // The balance is shown as soon as it is read, even when a later read here fails or a newer
    // refresh replaces this one (the quote's reads come after it).
    if (q.me && S.signer && S.signer.address === q.me) {
      const was = G.bal && G.bal.me === q.me ? G.bal.v : undefined;
      G.bal = { me: q.me, v: q.bal };
      if (was !== q.bal && G.on) drawCard();
    }
    if (G.finalWait === undefined && !dev && BigInt(cfg.lightClient || 0) !== 0n) G.finalWait = await finalWait().catch(() => null);
    if (a !== null && a > 0n && BigInt(cfg.escrow) !== 0n) {
      // As exit() and entry() quote it: the fee bound (out: from what the balance keeps after the
      // lock; back: from the payout), and the expected payout and fee share (tripQuote).
      const tq = await tripQuote(dir, a, q.bal);
      if (tq) {
        q.tq = tq;
        q.fee = tq.maxFee;
        q.payout = tq.payout;
      }
    }
    if (seq !== cardSeq || !G.on) return;
    G.q = q;
    drawCard();
    // The balance can settle step 2 (coins already held): redraw the step once if it moved.
    if (G.on && guidedStep() !== G.step) guide();
  } catch {
    // a preview: the card keeps its last numbers
  }
}

/** Draws guided mode: the header, the card for the step now, the tracker, the sentence on the
 *  step before. */
function guide() {
  if (!G.on) return;
  G.step = guidedStep();
  faucetCodeShow();
  G.dir = G.pick || (G.step >= 4 || !outServed() ? 'back' : 'out');
  // The connect panel closes by itself once the keys are saved and a signer chosen.
  const closing = G.panel && G.step > 1 && G.panelAt === 1;
  if (closing) G.panel = false;
  $('g-panel').hidden = !G.panel;
  $('g-card').hidden = G.panel;
  const a = S.signer && S.signer.address;
  $('g-connect').textContent = a ? `${a.slice(0, 6)}…${a.slice(-4)}` : 'connect wallet';
  $('g-connect').setAttribute('aria-expanded', String(G.panel));
  $('g-connect').setAttribute('aria-label', a ? `your account ${a}, ${S.signer.kind}` : 'connect wallet');
  $('g-who').hidden = !a;
  if (a) $('g-who').textContent = `connected: ${S.signer.kind}\n${grouped(a)}${S.words ? '' : '\nyour shielded side needs 24 words: make them below'}`;
  $('g-keys').hidden = !!S.words;
  $('g-restore-open').hidden = !!S.words;
  $('g-opt-wallet').hidden = !!(S.signer && S.saved);
  drawCard();
  drawTrack();
  gpDraw();
  for (const draw of GCARDS.values()) draw();
  say('g-said', G.step > 1 ? guidedSaid(G.step === 4 && !outServed() ? 2 : G.step - 1) : '');
  $('v-explorer').hidden = !G.seen;
  $('main').classList.toggle('wide', G.seen);
  markPrimary();
  if (closing) $('h-card').focus();
  cardRefresh();
}

function openPanel(open) {
  G.panel = open;
  G.panelAt = G.step;
  guide();
  (open ? $('h-panel') : $('g-connect')).focus();
}

async function guidedKeys() {
  if (!S.words) makeWords();
  if (!S.signer) setSigner(tabSigner()); // a browser wallet chosen first keeps signing; the words make the shielded side
}

async function guidedCoins() {
  const before = await balance();
  try {
    await coins();
  } finally {
    // The test zZEC counts once it is in, even if the code's shielded test ZEC stopped on the
    // way (F.zec: the step stays, and its button asks for that again).
    const after = await balance();
    if (after > before) G.coins = after - before;
  }
}

/** TEST ONLY, local and LAN testing (the rehearsal's EXIT_STANDIN=1, checklist gap 14): asks
 * the rehearsal's exit stand-in to pay this tab's address the amount the order locked. The
 * stand-in reads the order on the escrow itself and never pays more than it holds. Not awaited:
 * the step waits for the note to arrive, as with an LP. */
function askExitStandIn(zat) {
  const body = JSON.stringify({ orderId: S.exit.orderId, address: Z.address, zat: String(zat) });
  fetch(cfg.standIn.exit, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body })
    .then(async (r) => {
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `HTTP ${r.status}`);
    })
    .catch((e) => {
      $('exit-zec').textContent += ` The test stand-in did not pay: ${e.message}.`;
    });
}

async function guidedOut() {
  if (!outServed()) throw new Error(OUT_LATER);
  if (!S.exit) await exit();
  const locked = BigInt(S.exit.order.amount);
  if (!zcOn()) {
    G.out = { locked, got: null };
    return;
  }
  if (S.exit.paid) {
    // C3: the house LP pays the exit's own receivers; the step is done once the test ZEC is in
    // the tab ("paid on the Zcash side"), and the strip moves to "received" when the escrow
    // settles the LP's claim.
    $('exit-zec').textContent = 'Waiting for the house LP to pay your exit\'s one-time receivers on our Zcash chain; your wallet in this tab finds the payment. Usually a few minutes.';
    G.out = { locked, got: await S.exit.paid };
    return;
  }
  const before = (await zcUntil(() => true)).state.total;
  trip('trip-exit', 1, { wait: true });
  if (cfg.standIn) {
    $('exit-zec').textContent = 'Waiting for a provider to pay your shielded address. In this local test the gate stands in for the provider, and the exit names a stand-in receiver.';
    // An exit's LP pays the locker the order's amount in ZEC; the protocol fee comes out of the
    // LP's zZEC, and the intent fee was paid in zZEC when the order opened. So the stand-in pays
    // exactly what the tab locked, never more.
    await report({ section: 'guided', zecWanted: true, address: Z.address, zat: String(locked) });
    if (cfg.standIn.exit) askExitStandIn(locked);
  }
  const need = parseZz($('i-entry').value) + BACK_FEE_ZAT; // what step 4 pays, and its fee
  const got = await zcUntil((m) => m.state.total > before && m.state.notes.some((n) => n.spent === null && !n.pending && BigInt(n.value) >= need), 1800000);
  const arrived = got.state.total - before;
  trip('trip-exit', 3, { done: true, result: `${zec(arrived)} shielded test ZEC in this tab` });
  $('exit-zec').textContent = '';
  G.out = { locked, got: BigInt(arrived) };
}

async function guidedBack() {
  await backAction();
  // Done here, unless the tab lost the fill on the way (a reload: the resume finishes it).
  if (S.fill) G.back = true;
}

async function guidedSee() {
  await refreshExplorer();
  G.seen = true;
  guide();
  $('v-explorer').scrollIntoView({ block: 'start' });
}

/** A guided button: disabled and marked busy while its step runs (the amounts and the direction
 *  held too), usable again if the step stopped, so a click retries. */
const HELD = ['i-exit', 'i-entry', 'g-dir-out', 'g-dir-back'];
function guidedOn(id, fn) {
  on(id, async () => {
    $(id).disabled = true;
    $(id).setAttribute('aria-busy', 'true');
    G.busy = true;
    for (const h of HELD) $(h).disabled = true;
    try {
      await fn();
    } finally {
      G.busy = false;
      for (const h of HELD) $(h).disabled = false;
      $(id).removeAttribute('aria-busy');
      $(id).disabled = false;
    }
  });
}

// ------------------------------------------------------------------ the guided p00ls card

// Deposit, send and withdraw in the p00ls on the guided page (the founder's request of
// 2026-12-07). The card holds the advanced p00ls view's own amount, asset, "max now" line, merge
// button, "send to" and invite code fields, strip and log (SLOTS), and its one button calls the
// same pools.js actions as the advanced steps' buttons: nothing is proven or relayed differently,
// and switching modes moves the same elements, so nothing is lost.
const PTABS = {
  deposit: { act: 'bDeposit', go: 'sign the deposit', amount: 'you deposit', lede: 'From your EVM address into a p00l: the asset and the amount are public on the way in. You sign twice; the house sends it, so you need no ETH.' },
  send: { act: 'bTransfer', go: 'prove and send', amount: 'you send', lede: 'Inside the p00l, proven in this tab: the chain sees notes spent and made, not the amount or the recipient.' },
  withdraw: { act: 'bWithdraw', go: 'prove and withdraw', amount: 'you withdraw', lede: 'Out to your EVM address, proven in this tab like a send; on the way out the amount and your EVM address are public.' },
  swap: { act: 'bSwap', go: 'get a quote', amount: 'you pay', lede: 'A demo swap with the house\'s desk on the {stage}: test assets with no value. First get the desk\'s quote (the price, its spread, its sources\' age, and how long it holds); then swap at that price, or not. You pay the house by a private transfer proven in this tab, and it sends the other asset back the same way: two transfers, so you trust the house for the second. Listed in the explorer as a demo swap.' },
};
const PHELD = ['i-pamount', 'i-passet', 'i-pto', 'i-pcode', 'i-pswapto', 'g-pt-deposit', 'g-pt-send', 'g-pt-withdraw', 'g-pt-swap', 'g-pflip', 'b-pmax', 'b-pmerge', 'b-pfeenote', 'g-pdmax', 'b-ppublic', 'g-pfix'];

/** A new tab, asset, pair, amount or recipient in the p00ls card: the stop said for the last press
 *  no longer applies, so it goes (with the strip that pointed at it). The live run of 2026-12-08:
 *  after the gift the card already said "quote and swap", a press swapped the field's 1 tzZEC and
 *  stopped ("1 tzZEC is more than the 0.0118 tzZEC you hold"); that line stayed under the send tab
 *  with pUSD picked, as if it were about the pUSD send. Not while an action runs. */
function gpStale() {
  if (G.pbusy) return;
  if ($('g-prun').textContent) say('g-prun', '');
  const box = $('pool-trip');
  if (!box.hidden && !box.hasAttribute('data-done') && !box.hasAttribute('data-wait')) {
    box.hidden = true;
    if (G.on) gpLine();
  }
}

/** Why the p00ls card's button waits, in words ('' when it does not). */
function gpWhy() {
  if (!S.words) return 'Make your 24 words first (connect wallet): your p00l wallet comes from them.';
  if (!S.signer) return 'Connect a wallet, or use the key from your words, first.';
  if (!S.saved) return 'Save your keys first: type two of your words back.';
  if (G.ptab === 'swap' && DESK.ok === false) return DESK.why;
  if (G.ptab === 'swap' && pools && $('i-pswapto').value === $('i-passet').value) return 'Pick two different assets: the one you pay and the one you get.';
  // No note of the asset (or of the fee asset) in the p00l yet: a deposit first (pools.js spendWhy).
  if (G.ptab !== 'deposit' && pools && pools.spendWhy && pools.spendWhy()) return pools.spendWhy();
  // More than the p00l holds of the asset picked: greyed before the press, in its words (the
  // live run of 2026-12-08 learned it only from the stop after pressing).
  const over = gpOver();
  if (over) return over;
  // Over what one spend moves now (the notes are split): greyed before the press too, with the
  // one action that helps beside it (gpFix). The founder's 2026-12-08 test learned it only from
  // the stop: "not started: max now: 35.1 pUSD: one send of pUSD spends one pUSD note …".
  const cap = gpCap();
  if (cap) return cap.words;
  return '';
}

/** The amount over what one spend of the tab's kind moves now, from the max the card last drew
 *  (pools.js overNow, no network): { words, fix, max, a } or null. */
function gpCap() {
  if (G.ptab === 'deposit' || !pools || !pools.overNow || !pools.W || !pools.W.state) return null;
  const a = pools.byId($('i-passet').value);
  if (!a) return null;
  let v;
  try {
    v = pools.parse($('i-pamount').value, a.decimals);
  } catch {
    return null;
  }
  if (!v) return null;
  const o = pools.overNow(v, G.ptab === 'withdraw' ? 'withdrawal' : 'transfer');
  if (!o) return null;
  return { ...o, a, words: o.why.replace(/^not started: /, '').replace(/^./, (c) => c.toUpperCase()) };
}

/** The one button beside the greyed reason: "merge my notes" (the fee asset: one spend then takes
 *  what two did) or "use the max now: X" (another asset: one spend takes one note of it). */
function gpFix() {
  const b = $('g-pfix');
  const c = G.on && !G.pbusy && !$('g-pcard').hidden ? gpCap() : null;
  b.hidden = !(c && c.fix);
  if (b.hidden) return;
  b.dataset.fix = c.fix;
  b.dataset.v = pools.fmt(c.max, c.a.decimals);
  b.textContent = c.fix === 'merge' ? 'merge my notes' : `use the max now: ${b.dataset.v} ${c.a.symbol}`;
}

/** The amount over what this p00l wallet holds of the asset picked (send, withdraw, swap), in
 *  words; '' when it is not, or not known yet. */
function gpOver() {
  if (G.ptab === 'deposit' || !pools || !pools.W || !pools.W.state) return '';
  const a = pools.byId($('i-passet').value);
  if (!a) return '';
  let v;
  try {
    v = pools.parse($('i-pamount').value, a.decimals);
  } catch {
    return '';
  }
  const held = BigInt(pools.W.state.balance[a.id] || '0');
  return v > held ? `${pools.fmt(v, a.decimals)} ${a.symbol} is more than the ${pools.fmt(held, a.decimals)} ${a.symbol} you hold in this p00l: lower the amount (the max button puts the most one ${G.ptab === 'withdraw' ? 'withdrawal' : G.ptab === 'swap' ? 'swap' : 'send'} can move).` : '';
}

/** The p00ls card's button and its reason only (no reads): after a new amount. */
function gpGoState() {
  if (!G.on || $('g-pcard').hidden || G.pbusy || !pools) return;
  const no = gpWhy();
  $('g-pgo').disabled = !!no;
  say('g-pwhy', no || G.pnote || '');
  gpFix();
}

// ------------------------------------------------------------------ more guided cards

// The card grid (#g-grid in index.html): the bridge and the p00ls card are drawn by guide() itself;
// any other card is one `.g-cell` in the grid with a data-card name, and its draw function here,
// called by guide() on every redraw. The names card is the first; a later card (moving between
// chains, say) adds its cell and one gcard() call, nothing else.
const GCARDS = new Map();
const gcard = (name, draw) => GCARDS.set(name, draw);

// The names card: the advanced names view's actions (names.js), one tab each.
const NTABS = {
  claim: { act: 'bClaim', go: 'sign and claim', label: 'the name you want', input: 'i-nlabel',
    lede: 'A name such as alice.p00r points at your short p00l address, so anyone can pay you in the p00ls by name. Your name key, from your 24 words, signs; the house sends it, so you need no ETH. One name per invite code; it lasts a year. A name is public; payments to it stay private.' },
  pay: { act: 'bLook', go: 'look up', label: 'pay a name', input: 'i-nlook',
    lede: 'Look a name up, then pay it in the p00ls card: "send to" takes the name, and the p00l address it points at is read from the registry in this tab.' },
  mine: { act: 'bMine', go: 'read my names', label: '', input: '',
    lede: 'The names your name key holds, read from the registry in this tab. Renew one for another year, update what it points at, transfer it to another name key, or release it (transfer and release are asked twice).' },
};

/** Why the names card's button waits, in words ('' when it does not). */
function gnWhy() {
  if (!S.words) return 'Make your 24 words first (connect wallet): your name key comes from them.';
  if (!S.signer) return 'Connect a wallet, or use the key from your words, first.';
  if (!S.saved) return 'Save your keys first: type two of your words back.';
  return '';
}

function gnDraw() {
  const card = $('g-ncard');
  card.hidden = !cfg || !cfg.names || !cfg.names.registry || !cfg.pool || G.panel;
  if (card.hidden) return;
  const t = NTABS[G.ntab];
  for (const k of Object.keys(NTABS)) $(`g-nt-${k}`).setAttribute('aria-pressed', String(G.ntab === k));
  card.dataset.tab = G.ntab;
  if (t.input) {
    $('l-nname').htmlFor = t.input;
    $('l-nname').textContent = t.label;
  }
  $('g-nend').textContent = `.${(cfg.names.endings || ['p00r'])[0]}`;
  $('g-nchain').textContent = `names · ${netName()}`;
  $('g-nlede').textContent = t.lede;
  const no = gnWhy();
  if (!G.nbusy) {
    $('g-ngo').textContent = t.go;
    $('g-ngo').disabled = !!no;
  }
  say('g-nwhy', no);
  $('g-npay').hidden = !(G.ntab === 'pay' && G.npay);
  if (G.npay) $('g-npay').textContent = `send to ${G.npay} in the p00ls card`;
}
gcard('names', gnDraw);

/** The names card's button: the tab's names.js action; a lookup of a payable name offers the pay. */
async function gnGo() {
  const n = await namesOpen();
  const r = await n.buttons[NTABS[G.ntab].act]();
  if (G.ntab === 'pay') G.npay = r && r.active && r.void === false && !/^0x0*$/.test(r.rec.p00lAddrHash) ? `${r.label}.${n.endings[0]}` : null;
}

/** "send to NAME": the p00ls card's send tab with the name in its "send to", in sight. */
function gnPay() {
  if (!G.npay) return;
  G.ptab = 'send';
  $('i-pto').value = G.npay;
  gpDraw();
  $('g-pcard').scrollIntoView({ block: 'start' });
  $('i-pamount').focus({ preventScroll: true });
}

// ------------------------------------------------------------------ between chains (mc.js)

// The multichain card (DESIGN-multichain-visitor-p00ls-v0.1): shown when config.json names the chains (`mc`);
// it runs only when both p00ls take P2 proofs (cfg.mc.proofs === 'p2'), else one line says the CLI has it.
// Its module, a pool worker of its own and the pool module load on its first button.
let mcP = null;
let mcv = null;
const mcOn = () => !!(cfg && cfg.mc && Array.isArray(cfg.mc.spokes));
const mcReady = () => mcOn() && cfg.mc.proofs === 'p2' && S.saved && !!S.signer;
const mcSpoke = (id) => [...cfg.mc.spokes, cfg.mc.hub].find((x) => Number(x.chainId) === Number(id));

/** One chain's JSON-RPC through this site's route for it (/rpc/<chain id>), as rpc() for /rpc. */
async function mcPost(chainId, method, params = []) {
  const sp = mcSpoke(chainId);
  if (!sp || !/^\/rpc\/\d+$/.test(sp.rpc || '')) throw new Error(`no route for chain ${chainId} in this build`);
  const r = await fetch(sp.rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method, params }) });
  const j = await r.json().catch(() => null);
  const why = !j ? `HTTP ${r.status}, not JSON` : j.error ? (typeof j.error === 'string' ? j.error : j.error.message || JSON.stringify(j.error)) : !r.ok ? `HTTP ${r.status}` : null;
  if (why) throw Object.assign(new Error(`${method} on ${sp.name || chainId}: ${why}`), { status: r.status });
  return j.result;
}

/** The EVM side for the card: the tab key signs here; a browser wallet signs and sends on the chain asked
 *  (switched to it, then back to this page's chain, which its typed data need). */
function mcSigner() {
  const s = S.signer;
  if (!s.wallet) return { address: s.address, signTx: s.signTx };
  return {
    address: s.address,
    async sendTx(chainId, tx) {
      await s.provider.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: '0x' + Number(chainId).toString(16) }] });
      try {
        return await s.provider.request({ method: 'eth_sendTransaction', params: [{ from: s.address, to: tx.to, data: tx.data, value: tx.value, ...(tx.gas ? { gas: tx.gas } : {}) }] });
      } finally {
        await s.provider.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: '0x' + cfg.chainId.toString(16) }] }).catch(() => {});
      }
    },
  };
}

function mcOpen() {
  mcP ||= (async () => {
    if (!mcOn()) throw new Error('no chains to move between in this build (config.json has no mc)');
    if (cfg.mc.proofs !== 'p2') throw new Error('moving between chains is in the CLI only on this build');
    if (!mcReady()) throw new Error('moving between chains opens once your keys are saved (round trip, step 3)');
    if (!sdk.mcCheckSpend || !sdk.mcWithState) throw new Error('this build\'s SDK has no multichain card: rebuild crates/p00r-sdk-wasm');
    if (!S.signer.wallet && !S.signer.signTx) throw new Error('this tab key cannot sign transactions: rebuild crates/p00r-sdk-wasm');
    const { mcView } = await import('./mc.js');
    const v = mcView({ cfg, sdk, $, el, workerUrl, signer: mcSigner(), post: mcPost, seed64: () => sdk.seedBytes(S.words.join(' ')),
      onChange: () => {
        if (G.on) gmDraw();
      } });
    mcv = v;
    await v.start();
    return v;
  })().catch((e) => {
    mcP = null;
    mcv = null;
    throw e;
  });
  return mcP;
}

function mcUnlock() {
  // In the `soon` list (soon.js): the link and the view show, greyed, with the reason.
  const soon = SOON.includes('mc');
  $('nav-chains').hidden = !mcOn() && !soon;
  const open = mcReady() && !soon;
  $('chains-locked').hidden = open;
  $('chains-locked').className = soon ? 'soon-why' : 'err';
  $('chains-locked').textContent = soon ? FEATURES.mc.why : !mcOn() ? 'No chains to move between in this build.' : cfg.mc.proofs !== 'p2' ? 'moving between chains is in the CLI only on this build' : 'Opens once your keys are saved (round trip, step 3).';
  $('b-mfind').disabled = !open;
}

/** Why the card's button waits, in words ('' when it does not). */
function gmWhy() {
  if (!S.words) return 'Make your 24 words first (connect wallet): each journey\'s key comes from them.';
  if (!S.signer) return 'Connect a wallet, or use the key from your words, first.';
  if (!S.saved) return 'Save your keys first: type two of your words back.';
  return '';
}

function gmDraw() {
  const card = $('g-mcard');
  const soon = SOON.includes('mc');
  card.hidden = (!mcOn() && !soon) || G.panel;
  if (card.hidden) return;
  if (soon) {
    // In the `soon` list (soon.js): the card's name, its greyed button and the reason (soon.js's line).
    $('g-mstage').textContent = `${cfg.stage || 'private testnet'} · test assets`;
    for (const id of ['g-mcli', 'g-mlede', 'g-mform', 'g-mmore', 'g-mclaim', 'g-mwhy']) $(id).hidden = true;
    $('g-mact').hidden = false;
    $('g-mgo').textContent = 'read the chains';
    return;
  }
  const cli = cfg.mc.proofs !== 'p2';
  $('g-mstage').textContent = `${cfg.stage || 'private testnet'} · test assets`;
  $('g-mcli').hidden = !cli;
  for (const id of ['g-mlede', 'g-mform', 'g-mact', 'g-mmore']) $(id).hidden = cli;
  if (cli) return;
  if (!mcv) {
    $('i-mfrom').replaceChildren(...cfg.mc.spokes.map((x) => el('option', x.name, { value: String(x.chainId) })));
    $('g-mto').textContent = cfg.mc.spokes[1].name;
    const no = gmWhy();
    if (!G.mbusy) {
      $('g-mgo').textContent = 'read the chains';
      $('g-mgo').disabled = !!no;
    }
    say('g-mwhy', no);
    return;
  }
  if (!G.mbusy) $('g-mgo').textContent = mcv.V.J && mcv.V.J.deposit && mcv.V.J.deposit.resume && !mcv.V.J.exit ? 'send (go on with the exit)' : 'send';
}
gcard('mc', gmDraw);

/** The card's main button: the first time it opens the card (reads the chains, finds earlier journeys); then it sends. */
async function gmGo() {
  if (!mcv) return mcOpen();
  return mcv.buttons.go();
}

// ------------------------------------------------------------------ the swap tab (the house's desk)

// The swap tab runs the advanced view's "swap with the house" in two presses (quote first, the
// founder's decision of 2026-12-09): "get a quote" (pools.js bQuote: the fee note when one is
// needed, then the desk's quote, shown and held) and "swap at this price" (pools.js bSwap: pays
// that quote, never a second one; refused once it expired). The card shows the quote and counts
// down its time by the chain's clock; at 0 the swap waits and the button offers a new quote. The desk is asked for its description
// (GET /swapdesk/v1/swap/desk: no quote, nothing counted) when the card draws, at most every 15 s
// while it does not answer and every 60 s while it does; a desk that does not answer greys the tab.
const DESK = { ok: null, info: null, why: '', at: 0, p: null, usd: {} };
const deskHere = () => !!(cfg && cfg.pool && cfg.pool.swap && !cfg.pool.withdrawOnly);
function gpDesk(force = false) {
  if (!deskHere() || DESK.p) return DESK.p;
  if (!force && DESK.at && Date.now() - DESK.at < (DESK.ok ? 60000 : 15000)) return null;
  DESK.p = (async () => {
    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), 8000);
    try {
      const r = await fetch('/swapdesk/v1/swap/desk', { signal: ac.signal, cache: 'no-store' });
      const j = await r.json().catch(() => null);
      if (!r.ok || !j || !Array.isArray(j.assets)) throw new Error(r.ok ? 'it answered something else' : `it answered ${r.status}`);
      Object.assign(DESK, { ok: true, info: j, why: '' });
    } catch (e) {
      const how = e.name === 'AbortError' ? 'no answer in 8 s' : /fetch|network/i.test(String(e.message)) ? 'no answer' : String(e.message || e);
      Object.assign(DESK, { ok: false, why: `The house's swap desk does not answer right now (${how}), so swaps wait. Deposit, send and withdraw work without it; this page asks the desk again every 15 s.` });
    } finally {
      clearTimeout(t);
      DESK.at = Date.now();
      DESK.p = null;
    }
    gpDraw();
    gpQuote();
  })();
  return DESK.p;
}

/** A 0x address in the desk's words, shortened. */
const short0x = (t) => String(t).replace(/0x[0-9a-fA-F]{40}/g, (a) => `${a.slice(0, 6)}…${a.slice(-4)}`);

/** The swap tab's pair: test zZEC to the test dollar the first time it opens; never one asset twice. */
function gpPair(first) {
  if (!pools) return;
  const A = cfg.pool.assets;
  if (first && !G.pswapSet) {
    G.pswapSet = true;
    const zz = A.find((a) => a.symbol === 'tzZEC') || pools.feeAsset;
    $('i-passet').value = String(zz.id);
    $('i-passet').dispatchEvent(new Event('change'));
  }
  if ($('i-pswapto').value === $('i-passet').value || !$('i-pswapto').value) {
    const to = A.find((a) => a.symbol === 'pUSD' && String(a.id) !== $('i-passet').value) || A.find((a) => String(a.id) !== $('i-passet').value);
    if (to) $('i-pswapto').value = String(to.id);
  }
}

/** The second leg: before a quote, what the desk says of the pair (its spread, each price's
 *  source as the desk labels it, its limits); once quoted, "≈ amount out", the prices with their
 *  ages, and the quote's time left, counted down; then whether the payout came in time. */
function gpQuoteDraw() {
  if (!deskHere()) return;
  const box = $('g-pquote');
  const q = G.pq && G.pq.q;
  if (!q) {
    $('g-pget').textContent = '≈ ?';
    const I = DESK.info;
    if (!I) {
      box.textContent = DESK.ok === false ? DESK.why : 'asking the desk for its terms…';
      return;
    }
    const sym = (id) => (cfg.pool.assets.find((a) => String(a.id) === String(id)) || {}).symbol;
    const [a, b] = [sym($('i-passet').value), sym($('i-pswapto').value)];
    const of = (s) => I.assets.find((x) => x.symbol === s);
    const sp = Math.max(...[a, b].map((s) => (of(s) ? of(s).spreadBps : I.spreadBps)));
    const src = [a, b].filter((s) => of(s)).map((s) => `${s}: ${short0x(of(s).source)}`).join(' · ');
    box.textContent = `quoted when you press the button · spread ${(sp / 100).toFixed(2)}% · ${src} · ${I.limits.swapUsd[0]} to ${Number(I.limits.swapUsd[1]).toLocaleString('en')} USD a swap; a quote holds ${I.quoteSecs} s`;
    return;
  }
  $('g-pget').textContent = `≈ ${q.out}`;
  const leg = (p) => `${p.asset} ${p.usd} USD (${short0x(p.source)}${p.ageSecs === null || p.ageSecs === undefined ? '' : `, ${p.ageSecs} s old`}${p.check && typeof p.check === 'object' ? `, checked against ${p.check.source}` : typeof p.check === 'string' ? `, ${p.check}` : ''})`;
  const head = `the desk's quote: ${q.in} ${q.from} for ${q.out} ${q.to}, about ${q.usd} USD · spread ${(q.spreadBps / 100).toFixed(2)}% · ${q.prices.map(leg).join(' · ')}${q.attribution ? ` · ${q.attribution}` : ''} · `;
  let tail;
  if (G.pq.settled) {
    tail = G.pq.settled.late ? 'your payment landed after the quote expired: the house paid it back in the asset you sent' : 'paid within the quote';
  } else {
    const left = Math.max(0, Math.round((G.pq.end - performance.now()) / 1000));
    tail = left > 0 ? `valid ${clock2(left)}` : G.pq.paying ? 'expired: a payment landing now is paid back in the asset you sent' : 'expired: get a new quote';
  }
  box.replaceChildren(document.createTextNode(head), el('span', tail, { class: 'left' }));
  if (G.pqseen && G.pqseen[G.pqseen.length - 1] !== box.textContent) G.pqseen.push(box.textContent);
}

/** The quote line in both modes: the guided card's second leg and the advanced swap step show the
 *  same words (the desk's terms, then its quote counting down); in the advanced step a desk that
 *  does not answer holds the swap button with its reason, as the guided tab is greyed. */
function gpQuote() {
  if (!deskHere()) return;
  gpQuoteDraw();
  const adv = $('pswap-quote');
  if (DESK.ok === false) adv.textContent = DESK.why;
  else adv.replaceChildren(...[...$('g-pquote').childNodes].map((n) => n.cloneNode(true)));
  if (pools) {
    // "swap at this price" only while the quote shown is live; "get a quote" otherwise.
    const no = DESK.ok === false || !(S.saved && S.signer) || !!(pools.spendWhy && pools.spendWhy());
    $('b-pquote').disabled = no;
    $('b-pswap').disabled = no || !gpLive();
    $('b-pquote').textContent = gpSwapGo() === 'get a quote' ? 'get a quote' : 'get a new quote';
    if (G.on && G.ptab === 'swap' && !G.pbusy) $('g-pgo').textContent = gpSwapGo();
  }
}

/** The quote shown is the one pools.js holds, not paid yet, and live: its seconds left, counted by
 *  the chain's clock from the press (pools.js secsLeft), are not over. "swap at this price" pays it. */
function gpLive() {
  const h = pools && pools.heldQuote && pools.heldQuote();
  return !!(G.pq && h && h.q === G.pq.q && !G.pq.paying && !G.pq.settled && G.pq.end > performance.now());
}

/** The swap tab's button: "get a quote", "swap at this price" while the quote is live, "get a new
 *  quote" once it expired (or was dropped unpaid). */
function gpSwapGo() {
  if (gpLive()) return 'swap at this price';
  return G.pq && !G.pq.paying && !G.pq.settled ? 'get a new quote' : 'get a quote';
}

/** The pools.js view's swap hooks (display only), once the view is open. */
function gpHooks(p) {
  if (p.hooks.quoted) return;
  p.hooks.quoted = (q, left) => {
    for (const x of q.prices) DESK.usd[x.asset] = Number(x.usd);
    clearInterval(G.pqTick);
    G.pq = { q, end: performance.now() + left * 1000, settled: null };
    gpQuote();
    G.pqTick = setInterval(() => {
      if (!G.pq || G.pq.settled) return clearInterval(G.pqTick);
      if (!document.hidden || G.pq.end <= performance.now()) gpQuote();
      // Expired and not being paid: drawn once more (the swap waits, a new quote offered), then still.
      if (G.pq.end <= performance.now() && !G.pq.paying) clearInterval(G.pqTick);
    }, 1000);
  };
  p.hooks.settled = (s) => {
    if (G.pq) G.pq.settled = s;
    clearInterval(G.pqTick);
    gpQuote();
  };
}

/** A new amount or pair: the last quote no longer applies, shown or held (while no swap runs). */
function gpQuoteReset() {
  if (G.pbusy) return gpQuote();
  if (pools && pools.dropQuote) pools.dropQuote();
  if (!G.pq) return gpQuote();
  clearInterval(G.pqTick);
  G.pq = null;
  gpQuote();
}

/** The swap tab's max: the p00l's max now (pools.js), and under the desk's per-swap limit (98% of
 *  it) once a quote in this tab has shown the asset's price; the desk refuses above it anyway. */
function gpSwapMax() {
  if (!G.on || G.ptab !== 'swap' || !pools || !DESK.info) return;
  const a = pools.byId($('i-passet').value);
  const usd = DESK.usd[a.symbol];
  if (!usd) return;
  const lim = Number(DESK.info.limits.swapUsd[1]) * 0.98;
  const cap = (BigInt(Math.floor((lim / usd) * 1e6)) * 10n ** BigInt(a.decimals)) / 10n ** 6n;
  const v = pools.parse($('i-pamount').value, a.decimals);
  if (v > cap) {
    $('i-pamount').value = pools.fmt(cap, a.decimals);
    G.pnote = `max under the desk's limit of ${Number(DESK.info.limits.swapUsd[1]).toLocaleString('en')} USD a swap, at the last quote's price for ${a.symbol}`;
    say('g-pwhy', G.pnote);
  }
}

/** Draws the p00ls card: the tab, its words, its button and the reason it waits. */
function gpDraw() {
  const card = $('g-pcard');
  card.hidden = !cfg || !cfg.pool || G.panel;
  if (card.hidden) return;
  const only = !!cfg.pool.withdrawOnly;
  if (only) G.ptab = 'withdraw';
  // The swap tab: only with a desk in this build; greyed, with the reason, while it does not answer.
  const desk = deskHere();
  if (desk) gpDesk();
  if (!desk && G.ptab === 'swap') G.ptab = 'deposit';
  $('g-pt-swap').hidden = !desk;
  say('g-pswapwhy', desk && DESK.ok === false ? DESK.why : '');
  const t = PTABS[G.ptab];
  for (const k of Object.keys(PTABS)) {
    $(`g-pt-${k}`).setAttribute('aria-pressed', String(G.ptab === k));
    if (!G.pbusy) $(`g-pt-${k}`).disabled = (only && k !== 'withdraw') || (k === 'swap' && DESK.ok === false);
  }
  $('g-pt-swap').title = DESK.ok === false ? DESK.why : '';
  card.dataset.tab = G.ptab;
  if (G.ptab === 'swap') {
    gpPair(true);
    gpQuote();
  }
  $('l-pamount').textContent = t.amount;
  $('g-pchain').textContent = `p00l · ${netName()}`;
  const lede = t.lede.replace('{stage}', cfg.stage || 'test network');
  $('g-plede').textContent = only ? `Previous p00l (withdraw only). ${lede}` : lede;
  const no = gpWhy();
  const go = $('g-pgo');
  if (!G.pbusy) {
    go.textContent = pools ? (G.ptab === 'swap' ? gpSwapGo() : t.go) : 'open my p00l wallet';
    go.disabled = !!no;
  }
  $('g-pshort-h').hidden = !pools;
  say('g-pwhy', no || (pools ? G.pnote || '' : 'Your p00l wallet is made from your 24 words in this tab. Opening it loads the p00l module, checked against its pin, and reads the p00l for your notes.'));
  gpFix();
  gpLine();
  gpDeposit();
}

/** The card's progress line, from the strip and the log the pools.js actions write: what is
 *  happening now (proving here, step 1 of 2, step 2 of 2 on the split p00l), then done, or
 *  stopped with the reason under it. Every line shown is kept for the gate (G.plines). */
function gpLine() {
  const box = $('pool-trip');
  let t = '';
  if (!box.hidden) {
    const words = box.querySelector('.trip-words').textContent;
    const m = /\[>\]\s+([^[]+)/.exec(words);
    const now = m ? m[1].trim() : '';
    // Where the action is, from the log's lines in order (several can land in one tick, so the
    // line never goes back: after step 1 it stays there until step 2 or the receipt).
    let at = '';
    // A swap in two presses: the quote (a fee note first, only when the payment leaves change),
    // then the payment of that quote (the same proving and parts as a send) and the house's payout.
    let sw = G.pkind === 'quote' ? 'ask' : G.pkind === 'swap' ? 'pay' : '';
    for (const l of $('pool-out').textContent.split('\n')) {
      if (sw && /^a fee note first/.test(l)) sw = 'fee';
      else if (sw && /^quote: /.test(l)) [sw, at] = [G.pkind === 'quote' ? 'ask' : 'pay', ''];
      else if (sw && /^paid the house; /.test(l)) sw = 'paid';
      else if (sw && /^the house sent /.test(l)) sw = 'house';
      else if (/^proving the /.test(l)) at = 'prove';
      else if (/: STARK proof in /.test(l)) at = 'proven';
      else if (/: step 1 of 2: /.test(l)) at = 'step1';
      else if (/: step 2 of 2: /.test(l)) at = 'step2';
      else if (/: mined in block /.test(l)) at = 'sent';
    }
    const to = sw && $('i-pswapto').selectedOptions[0] ? $('i-pswapto').selectedOptions[0].textContent : '';
    const P = { prove: 'proving here, in this tab…', proven: 'proven here; the relayer sends it…', step1: 'step 1 of 2: proven here; the relayer checks the proof and sends part 1…',
      step2: 'step 2 of 2: part 1 landed and locks your note; the relayer sends part 2, which spends it…', sent: 'sent; the desk checks it…' };
    if (box.hasAttribute('data-done')) t = words.replace(/^\[x\]\s+/, '');
    else if (!box.hasAttribute('data-wait')) t = 'stopped: the reason is below';
    else if (sw === 'ask') t = 'asking the desk for a quote…';
    else if (sw === 'fee') t = 'first a small fee note, sent to yourself inside the p00l (your payment leaves change)…';
    else if (sw === 'pay') t = `paying the house: ${at ? P[at] : 'quoted; proving here, in this tab…'}`;
    else if (sw === 'paid') t = `paid; the house checks your payment and sends your ${to}${cfg.pool.split ? ' in two parts' : ''}…`;
    else if (sw === 'house') t = `the house's ${to} landed; reading your new note…`;
    else if (at === 'step2') t = 'step 2 of 2: part 1 landed and locks your note; the relayer sends part 2, which spends it…';
    else if (at === 'step1') t = 'step 1 of 2: proven here; the relayer checks the proof and sends part 1…';
    else if (at === 'proven') t = 'proven here; the relayer sends it…';
    else if (at === 'sent' && /^proving /.test(now)) t = 'sent; the p00l adds the new notes…';
    else if (at === 'prove' || /^proving /.test(now)) t = 'proving here, in this tab…';
    else t = now ? `${now}…` : words;
  }
  say('g-pline', t);
  if (t && G.plines && G.plines[G.plines.length - 1] !== t) G.plines.push(t);
}

/** The deposit tab's line: what the EVM address holds of the asset, and the most a deposit can
 *  take (the relayer's fee is paid from the same balance, with a quarter over it kept aside in
 *  case gas rises before it is priced). */
let gpDepSeq = 0;
async function gpDeposit() {
  const seq = ++gpDepSeq;
  if (G.ptab !== 'deposit' || !pools || !S.signer || !G.on) {
    $('g-pdep').hidden = true;
    return;
  }
  const a = pools.byId($('i-passet').value);
  try {
    const [bal, f] = await Promise.all([pools.onChain(a), pools.relayFee(a, 'deposit')]);
    if (seq !== gpDepSeq) return;
    const keep = f + f / 4n;
    const max = bal > keep ? bal - keep : 0n;
    const v = (x) => `${pools.fmt(x, a.decimals)} ${a.symbol}`;
    // The first deposit of another asset: the fee asset too, or the first send stops on its fee
    // (the founder's test of 2026-12-08: "you have no tzZEC note in this p00l").
    const F = pools.feeAsset;
    const st = pools.W.state;
    const noFee = F && a.id !== F.id && st && !st.notes.some((n) => !n.spent && n.asset === F.id && n.value !== '0');
    const tip = noFee ? ` · deposit a little ${F.symbol} too ("add 0.2 ${F.symbol} for fees" puts it in the amount): every send, withdrawal and swap pays the relayer's fee from a ${F.symbol} note in the p00l` : '';
    $('g-pdep-t').textContent = `in your EVM address: ${v(bal)} · ${bal ? `max now: ${max ? v(max) : '0'} (the relayer's fee, up to ${v(keep)}, is paid from it too)` : 'nothing to deposit yet'}${tip}`;
    $('g-pdmax').hidden = !max;
    $('g-pdmax').dataset.v = pools.fmt(max, a.decimals);
    G.pdepMax = max;
  } catch (e) {
    if (seq !== gpDepSeq) return;
    $('g-pdep-t').textContent = `in your EVM address: not read (${e.message || e})`;
    $('g-pdmax').hidden = true;
  }
  $('g-pdep').hidden = false;
}

/** The card's one button: opens the p00l wallet the first time, then the tab's action, the same
 *  pools.js function the advanced step's button calls. */
async function gpGo() {
  const first = !pools;
  const p = await poolsOpen();
  gpHooks(p);
  if (first) {
    await p.render();
    return;
  }
  $('pool-trip').hidden = true; // the strip shows this action, not the one before
  G.pkind = G.ptab;
  G.pnote = '';
  G.plast = null;
  if (G.ptab === 'swap') {
    if (DESK.ok === false) throw new Error(DESK.why);
    // Quote first: a live quote shown is paid ("swap at this price"); otherwise the press asks
    // the desk for one ("get a quote", "get a new quote") and pays nothing.
    if (gpLive()) {
      G.pq.paying = true;
      try {
        G.plast = await p.buttons.bSwap();
      } catch (e) {
        if (!e.paid && G.pq) G.pq.paying = false;
        throw e;
      } finally {
        gpQuote();
      }
      return;
    }
    G.pkind = 'quote';
    clearInterval(G.pqTick);
    G.pq = null;
    p.dropQuote();
    gpQuote();
    G.plast = await p.buttons.bQuote();
    return;
  }
  G.plast = await p.buttons[PTABS[G.ptab].act]();
}

/** A p00ls card button: it and the card's fields held while its action runs (in both modes: the
 *  same elements), as they were after. */
function gpOn(id, fn) {
  on(id, async () => {
    const was = new Map(PHELD.map((h) => [h, $(h).disabled]));
    G.pbusy = true;
    for (const h of PHELD) $(h).disabled = true;
    $(id).disabled = true;
    $(id).setAttribute('aria-busy', 'true');
    try {
      await fn();
    } finally {
      G.pbusy = false;
      for (const [h, d] of was) $(h).disabled = d;
      $(id).removeAttribute('aria-busy');
      $(id).disabled = false;
    }
  });
}

/** The guided flow's gate (web/app/run-entry.sh guided, L-30): a first visit clicks through the
 *  dapp card (connect wallet, make keys in this tab and the seed check, get test coins, bridge to
 *  shielded ZEC, bridge back, see it), as a visitor would. With &shots=1 the tab waits at each shot
 *  until the driver has taken its screenshots (it sets data-shot on the root element). */
async function autoGuided() {
  const t0 = Date.now();
  const shot = async (n) => {
    await report({ section: 'guided', shot: n, s: (Date.now() - t0) / 1000 });
    if (q.get('shots') !== '1') return;
    for (let i = 0; i < 900 && Number(document.documentElement.dataset.shot || 0) < n; i++) await sleep(200);
  };
  const primaries = () => [...document.querySelectorAll('button.primary')].map((b) => b.id);
  const track = () => [...$('g-track').children].map((li) => li.dataset.s);
  const shown = (id) => $(id).offsetParent !== null;
  const line = $('status-line').textContent;
  await check('guided', 'a first visit opens in guided mode: the header (logo, network badge, connect wallet), the bridge card (out), the step tracker, the full controls hidden, the status line and the stage',
    G.on && !$('v-guided').hidden && $('v-keys').hidden && $('v-bridge').hidden && G.step === 1 && shown('g-card') && $('g-panel').hidden && shown('g-head') && $('g-net').textContent.includes(String(cfg.chainId))
    && $('g-connect').textContent === 'connect wallet' && G.dir === 'out' && $('g-dir-out').getAttribute('aria-pressed') === 'true' && track().join() === 'todo,todo,todo'
    && line.includes('proof-of-concept demo on test networks · no real funds · run by the project · unaudited') && line.includes(cfg.stage), `${$('g-net').textContent}; ${line}`);
  await check('guided', 'one main button on the card: "connect wallet"', primaries().join() === 'g-wallet' && shown('g-wallet'), $('g-wallet').textContent);
  await shot(1);

  // 1. connect: the panel offers a browser wallet and keys made in this tab; then the seed check.
  await click('g-wallet');
  await check('guided', 'connect wallet opens the panel in place of the card: a browser wallet (EIP-6963) or keys made in this tab, the main button "make my 24 words"',
    !$('g-panel').hidden && $('g-card').hidden && !!$('wallets').closest('#g-panel') && primaries().join() === 'g-keys' && $('g-connect').getAttribute('aria-expanded') === 'true', primaries().join());
  await click('g-keys');
  await check('guided', 'step 1: 24 words made in the tab and the key from them chosen; the existing save step shows in the panel', S.words.length === 24 && S.signer && !S.signer.wallet && $('save-show').closest('#g-panel') && $('b-written').offsetParent !== null && $('b-written').classList.contains('primary'), S.signer.address);
  await click('b-written');
  const [a, b] = S.ask;
  $('i-w1').value = S.words[a];
  $('i-w2').value = S.words[b];
  await click('b-check');
  await check('guided', 'step 1 done: the words checked; the panel closes, the header shows the account, the card asks for test coins, with the sentence on step 1',
    S.saved && G.step === 2 && $('g-panel').hidden && shown('g-card') && $('g-connect').textContent.startsWith(S.signer.address.slice(0, 6)) && primaries().join() === 'g-coins' && !$('g-said').hidden, $('g-said').textContent);
  await cardRefresh();
  await shot(2);

  // 2. test coins.
  await click('g-coins');
  if (G.step < 3) throw new Error('step 2 did not finish: the reason is in the line above');
  const bal = await balance();
  await cardRefresh();
  await check('guided', 'step 2: the faucet\'s test zZEC arrives; the card shows the balance, the amounts from and to, the fee bound, and "bridge to shielded ZEC" as its main button',
    G.coins !== null && bal >= G.coins && G.step === 3 && /arrived/.test($('coins-out').textContent) && $('g-from-sub').textContent.includes(zz(bal)) && $('g-to-amt').textContent === zz(parseZz($('i-exit').value))
    && /^fee ≤ \d+\.\d{8} test zZEC/.test($('g-fee').textContent) && primaries().join() === 'g-out', `${zz(bal)} test zZEC; ${$('g-fee').textContent}; ${$('g-said').textContent}`);
  await shot(3);

  // 3. bridge to shielded ZEC: the exit, then the shielded test ZEC arriving in the tab. The
  // driver takes the mid-trip screenshots while the tab waits for it (on "zecWanted").
  await click('g-out');
  if (G.step < 4) throw new Error('step 3 did not finish: the reason is in the line above');
  const said3 = $('g-said').textContent;
  await check('guided', 'step 3: no more shielded test ZEC received than test zZEC locked, and the sentence names both amounts', G.out.got <= G.out.locked && said3.includes(`${zz(G.out.locked)} test zZEC`) && said3.includes(`${zec(G.out.got)} shielded test ZEC`),
    `locked ${zz(G.out.locked)}, received ${zec(G.out.got)}`);
  const turned = G.dir === 'back' && primaries().join() === 'g-back';
  await click('g-dir-out');
  const outTrack = track().join();
  await click('g-dir-back');
  await check('guided', 'step 3: the exit order is open on Base, the shielded test ZEC is found by the tab\'s wallet, the tracker at its end (locked, paid, received); the card turns to "back"',
    !!S.exit && G.out && G.out.got > 0n && $('trip-exit').dataset.at === '3' && outTrack === 'done,done,done' && G.step === 4 && turned && primaries().join() === 'g-back', `${G.out && G.out.got !== null ? zec(G.out.got) : 'no'} test ZEC; tracker ${outTrack}; ${$('g-said').textContent}`);
  await cardRefresh();
  await shot(4);

  // 4. bridge back: reserve, pay, Lane P, claim, front. The tab "reloads" once the payment is
  // mined (simulateReload: the wallet worker, the fill and the step's state are lost, then the
  // wallet opens again from the words) and the page resumes the bridge back from the chain: the
  // payment found again with the account's outgoing viewing key, proven, fronted.
  E.simReload = 'armed';
  await click('g-back');
  if (E.simReload === 'reloaded') {
    const amountGone = $('i-entry').value === '';
    for (const until = Date.now() + 30 * 60000; !E.fronted && !$('run').className.includes('err') && Date.now() < until;) await sleep(1000);
    await check('guided', 'reload after paying: the restored tab finds the payment again on our chain (the bridge\'s /zc/v1/tx, the account\'s outgoing viewing key, the fill memo), fills the amount back in, shows "[x] reserved [x] paid [>] proven", and completes the bridge back with no second reserve or payment',
      amountGone && !!E.resumed && !!E.fronted && E.fronted.fillId === E.resumed.fillId && $('i-entry').value !== '' && parseZz($('i-entry').value) === BigInt(sdk.decodeFill(await read(cfg.escrow, 'getFill', { fillId: E.resumed.fillId })).amount),
      E.resumed ? `fill ${E.resumed.fillId}: transaction ${E.resumed.txid} at ${E.resumed.height} among ${E.resumed.candidates} candidates; ${E.fronted ? `fronted ${zz(BigInt(E.fronted.got))}` : `not fronted: ${$('run').textContent}`}` : `not resumed: ${$('run').textContent}`);
  }
  if (G.step < 5) throw new Error('step 4 did not finish: the reason is in the line above');
  const acts = [...$('g-acts').children].map((li) => li.dataset.k);
  await check('guided', 'step 4: reserve, pay from the tab, then the front (early, or after the Lane P proof and the claim); test zZEC back in the address; the tracker at its end; your activity lists the exit order and the fill',
    !!E.fronted && G.step === 5 && $('trip-entry').dataset.at === '4' && track().every((s) => s === 'done') && track().length === 4 && acts.includes('exit') && acts.includes('fill'),
    `${E.fronted && zz(BigInt(E.fronted.got))} test zZEC; activity ${acts.join(', ')}; ${E.timing && JSON.stringify({ pay_s: E.timing.pay && E.timing.pay.wall_ms / 1000, anchor_s: E.timing.anchor_s, claim_s: E.timing.claim_s, front_s: E.timing.front_s })}`);
  await cardRefresh();
  await shot(5);

  // 5. see it.
  await click('g-see');
  const mine = document.querySelectorAll('#ex-vis tr.mine').length;
  const simRows = document.querySelectorAll('#ex-sim .sim').length;
  await check('guided', 'step 5: the explorer shows the visitor\'s rows marked "yours" and the house\'s labelled simulated, in their own table; the trip is done', G.step === 6 && !$('v-explorer').hidden && mine >= 2 && simRows >= 1 && document.querySelectorAll('#ex-sim tr.mine').length === 0, `${mine} rows marked yours, ${simRows} simulated`);
  await shot(6);

  // The switch: advanced shows every control with the same state; guided comes back where it was.
  location.hash = 'advanced';
  await sleep(100);
  await check('guided', 'the advanced switch shows the full controls (cancel, withdraw, restore, the tab key, the wallets, pools, explorer) with the same keys and orders, everything moved back in place',
    !G.on && !$('v-keys').hidden && !$('v-bridge').hidden && $('g-head').hidden && !!$('save-done').closest('#k-save') && !!$('trip-exit').closest('#s-exit') && !!$('i-exit').closest('#s-exit') && !!$('wallets').closest('#k-evm') && !$('run').closest('#v-guided')
    && !!$('b-cancel') && !!$('b-withdraw') && !!$('b-restore-open') && !!$('b-tabkey') && !$('nav-views').hidden && S.saved && !!S.exit && $('b-mode').getAttribute('aria-checked') === 'true', $('b-mode').textContent);
  location.hash = 'guided';
  await sleep(100);
  await check('guided', 'back to guided mode: the trip is still done (step 6), nothing lost', G.on && G.step === 6 && !!$('save-done').closest('#g-panel') && !$('v-explorer').hidden && shown('g-card'), `step ${G.step}`);
  let stored = localStorage.length + sessionStorage.length + document.cookie.length;
  if (indexedDB.databases) stored += (await indexedDB.databases()).length;
  await check('page', 'nothing stored: localStorage, sessionStorage, cookies and IndexedDB are empty', stored === 0, `${stored} items`);
  await report({ section: 'guided', total_s: (Date.now() - t0) / 1000 });
}

// ------------------------------------------------------------------ the gate's visitor

const click = async (id) => {
  if ($(id).disabled) throw new Error(`${id} is disabled`);
  $(id).click();
  await busy;
};

async function auto(mode) {
  await report({ section: 'page', check: 'WASM loaded after its SHA-256 matched the pin', ok: true, how: `p00r-sdk ${sdk.sdkVersion()}, ${PINS['pkg/sdk/p00r_sdk_wasm_bg.wasm'].slice(0, 16)}…` });
  const refused = await pinned('pkg/sdk/p00r_sdk_wasm_bg.wasm', '00'.repeat(32)).then(() => false, (e) => /not the pinned/.test(e.message));
  await check('page', 'a .wasm whose SHA-256 is not the pin is refused before init', refused, 'pin 00…00');
  let violated = false;
  document.addEventListener('securitypolicyviolation', (e) => { violated ||= e.violatedDirective.startsWith('connect-src'); });
  const blocked = await fetch('http://127.0.0.1:9/').then(() => false, () => true);
  await new Promise((r) => setTimeout(r, 50));
  await check('page', 'CSP: a request to another origin is refused (connect-src \'self\')', blocked && violated, `refused ${blocked}, violation event ${violated}`);
  for (const v of ['keys', 'bridge', 'explorer']) {
    location.hash = v;
    await new Promise((r) => setTimeout(r, 30));
    const line = $('status-line').textContent;
    await check('page', `${v} view shows the status line and the stage`, !$(`v-${v}`).hidden && line.includes('proof-of-concept demo on test networks · no real funds · run by the project · unaudited') && line.includes(cfg.stage), line);
  }
  location.hash = 'keys';

  // Keys: the words, the EVM side, the save step.
  await check('keys', 'the bridge is locked before the keys are saved', $('b-exit').disabled && !$('bridge-locked').hidden, $('bridge-locked').textContent);
  await click('b-make');
  await check('keys', '24 words made in the tab by the SDK (BIP-39, checksum valid)', S.words.length === 24 && sdk.checkSeedWords(S.words.join(' ')) === S.words.join(' '), `${S.words[0]} … ${S.words[23]}`);
  if (mode === 'tab') {
    await click('b-tabkey');
  } else {
    for (let i = 0; i < 30 && !wallets.size; i++) await new Promise((r) => setTimeout(r, 100));
    const b = $('wallets').querySelector('button');
    if (!b) throw new Error('no EIP-6963 wallet announced');
    b.click();
    await busy;
    await check('keys', 'EIP-6963 wallet connected', S.signer && S.signer.wallet, S.signer && S.signer.kind);
  }
  await check('keys', `EVM side: ${S.signer.kind}`, /^0x[0-9a-fA-F]{40}$/.test(S.signer.address), S.signer.address);
  await check('keys', 'still locked: keys chosen but not saved', $('b-exit').disabled, 'b-exit disabled');
  await click('b-written');
  const [a, b] = S.ask;
  $('i-w1').value = S.words[a];
  $('i-w2').value = S.words[b] === 'zoo' ? 'abandon' : 'zoo';
  await click('b-check');
  await check('keys', 'a wrong word is refused and the bridge stays locked', !S.saved && $('b-exit').disabled && !$('check-out').hidden, $('check-out').textContent);
  $('i-w1').value = ` ${S.words[a].toUpperCase()} `;
  $('i-w2').value = S.words[b];
  await click('b-check');
  await check('keys', `the save step passes with words ${a + 1} and ${b + 1} re-typed; the bridge unlocks`, S.saved && !$('b-exit').disabled && $('bridge-locked').hidden, 'b-exit enabled');

  // Bridge: coins, exit, cancel, withdraw, entry.
  location.hash = 'bridge';
  await click('b-coins');
  await click('b-exit');
  // The entry before the cancel: a tab key's cancel moves the local chain's clock an hour on.
  await click('b-entry');
  await click('b-cancel');
  await click('b-withdraw');
  if (q.get('zweb') === '1') await click('b-zweb');

  // Explorer: the visitor's rows apart from the house's simulated ones.
  location.hash = 'explorer';
  const { tot, rows, stats } = await refreshExplorer();
  const me = S.signer.address.toLowerCase();
  const mine = rows.filter((r) => r.key.includes(me));
  await check('explorer', 'the visitor\'s exit, fill and withdrawal are in the visitors series', mine.length >= 3 && mine.every((r) => !r.sim), `${mine.length} rows`);
  await check('explorer', 'the house LP\'s order is labelled simulated, in its own series and totals', rows.some((r) => r.sim) && tot.sim.orders >= 1 && document.querySelectorAll('#ex-sim .sim').length >= 1, `house orders ${tot.sim.orders}, visitor fills ${tot.vis.fills}`);
  await checkStats(stats);
  const ethNow = eth(BigInt(await rpc('eth_getBalance', [S.signer.address, 'latest'])));
  const mineLook = await lookAddress(S.signer.address);
  const ethShown = (mineLook.tot.find(([k]) => k === 'test ETH') || [])[1];
  await check('explorer', 'the address lookup shows its test ETH balance, read through /rpc (eth_getBalance, "latest" only)', ethShown === ethNow, `${ethShown} (read again: ${ethNow})`);
  let stored = localStorage.length + sessionStorage.length + document.cookie.length;
  if (indexedDB.databases) stored += (await indexedDB.databases()).length;
  await check('page', 'nothing stored: localStorage, sessionStorage, cookies and IndexedDB are empty', stored === 0, `${stored} items`);
}

// ------------------------------------------------------------------ p00ls (C2, B11)

// The view's module, its worker and the pool module load the first time the pools open: the
// bridge page never fetches them.
let pools = null;
let poolsP = null;
function poolsOpen() {
  poolsP ||= (async () => {
    if (!cfg.pool) throw new Error('no p00ls in this build');
    if (!S.saved || !S.signer) throw new Error('the p00ls open once your keys are saved (round trip, step 3)');
    const { poolsView } = await import('./pools.js');
    const v = poolsView({ cfg, sdk, rpc, read, word, S, $, el, check, report, dev, receipt, workerUrl, trip, viaExecutor, why, onSpendWhy: () => { if (G.on && !G.pbusy) gpDraw(); else gpQuote(); } });
    await v.start();
    poolsCode();
    pools = v;
    gpHooks(v); // the swap's quote line, in both modes
    gpDesk(true);
    return v;
  })().catch((e) => {
    poolsP = null;
    throw e;
  });
  return poolsP;
}

// ------------------------------------------------------------------ p00rnames (RUNBOOK-p00rnames-84532 §8)

// The names view's module loads the first time it opens; claiming needs the p00ls (the pool
// wallet's short address), which open with it.
let namesP = null;
const namesReady = () => !!cfg.names && !!cfg.names.registry && !!cfg.pool && S.saved && !!S.signer;
function namesOpen() {
  namesP ||= (async () => {
    if (!cfg.names || !cfg.names.registry) throw new Error('p00rnames are not in this build (config.json has no names.registry)');
    if (!namesReady()) throw new Error('names open once your keys are saved (round trip, step 3)');
    if (!sdk.namesLabelhash) throw new Error('this build\'s SDK has no p00rnames types: rebuild crates/p00r-sdk-wasm');
    const { namesView } = await import('./names.js');
    return namesView({ cfg, sdk, S, $, el, viaExecutor, poolsOpen, ethCall, now, getLogsChunked, getLogs: (f) => rpc('eth_getLogs', [f]), codeIn });
  })().catch((e) => {
    namesP = null;
    throw e;
  });
  return namesP;
}

function namesUnlock() {
  const on = !!cfg.names && !!cfg.names.registry;
  $('nav-names').hidden = !on;
  const open = namesReady();
  $('names-locked').hidden = open;
  $('names-locked').textContent = !on ? 'No p00rnames in this build.' : 'Names open once your keys are saved (round trip, step 3).';
  for (const id of ['b-nmine', 'b-nlook', 'b-nclaim', 'b-npub', 'b-sprep', 'b-ssend', 'b-scopy', 'b-nesend', 'b-necancel']) $(id).disabled = !open;
  if (on && F.invite && !$('i-ncode').value.trim()) $('i-ncode').value = F.invite;
}

function poolsUnlock() {
  namesUnlock();
  mcUnlock();
  const open = !!cfg.pool && S.saved && !!S.signer;
  $('pools-locked').hidden = open;
  if (!cfg.pool) $('pools-locked').textContent = 'No p00ls in this build.';
  else if (!open) $('pools-locked').textContent = 'The p00ls open once your keys are saved (round trip, step 3) and your EVM side is chosen (step 2).';
  for (const id of ['b-pfaucet', 'b-pdeposit', 'b-ptransfer', 'b-pwithdraw', 'b-pquote']) $(id).disabled = !open || (id === 'b-pfaucet' && (!cfg.pool || cfg.pool.transport !== 'dev'));
  $('b-pswap').disabled = !open || !gpLive(); // only with a live quote shown
  // The test-asset button is the local test's stand-in only; on a test network the faucet pays the assets.
  $('p-coins').hidden = !cfg.pool || cfg.pool.transport !== 'dev';
  // A previous p00l's build (config pool.withdrawOnly; pools.js): withdrawals only, said before the view opens.
  if (cfg.pool && cfg.pool.withdrawOnly) {
    for (const id of ['p-coins', 'p-deposit', 'p-transfer']) $(id).hidden = true;
    if (!$('pool-net').textContent) $('pool-net').textContent = `previous p00l (withdraw only): ${cfg.pool.address}`;
  }
  // Step 1's words: the dev stand-in pays in a local test only; elsewhere the visitor brings test
  // zZEC they already hold.
  if (cfg.pool && cfg.pool.transport !== 'dev') $('p-coins-say').textContent = 'On the test network the pool takes test zZEC you already hold (from the faucet or a bridge trip); this button is for local tests.';
}

/** The C2 and B11 gate (web/app/run-pool.sh): each asset is deposited, sent inside the pool to a
 * second wallet and withdrawn, from this tab, through the house; the pool contract checks every
 * proof. */
async function autoPool() {
  if (q.get('view') === 'guided') return autoPoolGuided();
  const t0 = Date.now();
  const pin = 'pkg/pool/p00r_pool_wasm_bg.wasm';
  await check('page', 'this build pins the pool module', !!PINS[pin], PINS[pin] ? `${PINS[pin].slice(0, 16)}…` : 'no pin');
  await click('b-make');
  await click('b-tabkey');
  await click('b-written');
  const [wa, wb] = S.ask;
  $('i-w1').value = S.words[wa];
  $('i-w2').value = S.words[wb];
  await click('b-check');
  await check('keys', 'words made, tab key chosen, keys saved', S.saved && S.signer, S.signer.address);
  const early = performance.getEntriesByType('resource').filter((r) => /pool/.test(r.name)).map((r) => r.name.split('/').pop());
  await check('page', 'before the pools open, the page has fetched no pool file (the bridge stays light)', early.length === 0, early.join(', ') || 'none');
  const refused = await pinned(pin, '00'.repeat(32)).then(() => false, (e) => /not the pinned/.test(e.message));
  await check('page', 'a pool module whose SHA-256 is not the pin is refused', refused, 'pin 00…00');

  location.hash = 'pools';
  await busy;
  const p = await poolsOpen();
  const W = p.W;
  await check('pools', 'the pool module loaded in a worker after its SHA-256 matched the pin', W.info && W.info.sha256 === PINS[pin], `${(W.info.bytes / 1024).toFixed(0)} KiB in ${W.info.loadMs} ms; ${W.info.setup.label}`);
  // The parameters the pool's verifier reads: PQ9's (PoolStarkVerifier) or, with "params": "p2"
  // in the pool's config, configuration P2's (PoolStarkVerifierP2; run-pool.sh POOL_PARAMS=p2).
  const want = cfg.pool.params === 'p2' ? { queries: 46, powBits: 20, name: 'configuration P2: BabyBear^5, 46 queries, 20 grinding bits' } : { queries: 21, powBits: 16, name: 'PQ9\'s parameters, 100 conjectured bits' };
  await check('pools', `the module proves with hash-based STARKs (${want.name}), with no trusted setup`, W.info.setup.trustedSetup === false && W.info.setup.zeroKnowledge === true && W.info.setup.queries === want.queries && W.info.setup.logBlowup === 4 && W.info.setup.powBits === want.powBits,
    `blowup 2^${W.info.setup.logBlowup}, ${W.info.setup.queries} queries, ${W.info.setup.powBits} grinding bits, ${W.info.setup.conjecturedBits} conjectured bits; zero-knowledge masking ${W.info.setup.zeroKnowledge ? 'on' : 'off'}`);
  await check('pools', 'pool address from the words (ZIP 32 registered path; note encryption v2, with its ML-KEM-768 key)', /^p00rpool1[02-9ac-hj-np-z]{2005}$/.test(W.address), `${W.address.slice(0, 24)}… (${W.address.length} characters)`);
  const friend = await p.friend('friend');
  await check('pools', 'a second pool wallet (fresh words) to send to', friend !== W.address && friend.startsWith('p00rpool1'), `${friend.slice(0, 24)}…`);

  // The relayer's code: a visitor's comes in their link; the gate makes a well-formed one.
  if (!p.devRelay) $('i-pcode').value = `gate-${[...crypto.getRandomValues(new Uint8Array(8))].map((b) => b.toString(16).padStart(2, '0')).join('')}`;
  const via = p.devRelay ? 'the dev stand-in for the relayer' : 'the house pool relayer over HTTP (/poolrelay/)';
  const timing = [];
  // DECISIONS 2026-12-05: every relayer fee of a transfer or withdrawal is paid in the one fee
  // asset (test zZEC), from a note of it; the fee asset comes first, deposited twice over, so the
  // other assets' transfers and withdrawals have their fee notes.
  const FA = p.feeAsset;
  const order = [FA, ...cfg.pool.assets.filter((a) => a.id !== FA.id)];
  const bal = (st, a) => BigInt(st.balance[a.id] || '0');
  let relays = 0;
  for (const a of order) {
    const tag = a.symbol;
    const isF = a.id === FA.id;
    const D = BigInt(a.try);
    const DEP = isF ? 2n * D : D;
    const T = (D * 3n) / 10n;
    const X = (D * 2n) / 10n;
    const lines = [];
    const out = (l) => lines.push(`${tag}: ${l}`);
    const fund = DEP + DEP / 10n; // the deposit and its relayer fee
    const before = await p.onChain(a);
    await p.faucet(a, fund);
    await check(tag, `the dev faucet pays ${p.fmt(fund, a.decimals)} ${tag} to the visitor's EVM address (no ETH)`, (await p.onChain(a)) - before === fund, p.fmt(fund, a.decimals));
    const paidTo = async (x) => BigInt(sdk.decodeWord(await read(x.token, 'balanceOf', { owner: cfg.pool.relayer })));
    const relayerBefore = await paidTo(a);
    const relayerBeforeF = await paidTo(FA);
    const dep = await p.deposit(a, DEP, out);
    relays += 1;
    await check(tag, `deposit: the tab signs a permit and a Deposit; ${via} sends depositFor; the relay's digestOf equals the SDK's; the pool computed the same commitment as the tab (no proof)`, dep.digestAgrees && dep.cmAgrees && dep.rc.status === '0x1', `${parseInt(dep.rc.gasUsed, 16)} gas, fee ${p.fmt(dep.fee, a.decimals)}, ${dep.ms} ms`);
    const f1 = await p.folded(out);
    let st = f1.st;
    await check(tag, 'the tab finds its deposited note by trial decryption, spendable at once; its root equals the pool\'s', bal(st, a) === DEP && st.spendable[a.id] === String(DEP), `${st.balance[a.id]} in ${st.notes.length} notes; root ${st.root.root.slice(0, 12)}… in slot ${st.root.rootIndex}; read in ${f1.ms} ms`);
    if (isF) {
      const bl = await p.blindCheck(a, T, friend);
      await check('pools', 'the proof made in the tab is blinded: the same transfer (one statement) proven twice gives two different proofs', bl.sameStatement && bl.proofsDiffer && bl.bytesDiffer > bl.bytes / 2,
        `${bl.bytesDiffer.toLocaleString('en')} of ${bl.bytes.toLocaleString('en')} calldata bytes differ; ${bl.proveMs.join(' and ')} ms`);
    }
    const fBefore = bal(st, FA);
    const tr = await p.transfer(a, T, friend, out);
    relays += tr.relays;
    const named = (r) => r.r.args.slotAssets.filter((x) => x).map((x) => p.byId(x).symbol).join(', ') || 'none';
    await check(tag, `transfer: a STARK proven in the tab, accepted by the pool contract (its hash-based verifier checked the proof on chain); its calldata names only ${FA.symbol}, the fee asset`,
      tr.rc.status === '0x1' && tr.r.args.slotAssets[0] === 0 && tr.r.args.slotAssets[1] === FA.id && tr.r.ext.feeSlot === 1,
      `prove ${tr.r.proveMs} ms, ${(tr.r.calldata.length - 2) / 2} B calldata${tr.rc1 ? ' (sent in two parts)' : ''}, ${tr.gas} gas, fee ${p.fmt(tr.fee, FA.decimals)} ${FA.symbol}${tr.made ? ` (the whole fee note, made first by a transfer of ${FA.symbol} to itself for a fee of ${p.fmt(tr.made.fee, FA.decimals)})` : ''}; names: ${named(tr)}`);
    const f2 = await p.folded(out);
    st = f2.st;
    const fs = await p.sync('friend');
    const change = isF ? DEP - T - tr.fees : D - T;
    await check(tag, `the second wallet finds the transfer; the tab keeps the change${isF ? ' less the relayer fee' : `, and its ${FA.symbol} less the relayer fees`}`,
      fs.balance[a.id] === String(T) && bal(st, a) === change && (isF || bal(st, FA) === fBefore - tr.fees), `friend ${fs.balance[a.id]}, change ${st.balance[a.id]}, ${FA.symbol} ${p.fmt(bal(st, FA), FA.decimals)}`);
    const before2 = await p.onChain(a);
    const fBefore2 = bal(st, FA);
    const wd = await p.withdraw(a, X, out);
    relays += wd.relays;
    await check(tag, `withdrawal: a STARK proven in the tab, accepted by the pool; the asset reaches the visitor's EVM address; the calldata names ${tag} (it leaves the pool)${isF ? '' : ` and ${FA.symbol}`}, nothing else`,
      wd.rc.status === '0x1' && (await p.onChain(a)) - before2 === X && wd.r.args.slotAssets.every((x) => x === 0 || x === a.id || x === FA.id),
      `prove ${wd.r.proveMs} ms, ${(wd.r.calldata.length - 2) / 2} B calldata${wd.rc1 ? ' (sent in two parts)' : ''}, ${wd.gas} gas, fee ${p.fmt(wd.fee, FA.decimals)} ${FA.symbol}; names: ${named(wd)}`);
    if (cfg.pool.split) {
      // DECISIONS 2026-12-07: each signed transaction under 120,000 B (calldata + the 116-byte
      // envelope), below the 131,072-byte transaction limit; both parts mined.
      const sz = (x) => [x.r.split.calldata1, x.r.split.calldata2].map((c) => (c.length - 2) / 2 + 116);
      const all = [...sz(tr), ...sz(wd)];
      await check(tag, 'the split pool: the transfer and the withdrawal each landed in two transactions (part 1 locks the notes, part 2 spends them), each signed transaction under 120,000 bytes',
        !!(tr.rc1 && wd.rc1) && all.every((b) => b <= 120000), `signed bytes: transfer ${sz(tr).map((b) => b.toLocaleString('en')).join(' + ')}, withdrawal ${sz(wd).map((b) => b.toLocaleString('en')).join(' + ')}`);
    }
    const f3 = await p.folded(out);
    st = f3.st;
    const left = isF ? change - X - wd.fees : change - X;
    await check(tag, 'after the withdrawal the tab holds what is left, spendable', bal(st, a) === left && st.spendable[a.id] === String(left) && (isF || bal(st, FA) === fBefore2 - wd.fees), st.balance[a.id]);
    const paid = (await paidTo(a)) - relayerBefore;
    const paidF = (await paidTo(FA)) - relayerBeforeF;
    const ok = isF ? paid === dep.fee + tr.fees + wd.fees : paid === dep.fee && paidF === tr.fees + wd.fees;
    await check(tag, isF ? `the relayer was paid its fees in ${tag}, nothing else` : `the relayer was paid the deposit's fee in ${tag} and every other fee in ${FA.symbol}`, ok && (p.devRelay || paid > 0n),
      isF ? `${p.fmt(paid, a.decimals)} ${tag}` : `${p.fmt(paid, a.decimals)} ${tag}, ${p.fmt(paidF, FA.decimals)} ${FA.symbol}`);
    // On the P2 split pool (DECISIONS 2026-12-07) the gas is both parts', and each part's gas and
    // calldata are reported too.
    const parts = (x) => (x.rc1 ? { gas: [parseInt(x.rc1.gasUsed, 16), parseInt(x.rc.gasUsed, 16)], bytes: [(x.r.split.calldata1.length - 2) / 2, (x.r.split.calldata2.length - 2) / 2] } : null);
    timing.push({ asset: tag, transferProveMs: tr.r.proveMs, withdrawProveMs: wd.r.proveMs, transferGas: tr.gas, withdrawGas: wd.gas, depositGas: parseInt(dep.rc.gasUsed, 16),
      transferBytes: (tr.r.calldata.length - 2) / 2, withdrawBytes: (wd.r.calldata.length - 2) / 2, transferParts: parts(tr), withdrawParts: parts(wd),
      depositRelayMs: dep.ms, transferRelayMs: tr.ms, withdrawRelayMs: wd.ms, foldWaitMs: [f1.ms, f2.ms, f3.ms], transferTotalMs: tr.r.totalMs, withdrawTotalMs: wd.r.totalMs,
      fees: { deposit: String(dep.fee), transfer: String(tr.fees), withdrawal: String(wd.fees) }, decimals: a.decimals, feeSymbol: FA.symbol, feeDecimals: FA.decimals, feeNote: !!tr.made });
    await report({ section: tag, log: lines });
  }
  let stored = localStorage.length + sessionStorage.length + document.cookie.length;
  if (indexedDB.databases) stored += (await indexedDB.databases()).length;
  await check('page', 'nothing stored: localStorage, sessionStorage, cookies and IndexedDB are empty', stored === 0, `${stored} items`);
  await report({ section: 'pools', timing: { proofSystem: W.info.setup.label, wasmBytes: W.info.bytes, loadMs: W.info.loadMs, proofs: timing, relays, total_s: (Date.now() - t0) / 1000 } });
}

/** The pool gate's guided run (web/app/run-pool.sh POOL_VIEW=guided): a first visit on the guided
 *  page makes its keys in the connect panel and opens its p00l wallet from the p00ls card; then,
 *  only through the card's own controls (its tabs, its amount and asset, the max buttons, "send
 *  to", its one button), each of the four assets is deposited (the deposit's max now), sent to
 *  this wallet by its payment link (the send's max now; both parts on the split p00l) and
 *  withdrawn (the withdrawal's max now), the fee asset's withdrawal last. Also checked: a stop's
 *  reason shown in the card and cleared by the next action, the summary of what the words hold,
 *  a switch to advanced and back in the middle of a proof, and a 360 px screen. */
async function autoPoolGuided() {
  const t0 = Date.now();
  const pin = 'pkg/pool/p00r_pool_wasm_bg.wasm';
  const shown = (id) => $(id).offsetParent !== null;
  const inCard = (id) => !!$(id).closest('#g-pcard');
  await check('page', 'this build pins the pool module', !!PINS[pin], PINS[pin] ? `${PINS[pin].slice(0, 16)}…` : 'no pin');
  await check('guided', 'a first visit opens in guided mode: the bridge card and the p00ls card; the p00ls button greyed with its reason; the advanced p00ls view hidden',
    G.on && shown('g-card') && shown('g-pcard') && $('g-pgo').disabled && /24 words/.test($('g-pwhy').textContent) && $('v-pools').hidden && inCard('i-pamount') && inCard('i-passet'), $('g-pwhy').textContent);

  // Keys, as a visitor makes them on the guided page.
  await click('g-wallet');
  await click('g-keys');
  await click('b-written');
  const [wa, wb] = S.ask;
  $('i-w1').value = S.words[wa];
  $('i-w2').value = S.words[wb];
  await click('b-check');
  const early = performance.getEntriesByType('resource').filter((r) => /pool/.test(r.name)).map((r) => r.name.split('/').pop());
  await check('guided', 'keys saved in the panel; the p00ls card offers "open my p00l wallet"; no pool file fetched yet (the bridge stays light)',
    S.saved && !!S.signer && shown('g-pcard') && !$('g-pgo').disabled && $('g-pgo').textContent === 'open my p00l wallet' && early.length === 0, `${S.signer && S.signer.address}; fetched: ${early.join(', ') || 'none'}`);

  // The invitation's code in tab memory (as faucetReadLink keeps it) fills the card's code field.
  const code = `gate-${[...crypto.getRandomValues(new Uint8Array(8))].map((b) => b.toString(16).padStart(2, '0')).join('')}`;
  F.invite = code;
  await click('g-pgo');
  const p = pools;
  const W = p && p.W;
  await check('pools', 'the p00ls card opened the p00l wallet: the pool module loaded in a worker after its SHA-256 matched the pin', !!W && W.info && W.info.sha256 === PINS[pin], W ? `${(W.info.bytes / 1024).toFixed(0)} KiB in ${W.info.loadMs} ms; ${W.info.setup.label}` : 'not open');
  const want = cfg.pool.params === 'p2' ? { queries: 46, powBits: 20, name: 'configuration P2' } : { queries: 21, powBits: 16, name: 'PQ9\'s parameters' };
  await check('pools', `the module proves with hash-based STARKs (${want.name}), with no trusted setup`, W.info.setup.trustedSetup === false && W.info.setup.queries === want.queries && W.info.setup.powBits === want.powBits,
    `${W.info.setup.queries} queries, ${W.info.setup.powBits} grinding bits`);
  await check('guided', 'the card shows the short p00l address with its two copy buttons, and the invite code from tab memory in its field (never stored)',
    inCard('pool-short') && /^p00rpool1/.test($('pool-short').textContent) && !$('b-pshort-copy').disabled && !$('b-plink-copy').disabled && shown('b-pshort-copy') && !$('g-pshort-h').hidden
    && (p.devRelay || ($('i-pcode').value === code && inCard('i-pcode') && shown('i-pcode'))) && $('g-pgo').textContent === 'sign the deposit',
    `${$('pool-short').textContent.slice(0, 24)}… (${$('pool-short').textContent.length} characters); code field ${p.devRelay ? 'hidden (dev relay)' : $('i-pcode').value}`);

  const FA = p.feeAsset;
  const order = [FA, ...cfg.pool.assets.filter((a) => a.id !== FA.id)];
  const bal = (a) => BigInt(p.W.state.balance[a.id] || '0');
  const setAsset = (a) => {
    $('i-passet').value = String(a.id);
    $('i-passet').dispatchEvent(new Event('change'));
  };
  const tab = (k) => $(`g-pt-${k}`).click();
  let relays = 0;
  const steps = [];
  const go = async () => {
    G.plines = [];
    const t = Date.now();
    await click('g-pgo');
    const out = $('pool-out').textContent;
    relays += 1 + (/a fee note first/.test(out) ? 1 : 0);
    return { lines: G.plines.slice(), ms: Date.now() - t, out };
  };
  const done = () => /^done: /.test($('g-pline').textContent) && $('g-prun').hidden;
  // The split p00l: the line showed step 1 of 2, then never went back to proving; step 2 of 2 is
  // in the line, or in the log when part 2 landed with the relayer's answer (the line then went
  // on to the receipt in the same moment); both parts mined.
  const splitSeen = (r) => {
    if (!cfg.pool.split) return true;
    const i = r.lines.findIndex((l) => l.startsWith('step 1 of 2'));
    return i >= 0 && !r.lines.slice(i).some((l) => /^proving here/.test(l)) && (r.lines.some((l) => l.startsWith('step 2 of 2')) || /: step 2 of 2: /.test(r.out)) && /part 2 in block/.test(r.out);
  };
  // "max now" as the card shows it (render draws it after each read), and the max button.
  const maxShown = async (a) => {
    const ms = await Promise.all(['withdrawal', 'transfer'].map((k) => p.maxNow(a, k, false)));
    const lo = ms.reduce((x, m) => (m.max < x.max ? m : x));
    const v = p.fmt(lo.max, a.decimals);
    for (let i = 0; i < 50 && $('b-pmax').dataset.v !== v; i++) await sleep(100);
    return { lo, v, f: ms[1].f };
  };

  // Before any deposit a send waits, greyed, with the reason (the founder's test of 2026-12-08:
  // "not started: no pUSD note in this p00l" came only after the press).
  tab('send');
  $('i-pto').value = '';
  for (let i = 0; i < 100 && !p.spendWhy(); i++) await sleep(100);
  gpDraw();
  const waits = $('g-pwhy').textContent;
  await check('guided', 'before any deposit, "prove and send" is greyed in the card and in the advanced step, with the reason: deposit first, press "sign the deposit" (step 2)',
    $('g-pgo').disabled && $('b-ptransfer').disabled && $('b-pwithdraw').disabled && /^Deposit first: press "sign the deposit" \(step 2\)/.test(waits) && !!$('b-ptransfer-why') && $('b-ptransfer-why').textContent === waits, waits);
  // A stop's reason shows in the card, as the advanced page says it; the next action clears it
  // (once a send can start: after the first deposit, in phase below).
  const stopShown = async () => {
    tab('send');
    $('i-pto').value = '';
    expectedStops = 1;
    await click('g-pgo');
    const stopped = $('g-prun').textContent;
    await check('guided', 'a stop shows its plain reason in the p00ls card, in the advanced page\'s words, not in the bridge card', !$('g-prun').hidden && stopped === 'Stopped: "send to" is empty: a p00l address (p00rpool1…), a payment link, or a 0x address' && !/send to/.test($('run').textContent) && inCard('g-prun'), stopped);
  };

  const phase = async (a, part) => {
    const tag = a.symbol;
    const isF = a.id === FA.id;
    const log = [];
    if (part !== 'withdraw') {
      // Deposit: the asset reaches the EVM address (the dev faucet), the deposit's max now.
      const fund = (isF ? 3n : 1n) * BigInt(a.try) + BigInt(a.try) / 5n;
      await p.faucet(a, fund);
      setAsset(a);
      tab('deposit');
      await gpDeposit();
      const evm = await p.onChain(a);
      await check(tag, 'deposit tab: the card shows what the EVM address holds and the deposit\'s max now (the relayer\'s fee paid from it), with a max button', shown('g-pdep') && $('g-pdep-t').textContent.includes(`in your EVM address: ${p.fmt(evm, a.decimals)} ${tag}`) && !$('g-pdmax').hidden && !shown('pmax-line') && !shown('i-pto'),
        $('g-pdep-t').textContent);
      $('g-pdmax').click();
      const amt = p.parse($('i-pamount').value, a.decimals);
      const dmax = G.pdepMax;
      const before = bal(a);
      const r = await go();
      await check(tag, `deposit of the max now (${p.fmt(amt, a.decimals)} ${tag}) from the card: signed in the tab, sent by the relayer; the note found; the progress line ends "done"`,
        done() && bal(a) - before === amt && amt === dmax, `${r.lines.join(' → ')} (${(r.ms / 1000).toFixed(1)} s)`);
      log.push(`deposit ${p.fmt(amt, a.decimals)}: ${(r.ms / 1000).toFixed(1)} s`);
      if (isF && part === 'in') await stopShown();

      // Send the max now to this wallet, by its payment link.
      tab('send');
      $('i-pto').value = p.W.link;
      const m = await maxShown(a);
      await check(tag, 'send tab: "send to" and the max now shown, with its max button', shown('i-pto') && shown('pmax-line') && $('pool-max').textContent.startsWith(`max now: ${m.v} ${tag}`) && shown('b-pmax'), $('pool-max').textContent);
      await click('b-pmax');
      const sAmt = p.parse($('i-pamount').value, a.decimals);
      const fBefore = bal(FA);
      const aBefore = bal(a);
      let r2;
      if (a.symbol === 'pUSD') {
        // Switch to advanced and back while the proof is made: the same fields, progress and log.
        G.plines = [];
        const t = Date.now();
        $('g-pgo').click();
        const run = busy;
        for (let i = 0; i < 600 && !G.plines.some((l) => /^proving here/.test(l)); i++) await sleep(100);
        location.hash = 'pools';
        await sleep(300);
        const adv = !G.on && !$('v-pools').hidden && !!$('i-pamount').closest('#p-what') && $('i-pamount').value === p.fmt(sAmt, a.decimals) && $('i-pamount').disabled && $('i-pto').value === p.W.link
          && !!$('pool-trip').closest('#v-pools') && !$('pool-trip').hidden && $('pool-trip').hasAttribute('data-wait') && /proving the transfer/.test($('pool-out').textContent);
        const advSaw = $('pool-trip').querySelector('.trip-words').textContent;
        location.hash = 'guided';
        await sleep(300);
        const back = G.on && inCard('i-pamount') && inCard('pool-trip') && $('i-pamount').value === p.fmt(sAmt, a.decimals) && $('i-pto').value === p.W.link && $('g-pt-send').getAttribute('aria-pressed') === 'true'
          && $('g-pgo').getAttribute('aria-busy') === 'true' && !$('g-pline').hidden;
        await check('guided', 'switched to advanced in the middle of a send: the same amount, "send to", strip and log there, the fields held; back in guided: the send tab, its fields and progress line, still running', adv && back, `advanced saw "${advSaw.replace(/\s+/g, ' ')}"; guided "${$('g-pline').textContent}"`);
        await run;
        const out = $('pool-out').textContent;
        relays += 1 + (/a fee note first/.test(out) ? 1 : 0);
        r2 = { lines: G.plines.slice(), ms: Date.now() - t, out };
      } else r2 = await go();
      const split = splitSeen(r2);
      const kept = isF ? aBefore - bal(a) > 0n && aBefore - bal(a) <= 2n * m.f : bal(a) === aBefore && fBefore - bal(FA) > 0n;
      const got = p.W.state.notes.some((n) => !n.spent && n.asset === a.id && BigInt(n.value) === sAmt);
      await check(tag, `send of the max now (${p.fmt(sAmt, a.decimals)} ${tag}) to this wallet by its payment link: proven here${cfg.pool.split ? ', both parts sent (step 1 of 2, step 2 of 2)' : ''}; the note found; only the relayer fee left the wallet, in ${FA.symbol}`,
        done() && split && kept && got && /key from the payment link/.test(r2.out) && r2.lines.some((l) => /^proving here/.test(l)), `${r2.lines.join(' → ')} (${(r2.ms / 1000).toFixed(1)} s)`);
      log.push(`send ${p.fmt(sAmt, a.decimals)} to self: ${(r2.ms / 1000).toFixed(1)} s`);
    }
    if (part !== 'in') {
      // Withdraw the max now.
      setAsset(a);
      tab('withdraw');
      const m = await maxShown(a);
      await click('b-pmax');
      const wAmt = p.parse($('i-pamount').value, a.decimals);
      const evm0 = await p.onChain(a);
      const r = await go();
      const left = bal(a);
      await check(tag, `withdrawal of the max now (${p.fmt(wAmt, a.decimals)} ${tag}) from the card: proven here, out to the EVM address; nothing of it left in the wallet${cfg.pool.split ? '; both parts sent' : ''}`,
        done() && wAmt === m.lo.max && (await p.onChain(a)) - evm0 === wAmt && left === 0n && splitSeen(r), `${r.lines.join(' → ')} (${(r.ms / 1000).toFixed(1)} s); left ${p.fmt(left, a.decimals)}`);
      log.push(`withdraw ${p.fmt(wAmt, a.decimals)}: ${(r.ms / 1000).toFixed(1)} s`);
    }
    steps.push(...log.map((l) => `${tag}: ${l}`));
  };

  await phase(FA, 'in');
  for (const a of order.slice(1)) await phase(a, 'all');
  await phase(FA, 'withdraw');

  // What these words hold, on the guided page: the p00ls' row from the same wallet.
  holdsDraw();
  const row = $('holds-list').querySelector('li[data-k=p00ls]');
  const rowV = row ? row.querySelector('.h-v').textContent : '';
  await check('guided', 'what these words hold, under the cards: the p00ls\' notes read (every asset withdrawn: all 0), the other rows with their actions or reasons',
    !!$('holds').closest('#v-guided') && !$('holds').hidden && !!row && cfg.pool.assets.every((a) => rowV.split(' · ').includes(`${a.symbol} 0`)) && $('holds-list').children.length >= 5, rowV);

  await narrowCheck('');

  let stored = localStorage.length + sessionStorage.length + document.cookie.length;
  if (indexedDB.databases) stored += (await indexedDB.databases()).length;
  await check('page', 'nothing stored: localStorage, sessionStorage, cookies and IndexedDB are empty', stored === 0, `${stored} items`);
  await report({ section: 'guided', log: steps });
  await report({ section: 'pools', timing: { proofSystem: W.info.setup.label, wasmBytes: W.info.bytes, loadMs: W.info.loadMs, proofs: [], relays, total_s: (Date.now() - t0) / 1000 } });
}

/** A phone: the driver sizes the window down (run-pool.sh, run-swap.sh guided); headless Firefox
 *  stops at a 500 px window, so the page itself is then laid out 360 px wide, under the phone
 *  layout (max-width 40rem), for the check and the driver's screenshot; nothing in the guided
 *  page may stick out. `what`: the tab shown, for the check's words. */
async function narrowCheck(what) {
  const shown = (id) => $(id).offsetParent !== null;
  await report({ section: 'guided', log: ['narrowWanted: the driver sizes the window down now'] });
  for (let i = 0; i < 1200 && document.documentElement.dataset.narrow !== '1'; i++) await sleep(100);
  const root = document.documentElement;
  root.style.width = '360px';
  await sleep(300);
  const edge = root.getBoundingClientRect().right;
  // Text for screen readers only (.sr-only: clipped to nothing) is not on the screen.
  const hidden = (e) => {
    for (let x = e; x && x !== document.body; x = x.parentElement) if (getComputedStyle(x).clip !== 'auto') return true;
    return false;
  };
  const out = [...$('v-guided').querySelectorAll('*')].filter((e) => e.offsetParent !== null && !hidden(e) && e.getBoundingClientRect().right > edge + 0.5)
    .map((e) => `${e.tagName.toLowerCase()}${e.id ? `#${e.id}` : ''} ${Math.round(e.getBoundingClientRect().right)} px`);
  // and nothing in the p00ls card sticks out of the card itself
  const cardR = $('g-pcard').getBoundingClientRect().right;
  out.push(...[...$('g-pcard').querySelectorAll('*')].filter((e) => e.offsetParent !== null && !hidden(e) && e.getBoundingClientRect().right > cardR + 0.5)
    .map((e) => `${e.tagName.toLowerCase()}${e.id ? `#${e.id}` : ''} past the card's edge`));
  const cardW = $('g-pcard').getBoundingClientRect().width;
  await check('guided', `at 360 px (phone layout): the p00ls card${what} and everything on the guided page fit, its button in sight, nothing sticks out sideways`,
    root.dataset.narrow === '1' && matchMedia('(max-width: 40rem)').matches && Math.round(edge) === 360 && out.length === 0 && cardW <= 360 && shown('g-pgo'),
    `window ${innerWidth} px, page laid out ${Math.round(edge)} px, card ${Math.round(cardW)} px; sticking out: ${out.slice(0, 6).join(', ') || 'nothing'}`);
  await report({ section: 'guided', log: ['narrowShot: laid out 360 px wide for the screenshot'] });
  for (let i = 0; i < 300 && root.dataset.narrow !== '2'; i++) await sleep(100);
  root.style.width = '';
}

/** The L-22 gate (web/app/run-swap.sh): the S0 swap desk swaps each pair of the four demo
 * assets with this tab, refuses a quote on a stale price (the gate ages a test feed while the tab
 * asks) and over the per-swap limit, and lists every swap in the explorer as a demo swap. */
async function autoSwap() {
  if (q.get('view') === 'guided') return autoSwapGuided();
  const t0 = Date.now();
  await click('b-make');
  await click('b-tabkey');
  await click('b-written');
  const [wa, wb] = S.ask;
  $('i-w1').value = S.words[wa];
  $('i-w2').value = S.words[wb];
  await click('b-check');
  await check('keys', 'words made, tab key chosen, keys saved', S.saved && S.signer, S.signer.address);
  location.hash = 'pools';
  await busy;
  const p = await poolsOpen();
  await gpDesk(true);
  await check('pools', 'the swap desk is configured and its step shown, with the stage, "test assets with no value" and the desk\'s terms (spread, sources, limits)', p.deskOn && !$('p-swap').hidden && $('pswap-stage').textContent.startsWith(`${cfg.stage} · test assets with no value`) && /^quoted when you press the button · spread /.test($('pswap-quote').textContent), `${$('pswap-stage').textContent} | ${$('pswap-quote').textContent}`);
  $('i-pcode').value = `gate-${[...crypto.getRandomValues(new Uint8Array(8))].map((b) => b.toString(16).padStart(2, '0')).join('')}`;
  const A = Object.fromEntries(cfg.pool.assets.map((a) => [a.symbol, a]));
  const plan = cfg.pool.swap.plan; // [[from, to, amount in base units], ...]
  // Fund and deposit what the swaps send, each asset once: twice the try amount.
  const lines = [];
  const out = (l) => lines.push(l);
  for (const sym of [...new Set(plan.map((s) => s[0]))]) {
    const a = A[sym];
    const D = 2n * BigInt(a.try);
    await p.faucet(a, D + D / 10n);
    const dep = await p.deposit(a, D, out);
    await check(sym, `deposit of ${p.fmt(D, a.decimals)} ${sym} for the swaps, sent by the house pool relayer`, dep.rc.status === '0x1', `fee ${p.fmt(dep.fee, a.decimals)}`);
  }
  let st = (await p.folded(out)).st;
  await report({ section: 'deposits', log: lines.splice(0) });

  // The refusals first. Over the per-swap limit (1,000 USD):
  const refusal = (e) => (e && e.code) || String((e && e.message) || e);
  const big = await p.quote(A.pUSD, A.pETH, 1500n * 10n ** 6n, out).then(() => 'quoted', refusal);
  await check('refusals', 'a quote over 1,000 USD of value is refused (too_large) and the page says why', big === 'too_large' && /1,000 USD/.test(p.REFUSED[big]), big);
  // A stale price: the gate ages the ETH/USD test feed past its 1,500 s limit while we ask.
  await report({ section: 'swap', staleWanted: true });
  const quoteUntil = async (want, ms) => {
    const end = Date.now() + ms;
    let last = '';
    for (;;) {
      await sleep(5200);
      last = await p.quote(A.pUSD, A.pETH, 10n ** 8n, () => {}).then(() => 'quoted', refusal);
      if (last === want || Date.now() > end) return last;
    }
  };
  const stale = await quoteUntil('stale_price', 120000);
  await check('refusals', 'a stale price refuses to quote: the ETH/USD test feed aged past 1,500 s, pUSD -> pETH is refused with stale_price', stale === 'stale_price', `${stale}: ${p.REFUSED[stale] || ''}`);
  await report({ section: 'swap', staleSeen: true });
  const back = await quoteUntil('quoted', 120000);
  await check('refusals', 'once the feed is fresh again the desk quotes again', back === 'quoted', back);

  // Each pair.
  const rows = [];
  // Every relayer fee is paid in the one fee asset (DECISIONS 2026-12-05): a leg names no asset
  // but that one, and the house's payout (sent by its own wallet, no fee) names none.
  const FA = p.feeAsset;
  const bal = (x) => BigInt(st.balance[x.id] || '0');
  for (const [from, to, amt] of plan) {
    const a = A[from];
    const b = A[to];
    const before = { a: bal(a), b: bal(b), f: bal(FA) };
    await sleep(5200); // one quote every 5 s
    const s = await p.swap(a, b, BigInt(amt), out);
    st = s.st;
    const fees = s.sent.fees; // the leg's fee, and its fee note's transfer when one was made
    const isAF = a.id === FA.id;
    const isBF = b.id === FA.id;
    const gotB = bal(b) - before.b + (isBF ? fees : 0n);
    const paidA = before.a - bal(a) - (isAF ? fees : 0n);
    const feeOk = isAF || isBF || before.f - bal(FA) === fees;
    const leg = s.sent.r.args.slotAssets;
    // On the split p00l both private transfers land in two parts: the visitor's through the
    // relayer, the house's from its own key.
    const parts = !cfg.pool.split || (!!s.rc1 && !!s.sent.rc1);
    await check(`${from}->${to}`, `swap: quote, ${from} to the house by a private transfer, ${to} back from the house by a private transfer${cfg.pool.split ? ' (each in two parts on the split p00l)' : ''}; the tab finds exactly the quoted amount; the relayer's fee came in ${FA.symbol}`,
      gotB === BigInt(s.q.amountOut) && paidA === BigInt(s.q.amountIn) && feeOk && !s.settle.late && parts,
      `${s.q.in} ${from} -> ${s.q.out} ${to}, spread ${s.q.spreadBps} bps, about ${s.q.usd} USD; relayer fee ${p.fmt(fees, FA.decimals)} ${FA.symbol}${s.sent.made ? ' (with a fee note made first)' : ''}${cfg.pool.split ? `; payment parts ${s.sent.rc1 ? 2 : 1}, payout parts ${s.rc1 ? 2 : 1}` : ''}; ${(s.ms / 1000).toFixed(1)} s`);
    // The house's leg is checked from the chain by the gate's leak check (run-swap.sh).
    await check(`${from}->${to}`, `privacy: the visitor's leg names only ${FA.symbol} (the fee asset) in its calldata`,
      leg[0] === 0 && leg[1] === FA.id, `calldata slotAssets ${JSON.stringify(leg)}`);
    rows.push({ pair: `${from}->${to}`, in: s.q.in, out: s.q.out, usd: s.q.usd, spreadBps: s.q.spreadBps, prices: s.q.prices, relayerFee: p.fmt(fees, FA.decimals), feeAsset: FA.symbol, feeNote: !!s.sent.made,
      ms: s.ms, foldMs: s.foldMs, proveMs: s.sent.r.proveMs, payoutGas: parseInt(s.rc.gasUsed, 16) + (s.rc1 ? parseInt(s.rc1.gasUsed, 16) : 0), payoutParts: s.rc1 ? 2 : 1, transferGas: s.sent.gas });
    await report({ section: `${from}->${to}`, log: lines.splice(0) });
  }
  // The explorer lists them, labelled.
  location.hash = 'explorer';
  await busy;
  const listed = await refreshSwaps();
  const labelled = document.querySelectorAll('#ex-swaps .sim').length;
  await check('explorer', 'every swap is in the explorer as a demo swap (pair, amounts, spread, the house\'s payment; no code, no address)',
    listed.length === plan.length && labelled === plan.length && listed.every((s) => s.demo === true && !JSON.stringify(s).includes(p.W.address)), `${listed.length} rows, ${labelled} labelled`);
  let stored = localStorage.length + sessionStorage.length + document.cookie.length;
  if (indexedDB.databases) stored += (await indexedDB.databases()).length;
  await check('page', 'nothing stored: localStorage, sessionStorage, cookies and IndexedDB are empty', stored === 0, `${stored} items`);
  await report({ section: 'swap', swaps: rows, total_s: (Date.now() - t0) / 1000 });
}

/** The guided swap gate (run-swap.sh POOL_VIEW=guided): only the p00ls card's own controls, as a
 *  visitor uses them. Keys made in the connect panel; test zZEC deposited at the deposit's max;
 *  the swap tab greyed with its reason while the desk does not answer (a refused connection,
 *  simulated in this tab), then its default pair, tzZEC to pUSD; a swap over the desk's limit
 *  refused in the card; tzZEC -> pUSD, tzZEC -> pBTC at the swap's max, the pair flipped and
 *  pUSD -> tzZEC; pUSD withdrawn at its max; the card at 360 px. */
async function autoSwapGuided() {
  const t0 = Date.now();
  const shown = (id) => $(id).offsetParent !== null;
  const inCard = (id) => !!$(id).closest('#g-pcard');
  await check('guided', 'a first visit opens in guided mode: the p00ls card with its swap tab (this build has a swap desk), the advanced p00ls view hidden',
    G.on && shown('g-pcard') && shown('g-pt-swap') && $('v-pools').hidden && $('g-pgo').disabled, $('g-pwhy').textContent);
  await click('g-wallet');
  await click('g-keys');
  await click('b-written');
  const [wa, wb] = S.ask;
  $('i-w1').value = S.words[wa];
  $('i-w2').value = S.words[wb];
  await click('b-check');
  F.invite = `gate-${[...crypto.getRandomValues(new Uint8Array(8))].map((b) => b.toString(16).padStart(2, '0')).join('')}`;
  await click('g-pgo');
  const p = pools;
  await check('guided', 'keys saved in the panel; the p00ls card opened the p00l wallet (the module checked against its pin); the invite code in its field', !!p && !!p.W.state && p.deskOn && $('i-pcode').value === F.invite,
    p ? `${p.W.info.setup.label}; ${cfg.pool.split ? 'the split p00l (two parts a spend)' : 'the one-transaction p00l'}` : 'not open');
  const A = Object.fromEntries(cfg.pool.assets.map((a) => [a.symbol, a]));
  const FA = p.feeAsset;
  const bal = (a) => BigInt(p.W.state.balance[a.id] || '0');
  const tab = (k) => $(`g-pt-${k}`).click();
  const setAsset = (a) => {
    $('i-passet').value = String(a.id);
    $('i-passet').dispatchEvent(new Event('change'));
  };
  const setAmount = (v) => {
    $('i-pamount').value = v;
    $('i-pamount').dispatchEvent(new Event('input'));
  };
  const done = () => /^done: /.test($('g-pline').textContent) && $('g-prun').hidden;
  const steps = [];

  // The desk: answering, then not (its description's request refused as a closed port refuses it,
  // in this tab only), then answering again.
  await gpDesk(true);
  tab('swap');
  await check('swap', 'the desk answers: the swap tab is open, its default pair test zZEC to pUSD, "≈ ?" until quoted, and the desk\'s own terms (spread, each price\'s source as it labels it, its limits)',
    DESK.ok === true && !$('g-pt-swap').disabled && $('g-pswapwhy').hidden && $('g-pt-swap').getAttribute('aria-pressed') === 'true' && $('i-passet').value === String(A.tzZEC.id) && $('i-pswapto').value === String(A.pUSD.id)
    && inCard('i-pswapto') && shown('i-pswapto') && shown('g-pget') && $('g-pget').textContent === '≈ ?' && /spread \d+\.\d\d% · tzZEC: .+ · pUSD: .+ a swap; a quote holds \d+ s$/.test($('g-pquote').textContent)
    && $('g-pgo').textContent === 'get a quote' && $('l-pamount').textContent === 'you pay'
    && $('g-plede').textContent.includes(`on the ${cfg.stage}: test assets with no value`), `${$('g-pquote').textContent} | ${$('g-plede').textContent.slice(0, 90)}`);
  const realFetch = window.fetch;
  window.fetch = (u, o) => (String(u).startsWith('/swapdesk/') ? Promise.reject(new TypeError('NetworkError when attempting to fetch resource.')) : realFetch(u, o));
  await gpDesk(true);
  const greyed = $('g-pt-swap').disabled && shown('g-pswapwhy') && /^The house's swap desk does not answer right now \(no answer\)/.test($('g-pswapwhy').textContent) && $('g-pgo').disabled && $('g-pwhy').textContent === $('g-pswapwhy').textContent;
  tab('deposit');
  const others = !$('g-pt-deposit').disabled && !$('g-pt-send').disabled && !$('g-pt-withdraw').disabled && !$('g-pgo').disabled && $('g-pt-deposit').getAttribute('aria-pressed') === 'true';
  await check('swap', 'the desk does not answer (simulated in this tab): the swap tab greyed, its button held, the plain reason in the card; deposit, send and withdraw still work', greyed && others, $('g-pswapwhy').textContent);
  window.fetch = realFetch;
  await gpDesk(true);
  await check('swap', 'the desk answers again: the swap tab open again, the reason gone', DESK.ok === true && !$('g-pt-swap').disabled && $('g-pswapwhy').hidden, `asked again: ${DESK.ok}`);

  // Test zZEC in: the faucet (dev stand-in) to the EVM address, the deposit's max now.
  await p.faucet(A.tzZEC, 4n * BigInt(A.tzZEC.try) + BigInt(A.tzZEC.try) / 5n);
  setAsset(A.tzZEC);
  tab('deposit');
  await gpDeposit();
  $('g-pdmax').click();
  const dAmt = p.parse($('i-pamount').value, A.tzZEC.decimals);
  let t = Date.now();
  await click('g-pgo');
  await check('tzZEC', `deposit of the max now (${p.fmt(dAmt, 8)} tzZEC) from the card; the note found`, done() && bal(A.tzZEC) === dAmt, `${((Date.now() - t) / 1000).toFixed(1)} s`);
  steps.push(`deposit ${p.fmt(dAmt, 8)} tzZEC: ${((Date.now() - t) / 1000).toFixed(1)} s`);

  // Over the desk's limit: refused at the quote, said in the card; nothing proven or sent.
  tab('swap');
  setAmount('2');
  expectedStops = 1;
  await click('g-pgo');
  const no = $('g-prun').textContent;
  await check('swap', 'a swap over the desk\'s limit (2 tzZEC, about 1,657 USD at the test feed) is refused at the quote; the reason in the card in words, the desk\'s code after; nothing proven',
    !$('g-prun').hidden && inCard('g-prun') && /^Stopped: the swap desk said no: Over 1,000 USD of value in one swap\. Swap less .*\(too_large\) Nothing was sent\.$/.test(no) && !/proving the /.test($('pool-out').textContent) && bal(A.tzZEC) === dAmt, no);

  const rows = [];
  const swapOnce = async (a, b, how) => {
    await sleep(5200); // the desk takes one quote every 5 s from a code
    const before = { a: bal(a), b: bal(b) };
    G.plines = [];
    G.pqseen = [];
    t = Date.now();
    await click('g-pgo'); // "get a quote"
    if (!G.plast || !G.plast.q || $('g-pgo').textContent !== 'swap at this price' || $('g-pgo').disabled) throw new Error(`${a.symbol} -> ${b.symbol}: no live quote to pay: ${$('g-prun').textContent || $('g-pgo').textContent}`);
    const Q = G.plast;
    await click('g-pgo'); // "swap at this price"
    const s = G.plast;
    const ms = Date.now() - t;
    const lines = G.plines.slice();
    const out = $('pool-out').textContent;
    if (!s || !s.settle) throw new Error(`${a.symbol} -> ${b.symbol} stopped: ${$('g-prun').textContent}`);
    if (s.q !== Q.q) throw new Error(`${a.symbol} -> ${b.symbol}: the swap paid another quote than the one shown`);
    const fees = s.sent.fees;
    const gotB = bal(b) - before.b + (b.id === FA.id ? fees : 0n);
    const paidA = before.a - bal(a) - (a.id === FA.id ? fees : 0n);
    const quoted = G.pqseen.find((l) => l.startsWith(`the desk's quote: ${s.q.in} ${a.symbol} for ${s.q.out} ${b.symbol}`)) || '';
    const counted = G.pqseen.some((l) => / · valid \d+:\d\d$/.test(l));
    const order = ['asking the desk for a quote…', 'paying the house: ', 'paid; the house checks your payment', `the house's ${b.symbol} landed`, 'done: '].map((w) => lines.findIndex((l) => l.startsWith(w)));
    const inOrder = order.every((i, k) => i >= 0 && (k === 0 || i > order[k - 1]));
    const parts = !cfg.pool.split || (lines.some((l) => l.startsWith('paying the house: step 1 of 2')) && !!s.sent.rc1 && !!s.rc1 && /back by a private transfer, in two parts, blocks \d+ and \d+/.test(out));
    await check(`${a.symbol}->${b.symbol}`, `${how}: quote first ("get a quote", then "swap at this price" pays that very quote), ${a.symbol} to the house (proven here${cfg.pool.split ? ', two parts' : ''}), the house's ${b.symbol} back${cfg.pool.split ? ' (two parts from its key)' : ''}; the card showed "≈ ${s.q.out}", the quote's spread, prices with their sources and ages, its time left counting down, then "paid within the quote"; the tab finds exactly the quoted ${b.symbol}`,
      done() && !s.settle.late && gotB === BigInt(s.q.amountOut) && paidA === BigInt(s.q.amountIn) && !!quoted && counted && / USD \(.+, \d+ s old\)/.test(quoted) && $('g-pget').textContent === `≈ ${s.q.out}`
      && / · paid within the quote$/.test($('g-pquote').textContent) && inOrder && parts,
      `${lines.join(' → ')} (${(ms / 1000).toFixed(1)} s); ${quoted.replace(/ · valid .*$/, '')}`);
    steps.push(`${a.symbol} -> ${b.symbol} ${s.q.in} for ${s.q.out}: ${(ms / 1000).toFixed(1)} s`);
    rows.push({ pair: `${a.symbol}->${b.symbol}`, in: s.q.in, out: s.q.out, usd: s.q.usd, spreadBps: s.q.spreadBps, prices: s.q.prices, relayerFee: p.fmt(fees, FA.decimals), feeAsset: FA.symbol, feeNote: !!s.sent.made,
      ms: s.ms, foldMs: s.foldMs, proveMs: s.sent.r.proveMs, payoutGas: parseInt(s.rc.gasUsed, 16) + (s.rc1 ? parseInt(s.rc1.gasUsed, 16) : 0), payoutParts: s.rc1 ? 2 : 1, transferGas: s.sent.gas });
    return s;
  };

  // 1. tzZEC -> pUSD, the default pair, an amount typed.
  setAmount('0.5');
  await swapOnce(A.tzZEC, A.pUSD, 'the default pair, 0.5 typed');

  // 2. tzZEC -> pBTC at the swap's max: the p00l's max now, held under the desk's per-swap limit
  // at the price the last quote showed for tzZEC.
  $('i-pswapto').value = String(A.pBTC.id);
  $('i-pswapto').dispatchEvent(new Event('change'));
  for (let i = 0; i < 50 && !$('b-pmax').dataset.v; i++) await sleep(100);
  await click('b-pmax');
  const capped = p.parse($('i-pamount').value, 8);
  const usd = Number(capped) / 1e8 * DESK.usd.tzZEC;
  const pool = p.parse($('b-pmax').dataset.v, 8);
  await check('swap', 'the swap tab\'s max: the p00l\'s max now, held under the desk\'s 1,000 USD a swap at the last quote\'s tzZEC price, said under the button',
    capped < pool && usd <= 1000 && usd > 950 && /^max under the desk's limit of 1,000 USD a swap/.test($('g-pwhy').textContent), `${p.fmt(capped, 8)} tzZEC (about ${usd.toFixed(2)} USD) of ${p.fmt(pool, 8)} in the p00l`);
  await swapOnce(A.tzZEC, A.pBTC, 'at the swap\'s max');

  // 3. The pair flipped by its arrow: pUSD -> tzZEC (a payment with change in pUSD: a fee note first when none fits).
  $('i-pswapto').value = String(A.pUSD.id);
  $('i-pswapto').dispatchEvent(new Event('change'));
  $('g-pflip').click();
  await check('swap', 'the arrow between the legs flips the pair: pUSD to test zZEC', $('i-passet').value === String(A.pUSD.id) && $('i-pswapto').value === String(A.tzZEC.id) && $('g-pget').textContent === '≈ ?', `${$('i-passet').selectedOptions[0].textContent} -> ${$('i-pswapto').selectedOptions[0].textContent}`);
  setAmount('50');
  await swapOnce(A.pUSD, A.tzZEC, 'flipped, 50 typed');

  // pUSD out at its max now.
  tab('withdraw');
  for (let i = 0; i < 50 && !$('b-pmax').dataset.v; i++) await sleep(100);
  await click('b-pmax');
  const wAmt = p.parse($('i-pamount').value, A.pUSD.decimals);
  const evm0 = await p.onChain(A.pUSD);
  G.plines = [];
  t = Date.now();
  await click('g-pgo');
  await check('pUSD', `withdrawal of the max now (${p.fmt(wAmt, 6)} pUSD) from the card: out to the EVM address; no pUSD left in the p00l wallet`,
    done() && (await p.onChain(A.pUSD)) - evm0 === wAmt && bal(A.pUSD) === 0n, `${G.plines.join(' → ')} (${((Date.now() - t) / 1000).toFixed(1)} s)`);
  steps.push(`withdraw ${p.fmt(wAmt, 6)} pUSD: ${((Date.now() - t) / 1000).toFixed(1)} s`);

  tab('swap');
  await narrowCheck(' (its swap tab)');
  let stored = localStorage.length + sessionStorage.length + document.cookie.length;
  if (indexedDB.databases) stored += (await indexedDB.databases()).length;
  await check('page', 'nothing stored: localStorage, sessionStorage, cookies and IndexedDB are empty', stored === 0, `${stored} items`);
  await report({ section: 'guided', log: steps });
  await report({ section: 'swap', swaps: rows, total_s: (Date.now() - t0) / 1000 });
}

// ------------------------------------------------------------------ start

/** The latest scan if it meets `pred`, else the next one that does. */
async function zcUntil(pred, timeoutMs = 900000) {
  if (Z.last && pred(Z.last)) return Z.last;
  const m = await zcNext('synced', pred, timeoutMs);
  if (m.type === 'error') throw new Error(m.error);
  return m;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** The W2/W3 gate's visitor (web/app/run-zc.sh). zcmake: a fresh seed's address and birthday.
 *  zc: a returning visitor (the gate types the words and the birthday); the house pays the
 *  address; the tab finds it; then pays the house LP a practice fill from that note. */
/** X5's app check: the panel's numbers recomputed here from a fresh read of the escrow's logs,
 *  by a second, plainer pass (no shared code with statsFromEvents but the decoding), and the
 *  house's rows never in the visitors' column. */
async function checkStats(stats) {
  if (!stats) return check('explorer', 'stats: the panel was drawn', false, $('ex-stats-note').textContent);
  const evs = await escrowEvents();
  const house = new Set(Object.values(cfg.house).map((a) => a.toLowerCase()));
  const benef = Object.fromEntries(evs.filter((e) => e.event === 'FillReserved').map((e) => [e.fillId, e]));
  const settled = evs.filter((e) => e.event === 'FillSettled');
  const visSettled = settled.filter((e) => !house.has(benef[e.fillId].beneficiary.toLowerCase()));
  const vol = (xs) => xs.reduce((s, e) => s + BigInt(benef[e.fillId].amount), 0n);
  const fees = (pred) => evs.filter((e) => e.event === 'IntentExecuted' && pred(house.has(e.signer.toLowerCase()))).reduce((s, e) => s + BigInt(e.fee), 0n);
  const want = {
    settled: [visSettled.length, settled.length - visSettled.length],
    volume: [vol(visSettled), vol(settled) - vol(visSettled)],
    execFees: [fees((h) => !h), fees((h) => h)],
    posted: [null, evs.filter((e) => e.event === 'ClaimPosted').length],
  };
  const got = {
    settled: [stats.vis.settled, stats.sim.settled],
    volume: [stats.vis.volume, stats.sim.volume],
    execFees: [stats.vis.execFees, stats.sim.execFees],
    posted: [null, stats.vis.posted + stats.sim.posted],
  };
  const same = Object.keys(want).every((k) => want[k][0] === got[k][0] && want[k][1] === got[k][1]);
  await check('explorer', 'stats: fills settled, volume settled, executor fees and claims recomputed from the escrow\'s events agree with the panel', same,
    `settled ${want.settled.join(' / ')}, volume ${want.volume.map(zz).join(' / ')}, executor fees ${want.execFees.map(zz).join(' / ')} (visitors / house), claims ${want.posted[1]}`);
  const houseFills = [...stats.fills.values()].filter((f) => f.sim).length;
  await check('explorer', 'stats: the house\'s fills are only in the simulated column (visitors\' reserved = fills to non-house beneficiaries)',
    stats.vis.reserved === Object.values(benef).filter((e) => !house.has(e.beneficiary.toLowerCase())).length && stats.sim.reserved === houseFills && document.querySelector('#ex-stats thead .sim') !== null,
    `visitors ${stats.vis.reserved}, house ${stats.sim.reserved}`);
}

async function autoZc(mode) {
  if (!zcOn()) throw new Error('this build has no Zcash wallet, or config.json names no bridge (zc)');
  await report({ section: 'page', check: 'WASM loaded after its SHA-256 matched the pin', ok: true, how: `p00r-zweb ${PINS['pkg/zweb/p00r_zweb_bg.wasm'].slice(0, 16)}…` });
  let violated = false;
  document.addEventListener('securitypolicyviolation', (e) => { violated ||= e.violatedDirective.startsWith('connect-src'); });
  const blocked = await fetch('http://127.0.0.1:9/').then(() => false, () => true);
  await sleep(50);
  await check('page', 'CSP: a request to another origin is refused (connect-src \'self\'); /zc/ is on this origin', blocked && violated, `refused ${blocked}, violation event ${violated}`);
  if (mode === 'zcmake') {
    const t0 = await zcTip();
    await click('b-make');
    const s = await zcUntil(() => true);
    await check('keys', 'a fresh seed\'s unified address, derived in the tab (utest1…, one Ironwood receiver)', /^utest1[02-9ac-hj-np-z]+$/.test(Z.address || ''), Z.address);
    await check('keys', 'its birthday is our chain\'s tip when the words were made, read through /zc/', Z.birthday >= t0.tip && Z.birthday <= t0.tip + 5, `birthday ${Z.birthday}, tip ${t0.tip}`);
    await check('zcash', 'the wallet scans from the birthday\'s chunk to the tip; a fresh seed holds nothing', s.state.scanned >= Z.birthday && s.state.total === 0, `scanned to ${s.state.scanned}: ${s.scan.blocks} blocks, ${s.scan.chunks} chunk(s), ${s.scan.bytes} bytes, ${s.scan.ms.toFixed(0)} ms`);
    await check('keys', 'step 3 shows the full viewing key (uviewtest1…) with its QR drawn in the tab, a copy and a save button; the incoming key on request',
      /^uviewtest1/.test(Z.ufvk || '') && /^uivktest1/.test(Z.uivk || '') && $('vk-text').textContent === Z.ufvk && !!$('vk-qr').querySelector('svg path') && !$('b-vk-copy').hidden && !$('b-vk-save').hidden,
      Z.ufvk ? `${Z.ufvk.length} characters: ${Z.ufvk.slice(0, 16)}…` : $('vk-none').textContent);
  } else {
    for (let i = 0; i < 1200 && !S.words; i++) await sleep(100);
    if (!S.words) throw new Error('no words were restored');
    const s = await zcUntil(() => true);
    const sc = s.scan;
    await check('keys', 'restored words and birthday: the unified address derived in the tab', /^utest1/.test(Z.address || ''), `${Z.address}, birthday ${Z.birthday}`);
    await check('zcash', 'scanned from the birthday\'s chunk to the tip, every chunk-end root equal to the light server\'s tree state', s.state.scanned === s.tip && sc.roots >= Math.floor((s.tip + 1) / Z.chunk) - Math.floor(Z.birthday / Z.chunk),
      `${sc.blocks} blocks, ${sc.actions} Ironwood actions, ${sc.chunks} chunks, ${sc.bytes} bytes; trial decryption and tree ${sc.ms.toFixed(0)} ms (${(sc.ms * 1000 / Math.max(1, sc.blocks)).toFixed(0)} ms per 1,000 blocks), wall ${sc.wallMs.toFixed(0)} ms; ${sc.roots} roots checked; WASM memory ${s.memory} bytes; tree and witnesses about ${s.state.memory} bytes; balance ${zec(s.state.total)}`);
    await report({ section: 'zcash', check: 'ready: the house may pay now', ok: true, how: Z.address, ready: true, total: s.state.total, scan: sc, memory: s.memory });
    const before = s.state.total;
    const t1 = Date.now();
    const got = await zcUntil((m) => m.state.total > before);
    const arr = Z.arrived[Z.arrived.length - 1];
    await check('zcash', 'test ZEC arrived: the house\'s payment found by trial decryption in the tab, shown in the bridge view', got.state.total > before && !!arr && $('zc-news').textContent.startsWith('test ZEC arrived'),
      `${zec(got.state.total - before)} at block ${arr && arr.height}; seen ${((Date.now() - t1) / 1000).toFixed(0)} s after the tab was ready; balance ${zec(got.state.total)}`);
    location.hash = 'bridge';
    if (cfg.zcHouse) {
      await zcUntil((m) => m.state.notes.some((n) => n.spent === null && !n.pending && n.value >= PRACTICE_ZAT + 10000));
      await click('b-zcpay');
      const r = Z.paid;
      const ok = !!r && r.sent && r.sent.code === 0;
      await check('zcash', 'a payment from that note, with a fill memo, built, proven and signed in the tab, accepted by our chain through /zc/v1/send', ok,
        r ? `txid ${r.txid}, ${r.tx_bytes} bytes, proving key ${r.key_ms} ms, build ${r.build_ms} ms, prove and sign ${r.prove_sign_ms} ms; send ${JSON.stringify(r.sent)}` : 'no payment');
      if (!ok) throw new Error('the chain refused the payment');
      await report({ section: 'zcash', check: 'the payment, for the LP\'s check', ok: true, how: r.txid, paid: { txid: r.txid, opening: r.opening, binding: PRACTICE_BINDING, action: r.action, fee: r.fee } });
      const total0 = got.state.total;
      const t2 = Date.now();
      const mined = await zcUntil((m) => m.state.notes.some((n) => n.spent !== null) && m.state.notes.some((n) => n.change));
      const spentAt = mined.state.notes.find((n) => n.spent !== null).spent;
      await check('zcash', 'mined: the tab sees its note spent and its change arrive; the balance falls by the amount and the fee', mined.state.total === total0 - PRACTICE_ZAT - r.fee,
        `${zec(total0)} → ${zec(mined.state.total)} (paid ${zec(PRACTICE_ZAT)}, fee ${zec(r.fee)}); spent at block ${spentAt}, seen ${((Date.now() - t2) / 1000).toFixed(0)} s after sending`);
      await report({ section: 'zcash', check: 'final balance', ok: true, how: zec(mined.state.total), final: mined.state.total });
      // W5a (F30): a rescan requested from a height starts at the chunk that holds that height,
      // not at the birthday's, and finds the same balance when the payments are at or after it.
      const from = arr.height;
      const bday = Z.birthday;
      Z.last = null;
      Z.worker.postMessage({ cmd: 'rescan', from });
      const re = await zcUntil((m) => m.rescans > (mined.rescans || 0));
      const want = Math.floor(from / Z.chunk) * Z.chunk;
      await check('zcash', `a rescan from block ${from} starts at the chunk that holds it (block ${want}), not the birthday's (${Math.floor(bday / Z.chunk) * Z.chunk}), and finds the same balance`,
        re.scan.start === want && re.state.total === mined.state.total && Z.birthday === bday,
        `started at ${re.scan.start}, ${re.scan.blocks} blocks, balance ${zec(re.state.total)} (was ${zec(mined.state.total)}), birthday ${Z.birthday}`);
      // X2: the same wallet seen through its full viewing key in the explorer (its own worker,
      // no spending key): the same balance, the spend and the change.
      if (Z.ufvk) {
        location.hash = 'explorer';
        const v = await look(`${Z.ufvk} ${Z.birthday}`, true);
        await check('explorer', 'the viewing-key check: the full viewing key, scanned in a worker of its own, shows the wallet\'s address, balance, spend and change; the key is not in the page\'s address',
          !!v && v.address === Z.address && v.state.total === re.state.total && v.state.notes.some((n) => n.spent !== null) && v.state.notes.some((n) => n.change) && !location.href.includes(Z.ufvk.slice(10, 30)),
          v ? `balance ${zec(v.state.total)} (wallet ${zec(re.state.total)}), ${v.state.notes.length} notes, scanned to ${v.state.scanned}` : $('ex-res-head').textContent);
      }
    }
  }
  let stored = localStorage.length + sessionStorage.length + document.cookie.length;
  if (indexedDB.databases) stored += (await indexedDB.databases()).length;
  await check('page', 'nothing stored: localStorage, sessionStorage, cookies and IndexedDB are empty', stored === 0, `${stored} items`);
}

/** W4's rescan: fresh words, then a rescan requested from block `from` (it starts at the chunk
 *  that holds `from`), scanned to the tip, timed. */
async function autoZcScan() {
  await click('b-make');
  const s0 = await zcUntil(() => true);
  const from = Number(q.get('from') || 0);
  Z.last = null;
  const t0 = Date.now();
  Z.worker.postMessage({ cmd: 'rescan', from });
  const s = await zcUntil((m) => m.rescans > s0.rescans && m.state.scanned === m.tip, 3600000);
  await report({ section: 'w4', check: `rescan from block ${from}`, ok: true, how: `${s.scan.blocks} blocks`, from, tip: s.tip, scan: s.scan, wallMs: Date.now() - t0, memory: s.memory });
}

/** W4's numbers as text: what the page shows after ?auto=bench (N-07: read or screenshot on a phone).
 *  No browser property is read (the page's fingerprint rule): the founder notes the device. */
function benchText(r, ms, isolated) {
  const s = (v) => (Number.isFinite(Number(v)) ? `${(Number(v) / 1000).toFixed(1)} s` : 'n/a');
  const iw = r.ironwood || {};
  const lp = r.lanep || {};
  return [
    `Ironwood proving key   ${s(iw.key_ms)}`,
    `prove and sign         ${s(iw.prove_sign_ms)}`,
    `Lane P proving key     ${s(lp.key_ms)}`,
    `Lane P proof           ${s(lp.prove_ms)}`,
    `wall clock             ${s(ms)}`,
    '',
    `one thread · cross-origin isolated: ${isolated ? 'yes' : 'no'}`,
    `measured ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC (write the phone and browser beside it)`,
    '',
    'For comparison, this project\'s PC, Firefox 155 (W4, 2026-12-01): 13.0 s, 15.4 s, 9.6 s, 7.4 s.',
  ].join('\n');
}

/** W4's measurement: both proving keys and one proof of each kind in the wallet's worker. The
 *  numbers show on the page and go to /result as before (with &report=1). */
async function autoBench() {
  $('bench').hidden = false;
  $('bench-out').textContent = 'running: about a minute on a PC, several on a phone…';
  $('bench').scrollIntoView();
  const w = new Worker(workerUrl('zc-worker.js'), { type: 'module' });
  Z.worker = w;
  w.onmessage = (e) => zcMessage(e.data).catch(fail);
  const t0 = Date.now();
  let r;
  try {
    r = await zcAsk({ cmd: 'bench' }, 'bench', 1800000);
  } catch (e) {
    $('bench-out').textContent = `stopped: ${e.message}`;
    throw e;
  }
  const isolated = window.crossOriginIsolated === true;
  $('bench-out').textContent = benchText(r, Date.now() - t0, isolated);
  await report({ section: 'w4', check: 'proving keys and proofs in a worker, one thread', ok: true, how: 'timed in the wallet worker', bench: r, isolated });
}

/** The W5 gate's visitor (web/app/run-entry.sh): fresh words and a tab key, the save step, test
 *  ZEC from the house, then the joined entry: reserve, pay, prove, claim, front. */
async function autoEntry() {
  if (!zcOn() || !cfg.receivers) throw new Error('this build has no Zcash wallet, or config.json names no receivers for the joined entry');
  await report({ section: 'page', check: 'WASM loaded after their SHA-256 matched the pins', ok: true, how: `p00r-sdk ${sdk.sdkVersion()}, p00r-zweb ${PINS['pkg/zweb/p00r_zweb_bg.wasm'].slice(0, 16)}…` });
  await click('b-make');
  await click('b-tabkey');
  await click('b-written');
  const [a, b] = S.ask;
  $('i-w1').value = S.words[a];
  $('i-w2').value = S.words[b];
  await click('b-check');
  // The bridge back itself stays greyed until the tab holds a note (entryGate); the bridge opens here.
  await check('keys', 'words made and saved in the tab; the bridge unlocks', S.saved && $('bridge-locked').hidden, `${S.signer.address}`);
  const s = await zcUntil(() => true);
  await report({ section: 'zcash', check: 'ready: the house may pay now', ok: true, how: Z.address, ready: true, address: Z.address, signer: S.signer.address });
  const t1 = Date.now();
  const amount = parseZz($('i-entry').value);
  const got = await zcUntil((m) => m.state.notes.some((n) => n.spent === null && !n.pending && BigInt(n.value) >= amount + 10000n));
  await check('zcash', 'test ZEC arrived from the house (found by trial decryption in the tab)', got.state.total > s.state.total, `${zec(got.state.total)} after ${((Date.now() - t1) / 1000).toFixed(0)} s`);
  if (Z.warmed) await report({ section: 'w4', check: 'proving keys built while the words were written down', ok: true, how: `Ironwood ${Z.warmed.key_ms} ms, Lane P ${Z.warmed.lanep_key_ms} ms`, warm: Z.warmed });
  location.hash = 'bridge';
  const t0 = Date.now();
  await click('b-entry');
  if (E.fronted) {
    // The fill settles to its new holder after the challenge window; anyone may finalize.
    const t2 = Date.now();
    let f = null;
    for (let i = 0; i < 300; i++) {
      f = sdk.decodeFill(await read(cfg.escrow, 'getFill', { fillId: E.fronted.fillId }));
      if (f.status !== 'Reserved') break;
      await sleep(2000);
    }
    E.timing.settle_s = (Date.now() - t2) / 1000;
    await check('entry', 'the fill settles after its challenge window (finalizeClaim), its payout to the fronter', f.status === 'Settled', `${f.status} ${E.timing.settle_s.toFixed(0)} s after the front`);
    // W5a: the sponsor's bonds come back at the settlement (no fallback forfeited them): its
    // ETH credit grows by the fill bond in the settling block, and no BondsForfeited names the fill.
    const settled = (await escrowEvents()).find((e) => e.event === 'FillSettled' && e.fillId === E.fronted.fillId);
    const bond = await word(cfg.escrow, 'fillBond');
    const creditAt = async (block) => BigInt(sdk.decodeWord(await rpc('eth_call', [{ to: cfg.escrow, data: sdk.calldata('ethCredit', { owner: E.claim.sponsor }) }, '0x' + block.toString(16)])));
    const back = settled ? (await creditAt(settled.block)) - (await creditAt(settled.block - 1)) : 0n;
    const ascii = (s) => '0x' + [...new TextEncoder().encode(s)].map((b) => b.toString(16).padStart(2, '0')).join('');
    const forfeited = await getLogsChunked({ address: cfg.escrow,
      topics: [sdk.keccak256(ascii('BondsForfeited(uint256,uint256,uint256)')), '0x' + BigInt(E.fronted.fillId).toString(16).padStart(64, '0')] });
    E.bond = { returnedWei: String(back), fillBondWei: String(bond), forfeited: forfeited.length, settleTx: settled && settled.tx };
    await check('entry', 'the sponsor\'s fill bond is returned at the settlement (its ETH credit grows by fillBond in the settling block; no BondsForfeited for the fill)',
      !!settled && back >= bond && bond > 0n && forfeited.length === 0 && !E.claim.fallback,
      `${back} wei to ${E.claim.sponsor} in block ${settled && settled.block} (fillBond ${bond}); BondsForfeited logs: ${forfeited.length}; settle ${settled && settled.tx}`);
    await refreshMine();
  }
  await report({ section: 'entry', check: 'the joined entry, end to end', ok: !!E.fronted, how: `${((Date.now() - t0) / 1000).toFixed(0)} s from the reserve to test zZEC in the tab`, timing: { ...E.timing, total_s: (Date.now() - t0) / 1000 }, fronted: E.fronted, claim: E.claim, bond: E.bond });
}

/** W7, gate L-29 (web/app/run-speedrun.sh): the whole tour in one fresh tab, clicked as a fast
 *  visitor would, each step timed from its first click to its result in the tab. The words step
 *  counts a fixed allowance for writing the 24 words down (&words=SECONDS, default 45); the
 *  proving keys are built meanwhile, as for any visitor. The gate stands in for the faucet code
 *  (it pays test zZEC when the tab asks) and for the exit's LP (it pays the tab's address once
 *  the exit order is open: the speedrun's exit keeps a Lane T stand-in receiver, see laneP). */
async function autoSpeedrun() {
  if (!zcOn() || !cfg.receivers || !cfg.pool || !cfg.pool.swap) throw new Error('the speedrun needs the Zcash wallet, the LP receivers, the p00ls and the swap desk in this build');
  const steps = [];
  const wall0 = Date.now();
  const step = async (name, fn) => {
    const t = Date.now();
    const extra = (await fn()) || {};
    const s = (Date.now() - t) / 1000;
    steps.push({ step: name, s, ...extra });
    await report({ section: 'speedrun', step: name, s, ...extra });
  };
  const allowance = Number(q.get('words') || 45);
  await step('keys', async () => {
    await click('b-make');
    await sleep(allowance * 1000); // the visitor writes the 24 words down
    await click('b-tabkey');
    await click('b-written');
    const [a, b] = S.ask;
    $('i-w1').value = S.words[a];
    $('i-w2').value = S.words[b];
    await click('b-check');
    await check('keys', 'words made, tab key chosen, the save step passed; the bridge unlocks', S.saved && !$('b-exit').disabled, S.signer.address);
    // W7: the wallet's first scan does not wait behind the proving keys.
    await check('keys', 'the wallet\'s first scan is done by the end of the words step (the proving keys build after it)', !!Z.last, Z.last ? `scanned to ${Z.last.state.scanned}` : 'no scan yet');
    return { allowance_s: allowance, warmed: !!Z.warmed, scanned: !!Z.last };
  });
  location.hash = 'bridge';
  const want = BigInt(cfg.speedrun && cfg.speedrun.faucetZat ? cfg.speedrun.faucetZat : 0);
  await step('faucet', async () => {
    const before = await balance();
    await report({ section: 'speedrun', faucetWanted: true, address: S.signer.address });
    let b = before;
    for (let i = 0; i < 1200 && b < before + want; i++) {
      await sleep(250);
      b = await balance();
    }
    await check('faucet', 'the faucet pays the tab test zZEC (balance read)', b >= before + want && want > 0n, zz(b - before));
  });
  const entryAmount = parseZz($('i-entry').value);
  await step('bridge out', async () => {
    const t = Date.now();
    await click('b-exit');
    const lock_s = (Date.now() - t) / 1000;
    const before = (await zcUntil(() => true)).state.total;
    // The exit's LP stand-in pays exactly the amount locked (an exit's LP pays the order's amount).
    await report({ section: 'speedrun', zecWanted: true, address: Z.address, zat: String(S.exit.order.amount) });
    const t1 = Date.now();
    const got = await zcUntil((m) => m.state.total > before && m.state.notes.some((n) => n.spent === null && !n.pending && BigInt(n.value) >= entryAmount + 10000n));
    await check('bridge out', 'the exit order is open (test zZEC locked) and shielded test ZEC arrived in the tab', !!S.exit && got.state.total > before, `${zec(got.state.total - before)} test ZEC`);
    // seen_s: the payment seen in the mempool (model §1.3), beside zec_s, the scan finding it mined.
    const seen = S.exit.timing && S.exit.timing.seen_s;
    return { lock_s, seen_s: seen ? Math.max(0, S.exit.lockedAt + seen * 1000 - t1) / 1000 : null, zec_s: (Date.now() - t1) / 1000 };
  });
  // W7b: the bridge back runs on while the visitor uses the pools and the swap desk; its strip
  // follows into the pools view. The tour's total is the wall clock from the first click.
  const back = step('bridge back', async () => {
    await click('b-entry');
    await check('bridge back', 'the tab paid test ZEC and holds test zZEC from the front', !!E.fronted, E.fronted && zz(BigInt(E.fronted.got)));
    const T = E.timing;
    const lanep = T.lanep ? { anchor_s: T.anchor_s, lanep_s: (T.lanep.key_ms + T.lanep.prove_ms) / 1000, lanep_prove_ms: T.lanep.prove_ms, claim_s: T.claim_s } : {};
    return { pay_s: T.pay.wall_ms / 1000, mined_s: T.mined_s, ...lanep, front_s: T.front_s, early: T.early || 0 };
  });
  await sleep(500);
  location.hash = 'pools';
  route();
  const strip = $('trip-entry');
  await check('bridge back', 'while the bridge back waits, its strip shows in the pools view', !!E.fronted || (strip.parentElement.id === 'pools-bridge' && !strip.hidden),
    E.fronted ? 'the bridge back was already done' : `${strip.querySelector('.trip-words').textContent}`);
  const code = () => `gate-${[...crypto.getRandomValues(new Uint8Array(8))].map((b) => b.toString(16).padStart(2, '0')).join('')}`;
  const A = Object.fromEntries(cfg.pool.assets.map((x) => [x.symbol, x]));
  const [from, to, amt] = cfg.pool.swap.plan[0];
  const a = A[from];
  const D = BigInt(a.try);
  const lines = [];
  const out = (l) => lines.push(l);
  let p;
  let st;
  await step('pool deposit', async () => {
    p = await poolsOpen();
    $('i-pcode').value = code();
    const t = Date.now();
    const dep = await p.deposit(a, D, out);
    const relay_s = (Date.now() - t) / 1000;
    const f = await p.folded(out);
    st = f.st;
    await check('pool', `deposit of ${p.fmt(D, a.decimals)} ${from}, spendable in the tab at once (the pool's root checked)`, dep.rc.status === '0x1' && st.spendable[a.id] === String(D), `read in ${f.ms} ms`);
    return { open_ms: p.W.info.loadMs, relay_s, fold_s: f.ms / 1000 };
  });
  const tf = Date.now();
  const friend = await p.friend('friend'); // the address a visitor would paste
  const friend_s = (Date.now() - tf) / 1000;
  await step('pool transfer', async () => {
    const tr = await p.transfer(a, (D * 3n) / 10n, friend, out);
    const f = await p.folded(out);
    await check('pool', 'private transfer proven in the tab and accepted by the pool', tr.rc.status === '0x1', `prove ${tr.r.proveMs} ms`);
    return { prove_s: tr.r.totalMs / 1000, relay_s: tr.ms / 1000, fold_s: f.ms / 1000, friend_s };
  });
  await step('pool withdrawal', async () => {
    const before = await p.onChain(a);
    const X = (D * 2n) / 10n;
    const wd = await p.withdraw(a, X, out);
    const f = await p.folded(out);
    await check('pool', 'withdrawal proven in the tab; the asset reaches the tab\'s EVM address', wd.rc.status === '0x1' && (await p.onChain(a)) - before === X, `prove ${wd.r.proveMs} ms`);
    return { prove_s: wd.r.totalMs / 1000, relay_s: wd.ms / 1000, fold_s: f.ms / 1000 };
  });
  await step('swap', async () => {
    const b = A[to];
    const s = await p.swap(a, b, BigInt(amt), out);
    await check('swap', `${from} -> ${to}: quote, a private transfer to the house, the house's private transfer back; the tab finds the quoted amount`, s.st.balance[b.id] === String(s.q.amountOut) && !s.settle.late, `${s.q.in} ${from} -> ${s.q.out} ${to}`);
    return { prove_s: s.sent.r.totalMs / 1000, fold_s: s.foldMs / 1000 };
  });
  await report({ section: 'pool', log: lines });
  await back;
  // W7b: the steps overlap, so the tour's time is the wall clock (their sum is reported too).
  const order = ['keys', 'faucet', 'bridge out', 'bridge back', 'pool deposit', 'pool transfer', 'pool withdrawal', 'swap'];
  steps.sort((x, y) => order.indexOf(x.step) - order.indexOf(y.step));
  const wall = (Date.now() - wall0) / 1000;
  await report({ section: 'speedrun', table: steps, total_s: wall, wall_s: wall, sum_s: steps.reduce((x, r) => x + r.s, 0) });
}

async function main() {
  cfg = await (await fetch('config.json')).json();
  // What is not live yet: greyed now, and again whenever the page draws new elements (a row's buttons).
  SOON = soonList(cfg);
  soonGuard(document);
  soonMark(document, SOON);
  if (SOON.length) {
    let queued = false;
    new MutationObserver(() => {
      if (queued) return;
      queued = true;
      queueMicrotask(() => {
        queued = false;
        soonMark(document, SOON);
      });
    }).observe(document.body, { childList: true, subtree: true });
  }
  await init({ module_or_path: await pinned('pkg/sdk/p00r_sdk_wasm_bg.wasm') });
  for (const k of ['escrow', 'zzec', 'lightClient']) cfg[k] = sdk.checksumAddress(cfg[k]);
  for (const k of Object.keys(cfg.house)) cfg.house[k] = sdk.checksumAddress(cfg.house[k]);
  if (cfg.pool) {
    for (const k of ['address', 'depositRelay', 'relayer', 'keeper', 'funder']) if (cfg.pool[k]) cfg.pool[k] = sdk.checksumAddress(cfg.pool[k]);
    for (const a of cfg.pool.assets) a.token = sdk.checksumAddress(a.token);
  }
  if (cfg.transport === 'dev') {
    const { devHouse } = await import('./dev-house.js');
    dev = devHouse({ cfg, rpc, sdk });
    transport = dev.transport;
  } else {
    // PQ4: config.json's `sealKey` is the intent endpoint's published hybrid key (X25519 +
    // ML-KEM-768); every item is sealed to it in the tab, bound to this deployment.
    const seal = cfg.sealKey
      ? {
          keyId: sdk.sealKeyId(cfg.sealKey),
          box(text) {
            const b = sdk.sealFor(cfg.sealKey, `p00rtal-seal-v1/intent/${cfg.chainId}/${cfg.escrow.toLowerCase()}`, text, crypto.getRandomValues(new Uint8Array(64)));
            this.last = { plain: text.length, sealed: b.length };
            return b;
          },
        }
      : null;
    transport = httpTransport('/intent', seal);
    transport.onRetry = (n, sec) => sayRetry(n, sec);
    transport.seal = seal;
  }
  $('net').textContent = `chain ${cfg.chainId} (${cfg.network}) · escrow ${cfg.escrow} · executor: ${transport.name}`;
  // On the test network the bridge back fills the house's open orders (0.001 to 0.01 test zZEC, a
  // quarter of each the smallest fill): BACK_DEFAULT keeps the fees under FEE_WARN_BPS at the
  // founder's trip's gas and still fits some of them. The local tests keep 0.03.
  if (!dev && !cfg.standIn) $('i-entry').value = BACK_DEFAULT;
  $('coins-why').textContent = dev && !cfg.faucet ? 'In this local test a dev stand-in plays the faucet. On the demo the faucet pays once per code, from the code in your link.' : 'The faucet pays once per code: the code from your invitation, or the link it came in. Test coins have no value.';
  // B3: a code in the link (#r=<code>) is read into memory before the views route on the address.
  badgeReadLink();
  faucetReadLink();
  window.addEventListener('hashchange', () => {
    badgeReadLink();
    faucetReadLink();
  });
  faucetCodeShow();
  if (q.get('testwallet') === 'anvil' && dev) {
    const { announceAnvilWallet } = await import('./anvil-wallet.js');
    announceAnvilWallet(rpc, sdk.checksumAddress(cfg.testWallet));
  }
  discoverWallets();
  renderWallets();
  renderTargets();
  on('b-make', makeWords);
  on('b-restore-open', () => {
    $('restore').hidden = false;
    $('i-restore').focus();
  });
  on('b-restore', () => {
    restoreWords();
    // Guided mode: the restored words' tab key signs unless a browser wallet was chosen first.
    if (G.on && S.words) {
      if (!S.signer) setSigner(tabSigner());
      guide();
    }
  });
  on('g-restore-open', () => {
    $('restore').hidden = false;
    $('i-restore').focus();
  });
  on('b-tabkey', () => setSigner(tabSigner()));
  on('b-written', wroteThem);
  on('b-check', checkWords);
  on('b-show-again', showAgain);
  on('b-vk-show', vkShow);
  on('b-vk-copy', vkCopy);
  on('b-vk-save', vkSave);
  on('b-vk-kind', () => {
    Z.vkFull = !Z.vkFull;
    vkRender();
  });
  on('b-coins', coins);
  on('b-exit', exit);
  on('b-cancel', cancel);
  on('b-withdraw', withdraw);
  on('b-entry', backAction);
  on('b-zweb', practicePayment);
  on('b-zcpay', zcPay);
  on('b-pfaucet', async () => (await poolsOpen()).buttons.bFaucet());
  on('b-pfeenote', async () => {
    (await poolsOpen()).buttons.bFeeNote();
    // In the guided card the fix is a deposit: its tab, with the fee asset and the amount filled.
    if (G.on) {
      G.ptab = 'deposit';
      gpDraw();
    }
  });
  on('b-pdeposit', async () => (await poolsOpen()).buttons.bDeposit());
  on('b-ptransfer', async () => (await poolsOpen()).buttons.bTransfer());
  on('b-pwithdraw', async () => (await poolsOpen()).buttons.bWithdraw());
  on('b-pquote', async () => {
    const p = await poolsOpen();
    clearInterval(G.pqTick);
    G.pq = null;
    p.dropQuote();
    gpQuote();
    await p.buttons.bQuote();
  });
  on('b-pswap', async () => {
    const p = await poolsOpen();
    if (G.pq) G.pq.paying = true;
    try {
      await p.buttons.bSwap();
    } catch (e) {
      if (!e.paid && G.pq) G.pq.paying = false;
      throw e;
    } finally {
      gpQuote();
    }
  });
  // What one spend can move now, and "merge my notes" (a send to yourself; also in a withdraw-only build).
  on('b-pmax', async () => {
    (await poolsOpen()).buttons.bMax();
    gpSwapMax(); // the guided swap tab: under the desk's per-swap limit
  });
  on('b-pmerge', async () => (await poolsOpen()).buttons.bMerge());
  // The short p00l address (version 5) and the 0x for p00ls (P00lKeyRegistry, DECISIONS 2026-12-07).
  on('b-ppublic', async () => (await poolsOpen()).buttons.bPublic());
  on('b-preg', async () => (await poolsOpen()).buttons.bRegister());
  on('b-pshort-copy', async () => (await poolsOpen()).buttons.bCopyShort('short'));
  on('b-plink-copy', async () => (await poolsOpen()).buttons.bCopyShort('link'));
  // p00rnames: show, look up, claim (publishing the p00l key first when asked), renew, release, the sunrise.
  on('b-nmine', async () => (await namesOpen()).buttons.bMine());
  on('b-nlook', async () => (await namesOpen()).buttons.bLook());
  on('b-nclaim', async () => (await namesOpen()).buttons.bClaim());
  on('b-npub', async () => (await namesOpen()).buttons.bPublishClaim());
  on('b-sprep', async () => (await namesOpen()).buttons.bSunPrep());
  on('b-ssend', async () => (await namesOpen()).buttons.bSunSend());
  on('b-scopy', async () => (await namesOpen()).buttons.bSunCopy());
  // A row's update and transfer open the edit box under the table; it signs on its own button.
  on('b-nesend', async () => (await namesOpen()).buttons.bEditSend());
  on('b-necancel', async () => (await namesOpen()).buttons.bEditCancel());
  $('i-nefield').addEventListener('change', () => namesOpen().then((n) => n.buttons.bEditField()).catch(fail));
  $('names-mine').addEventListener('click', (e) => {
    if (!e.target.closest('button[data-op]')) return;
    busy = (async () => {
      try {
        await (await namesOpen()).buttons.bRow(e);
      } catch (err) {
        await fail(err);
      }
    })();
  });
  poolsUnlock();
  $('zc-box').hidden = !zcOn();
  $('exit-c3').hidden = outServed();
  $('exit-c3').textContent = `${OUT_LATER.replace(/ Switch to .*$/, '')} The bridge back (step 7) works.`;
  // C3: one exit is one fill of the house LP (EXIT_FILL); the page's default amount fits it.
  if (laneP() && amountIn('i-exit') !== null && amountIn('i-exit') > EXIT_FILL.max) $('i-exit').value = zz(EXIT_FILL.max).replace(/0+$/, '');
  $('zcpay').hidden = !zcOn() || !cfg.zcHouse;
  if (zcOn() && cfg.receivers) {
    // The joined entry (W5): the tab pays the real fill, so no practice payment is offered.
    $('b-zweb').hidden = true;
    $('pay-what').textContent = 'After the reserve, this tab pays the provider from your shielded test ZEC on our chain, with a note that names this fill (its memo), proves that you paid (Lane P), and the house claims for you; the house then pays you the test zZEC right away.';
  }
  if (zcOn()) {
    $('zc-how').textContent = `Found by your wallet in this tab: it reads our chain's compact blocks through the light-server bridge on this site (/zc/), in the same fixed chunks of blocks every visitor asks for, and tries each shielded output against your keys here. Notes, nullifiers and the tree are in this tab's memory only.`;
    $('zcpay-what').textContent = `A practice fill: ${zec(PRACTICE_ZAT)} test ZEC to the house LP's address, with a fill memo, spent from a note your wallet found on our chain. Built, proven and signed in this tab, then sent to our chain through the bridge.`;
  } else {
    $('zc-addr').textContent = 'Not in this build: the wallet in the tab needs the light-server bridge (W2), which this local test leaves out.';
  }
  on('b-refresh', refreshExplorer);
  $('b-report').addEventListener('click', () => copyReport().catch((e) => say('report-out', `Not copied: ${e.message}. Select the text below and copy it by hand.`)));
  // Guided mode (v0.2): one button a step, each calling the functions above.
  guidedOn('g-keys', guidedKeys);
  guidedOn('g-coins', guidedCoins);
  guidedOn('g-out', guidedOut);
  guidedOn('g-back', guidedBack);
  guidedOn('g-see', guidedSee);
  // The dapp card (v0.3): the header's badge and connect button, the panel, the direction.
  $('g-net').textContent = netName(true);
  for (const id of ['g-wallet', 'g-connect']) $(id).addEventListener('click', () => openPanel(id === 'g-wallet' ? true : !G.panel));
  $('g-panel-x').addEventListener('click', () => openPanel(false));
  on('g-dir-out', () => {
    G.pick = 'out';
  });
  on('g-dir-back', () => {
    G.pick = 'back';
  });
  // The p00ls card (guided): its tabs, its button, the deposit's max, its progress line.
  for (const k of Object.keys(PTABS)) {
    $(`g-pt-${k}`).addEventListener('click', () => {
      G.ptab = k;
      gpStale();
      gpDraw();
    });
  }
  gpOn('g-pgo', gpGo);
  // The names card (guided): its tabs, its button, and "send to NAME" into the p00ls card.
  for (const k of Object.keys(NTABS)) {
    $(`g-nt-${k}`).addEventListener('click', () => {
      G.ntab = k;
      gnDraw();
    });
  }
  on('g-ngo', async () => {
    G.nbusy = true;
    $('g-ngo').setAttribute('aria-busy', 'true');
    $('g-ngo').disabled = true;
    try {
      await gnGo();
    } finally {
      G.nbusy = false;
      $('g-ngo').removeAttribute('aria-busy');
      $('g-ngo').disabled = false;
    }
  });
  $('g-npay').addEventListener('click', gnPay);
  // The multichain card (guided) and the chains view (advanced): mc.js's actions.
  on('g-mgo', async () => {
    G.mbusy = true;
    $('g-mgo').setAttribute('aria-busy', 'true');
    $('g-mgo').disabled = true;
    try {
      await gmGo();
    } finally {
      G.mbusy = false;
      $('g-mgo').removeAttribute('aria-busy');
      $('g-mgo').disabled = false;
    }
  });
  on('g-mclaim', async () => (await mcOpen()).buttons.claim());
  on('b-mfind', async () => (await mcOpen()).buttons.find());
  for (const [id, b] of [['i-mfrom', 'from'], ['i-masset', 'asset'], ['i-mamount', 'amount']]) {
    $(id).addEventListener('change', () => {
      if (!mcv) return;
      busy = mcv.buttons[b]().catch((e) => fail(e, G.on ? 'g-mrun' : 'run'));
    });
  }
  $('chains-list').addEventListener('click', (e) => {
    if (!e.target.closest('button[data-op]')) return;
    busy = (async () => {
      try {
        await (await mcOpen()).buttons.row(e);
      } catch (err) {
        await fail(err);
      }
    })();
  });
  $('i-nlook').addEventListener('input', () => {
    G.npay = null;
    if (G.on) gnDraw();
  });
  $('g-pdmax').addEventListener('click', () => {
    if ($('g-pdmax').dataset.v) $('i-pamount').value = $('g-pdmax').dataset.v;
  });
  $('i-passet').addEventListener('change', () => {
    gpStale();
    gpDeposit();
    if (G.ptab === 'swap') gpPair(false);
    gpQuoteReset();
    if (G.on) gpDraw();
  });
  // The swap tab: the pair's arrow flips it; a new amount or pair drops the last quote; the max
  // stays under the desk's per-swap limit once its price is known; the desk is asked again while
  // the guided page is in sight.
  $('i-pswapto').addEventListener('change', () => {
    gpStale();
    gpQuoteReset();
    if (G.on) gpDraw();
  });
  $('i-pamount').addEventListener('input', () => {
    G.pnote = '';
    gpStale();
    gpQuoteReset();
    gpGoState();
  });
  $('i-pto').addEventListener('input', gpStale);
  // The fix beside a greyed "max now" reason: the merge (the advanced view's own button), or the max in the amount.
  $('g-pfix').addEventListener('click', () => {
    const b = $('g-pfix');
    if (b.dataset.fix === 'merge') {
      $('b-pmerge').click();
      return;
    }
    $('i-pamount').value = b.dataset.v;
    $('i-pamount').dispatchEvent(new Event('input', { bubbles: true }));
  });
  $('g-pflip').addEventListener('click', () => {
    const [a, b] = [$('i-passet').value, $('i-pswapto').value];
    $('i-pswapto').value = a;
    $('i-passet').value = b;
    $('i-passet').dispatchEvent(new Event('change'));
  });
  setInterval(() => {
    if ((G.on || (pools && !$('v-pools').hidden)) && !document.hidden && !G.pbusy) gpDesk();
  }, 5000);
  const gpWatch = new MutationObserver(() => {
    if (G.on) gpLine();
  });
  gpWatch.observe($('pool-out'), { childList: true, characterData: true, subtree: true });
  gpWatch.observe($('pool-trip'), { attributes: true, childList: true, characterData: true, subtree: true });
  // The arrow between the legs flips the direction, as the out and back buttons do.
  $('g-flip').addEventListener('click', () => $(G.dir === 'out' ? 'g-dir-back' : 'g-dir-out').click());
  for (const id of ['i-exit', 'i-entry']) {
    $(id).addEventListener('input', () => {
      if (!G.on) return;
      drawCard();
      cardRefresh();
    });
  }
  $('b-mode').addEventListener('click', () => {
    location.hash = G.on ? 'advanced' : 'guided';
  });
  $('i-find').addEventListener('input', renderExplorer);
  $('ex-look').addEventListener('submit', (e) => {
    e.preventDefault();
    busy = look($('i-look').value, true).catch(fail);
  });
  $('b-tour-skip').addEventListener('click', () => {
    $('tour').open = false;
    $('b-make').focus();
  });
  $('b-theme').addEventListener('click', () => {
    document.documentElement.dataset.theme = themeLabel() ? 'light' : 'dark';
    themeLabel();
  });
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', themeLabel);
  themeLabel();
  window.addEventListener('beforeunload', (e) => {
    if (S.words) e.preventDefault(); // the words are in memory only
  });
  window.addEventListener('hashchange', route);
  // A hidden tab: the strips and the waiting portal pause (their clocks skip their ticks too).
  document.addEventListener('visibilitychange', () => document.documentElement.classList.toggle('away', document.hidden));
  badgeInit();
  // "What these words hold": redrawn from what the tab already holds every 2 s (no reads), and
  // the chain's part read again every minute while the tab is in sight (not under a gate, whose
  // own clicks read it).
  unlock();
  setInterval(holdsDraw, 2000);
  if (!q.get('auto')) {
    setInterval(() => {
      if (!document.hidden && S.words && S.signer && !G.busy) refreshMine().catch(() => {});
      // An open p00l wallet reads the p00l's new logs too, so a payment to this tab (to its name,
      // its short address or its 0x for p00ls) shows within a minute without a press; one read at
      // a time (pools.js sync), none while a p00l action runs.
      if (!document.hidden && pools && !G.pbusy && !G.busy) pools.sync().catch(() => {});
    }, 60000);
  }
  $('boot').hidden = true;
  route();
  const mode = q.get('auto');
  if (!mode) return;
  try {
    if (mode === 'entry') await autoEntry();
    else if (mode === 'pool') await autoPool();
    else if (mode === 'gift') await autoGift();
    else if (mode === 'swap') await autoSwap();
    else if (mode === 'speedrun') await autoSpeedrun();
    else if (mode === 'guided') await autoGuided();
    else if (mode === 'bench') await autoBench();
    else if (mode === 'zcscan') await autoZcScan();
    else if (mode.startsWith('zc')) await autoZc(mode);
    else await auto(mode);
    const bad = results.filter((r) => r.ok === false).length;
    say('run', `${results.length - bad} of ${results.length} checks pass`, 'out');
    await report({ done: true, signer: S.signer && S.signer.kind, pass: results.length - bad, of: results.length });
  } catch (e) {
    await fail(e);
  }
}

main().catch((e) => {
  $('boot').hidden = true;
  say('fatal', `The app did not start: ${e.message}`);
  const where = String((e && e.stack) || '').split('\n').slice(0, 6).map((l) => l.replace(/^.*\/(app|pkg|zweb|pool)\//, '$1/')).join(' | ');
  report({ error: String(e.message || e), where: `start: ${where}` });
});
