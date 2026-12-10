// The p00ls wallet in a worker (roadmap C2, PQ13; crates/p00r-pool-wasm). Stage: local testing.
//
// Loaded only when the visitor opens the pools view, so the bridge page never fetches the
// prover. Checks the pool module's .wasm against the SHA-256 pinned at build time, then holds
// one or more pool wallets (the visitor's, from the seed; in the gate also a second test
// wallet to send to) in this worker's memory. The page sends the pool's logs it read through
// /rpc; the worker trial-decrypts them, keeps the leaves, and builds and proves a transfer or a
// withdrawal against the pool's latest root. The proof is a hash-based STARK (PQ9's p00r-stark):
// no proving key, no trusted setup, about 100 KB, with random blinding rows drawn here (the
// module's getrandom reads this worker's crypto.getRandomValues), so two proofs of one statement
// differ. The seed and every random byte are wiped; nothing is stored.
//
// Messages in: {id, cmd: 'open', name, seed, chainId, pool, birthday} |
//   {id, cmd: 'ingest', name, logs} | {id, cmd: 'state', name} |
//   {id, cmd: 'depositNote', name, asset, amount, to} | {id, cmd: 'commitment', asset, amount, p, leaf} |
//   {id, cmd: 'transact', name, request} | {id, cmd: 'blindCheck', name, request}
//   | the short p00l address (version 5) and the key registry: {id, cmd: 'parseAddress', text} |
//   {id, cmd: 'resolveShort', short, ek} | {id, cmd: 'resolveKeyLog', addrHash, data} |
//   {id, cmd: 'myShort', name}
//   | the multichain card (mc.js): {id, cmd: 'mcDepositNote', name, asset, amount, rseed} |
//   {id, cmd: 'mcExit', name, request} | {id, cmd: 'mcIngestRoute', name, logs, srcChainId, srcOutbox} |
//   {id, cmd: 'mcClaim', name, request} | {id, cmd: 'mcAssetId', chainId, pool, token} | {id, cmd: 'close', name}
// Out: {id, ok: true, ...result} or {id, ok: false, error}.
import init, { PoolSession, setupInfo, depositCommitment } from './pkg/pool/p00r_pool_wasm.js';
// The short address's functions, read from the module's namespace: a pool module built before
// version 5 lacks them, and the worker then says so instead of failing to load.
import * as poolModule from './pkg/pool/p00r_pool_wasm.js';
import { PINS } from './pins.js';

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const wallets = new Map();
let ready = null;

async function load() {
  const path = 'pkg/pool/p00r_pool_wasm_bg.wasm';
  const t0 = performance.now();
  const bytes = await (await fetch(path)).arrayBuffer();
  const got = hex(await crypto.subtle.digest('SHA-256', bytes));
  if (got !== PINS[path]) throw new Error(`${path}: SHA-256 ${got} is not the pinned ${PINS[path]}; not loaded`);
  await init({ module_or_path: bytes });
  return { sha256: got, bytes: bytes.byteLength, loadMs: Math.round(performance.now() - t0), setup: JSON.parse(setupInfo()) };
}

/** One of the short address's functions, or a clear refusal when this build's module lacks it. */
function v5(name) {
  const f = poolModule[name];
  if (typeof f !== 'function') throw new Error(`this build's pool module has no ${name} (short p00l addresses, version 5)`);
  return f;
}

/** A multichain function of the module, or a clear refusal when this build's module lacks it. */
function v5mc(name) {
  const f = poolModule[name];
  if (typeof f !== 'function') throw new Error(`this build's pool module has no ${name} (multichain p00ls)`);
  return f;
}

function wallet(name) {
  const w = wallets.get(name);
  if (!w) throw new Error(`no pool wallet "${name}" in this worker`);
  return w;
}

function prove(name, request, entropy) {
  const t0 = performance.now();
  const out = JSON.parse(wallet(name).transact(JSON.stringify(request), entropy));
  out.totalMs = Math.round(performance.now() - t0);
  return out;
}

async function handle(m) {
  ready ||= load();
  const info = await ready;
  switch (m.cmd) {
    case 'open': {
      try {
        const w = new PoolSession(m.seed, 0, m.chainId, m.pool, m.birthday || 0);
        wallets.set(m.name, w);
        return { address: w.address(), ...info };
      } finally {
        m.seed.fill(0);
      }
    }
    case 'ingest': {
      const w = wallet(m.name);
      const events = w.ingest(JSON.stringify(m.logs));
      return { events, state: JSON.parse(w.state()) };
    }
    case 'state':
      return { state: JSON.parse(wallet(m.name).state()) };
    case 'depositNote': {
      const rseed = crypto.getRandomValues(new Uint8Array(32));
      return JSON.parse(wallet(m.name).depositNote(m.asset, String(m.amount), rseed, m.to || ''));
    }
    case 'commitment':
      return { cm: depositCommitment(m.asset, String(m.amount), m.p, m.leaf) };
    case 'transact':
      return prove(m.name, m.request, crypto.getRandomValues(new Uint8Array(96)));
    case 'blindCheck': {
      // The same request with the same notes' randomness, proven twice: one statement (the same
      // nullifiers, commitments, ciphertexts and extHash), so only the blinding rows differ.
      // Nothing is sent; the outputs are discarded.
      const e = crypto.getRandomValues(new Uint8Array(96));
      const a = prove(m.name, m.request, e.slice());
      const b = prove(m.name, m.request, e.slice());
      e.fill(0);
      const pa = a.calldata;
      const pb = b.calldata;
      let differ = 0;
      for (let i = 2; i < pa.length; i += 2) if (pa.slice(i, i + 2) !== pb.slice(i, i + 2)) differ++;
      // The statement leaves out the proof's length: in calldata format v2 (one Merkle
      // multi-proof per tree) it follows the query indices the transcript draws.
      const statement = (r) => JSON.stringify({ ...r.args, proofBytes: undefined });
      return { sameStatement: statement(a) === statement(b) && a.extHash === b.extHash, proofsDiffer: a.proofSha !== b.proofSha,
        bytesDiffer: differ, bytes: (pa.length - 2) / 2, proveMs: [a.proveMs, b.proveMs] };
    }
    // The short p00l address (version 5): the module parses an address or a payment link, and
    // checks a key against the address's hash; a key that does not match is refused there, and
    // nothing here falls back to X25519 alone.
    case 'parseAddress':
      return { parsed: JSON.parse(v5('parseP00lAddress')(m.text)) };
    case 'resolveShort':
      return { full: v5('resolveShort')(m.short, m.ek) };
    case 'resolveKeyLog':
      return JSON.parse(v5('resolveKeyLog')(m.addrHash, m.data));
    case 'myShort': {
      const w = wallet(m.name);
      if (typeof w.shortAddress !== 'function') throw new Error('this build\'s pool module has no short address (version 5)');
      return { short: w.shortAddress(), link: w.paymentLink(), fields: JSON.parse(w.registryFields()) };
    }
    // The multichain card (mc.js; DESIGN-multichain-visitor-p00ls-v0.1.md): a journey's one-time p00l key is a
    // wallet opened with 'open' (its 64-byte seed derived in the page) on a multichain p00l (PrivatePoolV2X).
    case 'mcDepositNote': {
      // The rseed from the journey's seed (as the CLI's), so a resent deposit makes the same note; wiped here.
      try {
        return JSON.parse(wallet(m.name).depositNote(m.asset, String(m.amount), m.rseed, ''));
      } finally {
        m.rseed.fill(0);
      }
    }
    case 'mcExit': {
      const w = wallet(m.name);
      if (typeof w.exit !== 'function') throw new Error('this build\'s pool module has no multichain exit');
      const t0 = performance.now();
      const out = JSON.parse(w.exit(JSON.stringify(m.request), crypto.getRandomValues(new Uint8Array(128))));
      out.totalMs = Math.round(performance.now() - t0);
      return { out };
    }
    case 'mcIngestRoute':
      return { route: JSON.parse(wallet(m.name).ingestRoute(JSON.stringify(m.logs), m.srcChainId, m.srcOutbox)) };
    case 'mcClaim': {
      const t0 = performance.now();
      const out = JSON.parse(wallet(m.name).claim(JSON.stringify(m.request), crypto.getRandomValues(new Uint8Array(96))));
      out.totalMs = Math.round(performance.now() - t0);
      return { out };
    }
    case 'mcAssetId':
      return { id: v5mc('mcAssetId')(m.chainId, m.pool, m.token) };
    case 'close': {
      const w = wallets.get(m.name);
      if (w) {
        wallets.delete(m.name);
        w.free();
      }
      return {};
    }
    default:
      throw new Error(`unknown command ${m.cmd}`);
  }
}

onmessage = async (e) => {
  const m = e.data;
  try {
    postMessage({ id: m.id, ok: true, ...(await handle(m)) });
  } catch (err) {
    if (m.seed) m.seed.fill(0);
    if (m.rseed) m.rseed.fill(0);
    postMessage({ id: m.id, ok: false, error: String(err && err.message ? err.message : err) });
  }
};
