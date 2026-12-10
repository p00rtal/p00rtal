// The web app's layout at phone and desktop sizes, in headless Chromium, offline. Stage: local
// testing; no network, no chain, no key leaves the tab (the page makes its words as a visitor's).
//
//   node web/app/test-layout.mjs [--shots DIR] [--only NAME] [--sizes 360x740,390x844,1280x800] [--audit]
//   node web/app/test-layout.mjs --serve      the build and the stand-in only, kept up (prints the address)
//
// Builds the app (web/app/build.py) with the SDK and p00l packages named by SDK_PKG and POOL_PKG
// (default: the rehearsal's infra/rehearsal/state/sdk-pkg/web and ../ops/webnew-p2/pool-p2/web,
// read only), writes a test config.json (made-up addresses on chain 84532, the p00ls with the swap
// desk, names), and serves the tree on 127.0.0.1 with a stand-in for the chain: /rpc answers the
// page's reads with zeros and no logs, /swapdesk/v1/swap/desk describes a desk, POST /swapdesk/v1/swap
// quotes (deskQuote: fixed test prices; a 0.3 tzZEC quote holds 3 s, for the expiry cases), everything
// else is 404. Chromium (CHROMIUM, else `chromium`) runs headless with every host but 127.0.0.1 mapped to
// nowhere, driven over the DevTools protocol (Node's own WebSocket; no npm package).
//
// Each case opens a fresh tab at a size, walks the page to a state as a visitor would (connect,
// make the 24 words, type two back, open the p00l wallet, pick a tab, open the multichain card) and measures it:
//   - hscroll:  the page wider than the window (a sideways scroll)
//   - overflow: an element past the window's right edge (not inside a scroller or a clip)
//   - tap:      a button, link, field or summary under 44 x 44 CSS px (links inside a sentence
//               are WCAG 2.5.8's inline exception and are not counted)
//   - text:     visible text under 14 CSS px
//   - offscreen: a fixed or sticky element outside the window
// It fails (exit 1) on hscroll, overflow, tap and text; --audit prints everything and exits 0.
// With --shots DIR, each case writes DIR/<case>-<w>x<h>.png (the first screen) and -full.png.
import { spawn, execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, existsSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '../..');
const arg = (k, d) => {
  const i = process.argv.indexOf(k);
  return i > 0 ? process.argv[i + 1] : d;
};
const AUDIT = process.argv.includes('--audit');
const SHOTS = arg('--shots');
const ONLY = arg('--only');
const SIZES = arg('--sizes', '360x740,390x844,1280x800').split(',').map((s) => s.split('x').map(Number));
const SDK = process.env.SDK_PKG || path.join(ROOT, '../../../infra/rehearsal/state/sdk-pkg/web');
const POOL = process.env.POOL_PKG || path.join(ROOT, '../../../../ops/webnew-p2/pool-p2/web');
const pick = (...c) => c.find((p) => existsSync(path.join(p, 'p00r_sdk_wasm.js')) || existsSync(path.join(p, 'p00r_pool_wasm.js')));
// The worktree sits under .claude/worktrees/<name>/; the main checkout is three levels up.
const sdkPkg = pick(SDK, path.join(ROOT, 'infra/rehearsal/state/sdk-pkg/web'), path.resolve(ROOT, '../../..', 'infra/rehearsal/state/sdk-pkg/web'));
const poolPkg = pick(POOL, path.resolve(ROOT, '../ops/webnew-p2/pool-p2/web'), path.resolve(ROOT, '../../../../ops/webnew-p2/pool-p2/web'));
if (!sdkPkg) throw new Error('no SDK web package: set SDK_PKG to a crates/p00r-sdk-wasm/build.sh OUT/web');
if (!poolPkg) throw new Error('no p00l web package: set POOL_PKG to a crates/p00r-pool-wasm/build.sh OUT/web');

// ---- the build and its config
const TMP = mkdtempSync(path.join(tmpdir(), 'p00r-layout-'));
const SITE = path.join(TMP, 'site');
execFileSync('python3', ['-I', path.join(HERE, 'build.py'), '--out', SITE, '--sdk', sdkPkg, '--pool', poolPkg], { stdio: ['ignore', 'ignore', 'inherit'] });
const A = (n) => '0x' + String(n).repeat(40).slice(0, 40);
const asset = (id, symbol, decimals, tryAmt) => ({ id, name: `test ${symbol} (no value)`, symbol, decimals, token: A(id + 4), try: tryAmt });
const CFG = {
  chainId: 84532, network: 'the Base test network', stage: 'private testnet', transport: 'http',
  escrow: A(1), zzec: A(5), lightClient: A(2), fromBlock: 1000, tokenName: 'Test zZEC (unbacked testnet)',
  house: { executor: A(3), 'h3-lp': A(4) },
  pool: {
    address: A('a'), depositRelay: A('b'), verifier: A('c'), relayer: A('d'), fromBlock: 1000, logChunk: 5000, roots: 'eager', proofs: 'stark',
    transport: 'http', feeAsset: 1, split: true, params: 'p2', swap: {},
    relay: { pricePerEth: { tzZEC: '190574000', pUSD: '1429010000', pBTC: '3049100', pETH: '1000000000000000000' }, marginBps: 2000, tipWei: '2000000', headroomBps: 2500, gas: { deposit: 1050000, transfer: 15200000, withdrawal: 15250000 } },
    assets: [asset(1, 'tzZEC', 8, '100000000'), asset(2, 'pUSD', 6, '100000000'), asset(3, 'pBTC', 8, '1000000'), asset(4, 'pETH', 18, '500000000000000000')],
  },
  logChunk: 5000, keyRegistry: A('e'), names: { registry: A('f'), endings: ['p00r', 'poor', 'pobre', 'pauvre'], fromBlock: 1000 },
  // Every feature pressable (soon.js): the layout cases walk the multichain card, the chains view and the
  // names rows; the grey `soon` state itself is checked by test-soon.mjs.
  soon: [],
};
// The multichain card's chains: a local cli-local-p2 run's addresses (test-mc-local.json; anvil fixtures), as
// render.py's mc_block lays them out, scanned from just under the stand-in's head.
const MCL = JSON.parse(readFileSync(path.join(HERE, 'test-mc-local.json'), 'utf8')).chains;
const mcChain = (id, name) => ({ ...MCL[id], name, rpc: `/rpc/${id}`, logChunk: 200, fromBlock: 0x200000 - 100 });
CFG.mc = { proofs: 'p2', hub: mcChain(31337, 'local hub'), spokes: [mcChain(31338, 'local OP-like chain'), mcChain(3133731, 'local Arbitrum-like chain')] };
writeFileSync(path.join(SITE, 'app', 'config.json'), JSON.stringify(CFG));

// ---- the stand-in server

// The names registry, stateful when the SDK's node package sits beside the web one (it hashes the
// labels): a name intent POSTed to /intent/v1/intent (plain JSON; this config publishes no seal
// key) is checked as the executor and the registry would (the signer, the record's next nonce and
// generation) and applied at once ("mined"), so a claim, an update, a transfer and a release show in
// the names card as on the chain. alice and b x 63 are held by someone else from the start (the pay
// cases); every other label is free. Without the node package every name is held and nothing is
// applied (the old stand-in).
const NSDK = (() => {
  try {
    return createRequire(import.meta.url)(path.join(sdkPkg, '..', 'node', 'p00r_sdk_wasm.js'));
  } catch {
    return null;
  }
})();
const NAMES = new Map(); // labelhash -> {label, owner, expires, nonce, hash, evm, gen, z, r, block}
const MINED = new Set(); // the stand-in's transaction hashes, for eth_getTransactionReceipt
const INTENTS = new Map(); // id -> status
const Z40 = '0x' + '0'.repeat(40);
const selOf = (sig) => NSDK.keccak256('0x' + Buffer.from(sig).toString('hex'));
const NS = NSDK && Object.fromEntries(['recordOf(bytes32)', 'ownerOf(bytes32)', 'available(bytes32)', 'reserved(bytes32)', 'keyRegistry()', 'publishedAt(bytes32)'].map((x) => [x.split('(')[0], selOf(x).slice(0, 10)]));
const NT = NSDK && { RecordSet: selOf('RecordSet(bytes32,uint32,bytes32,address,bytes,bytes)'), Claimed: selOf('Claimed(bytes32,string,address,uint64,bool)'), Transferred: selOf('Transferred(bytes32,address,uint32)'), Renewed: selOf('Renewed(bytes32,uint64,uint32)') };
let nblock = 0x1f0000;
// set: the nonce its RecordSet carries; moves: its Transferred logs ({nonce, block}).
if (NSDK) for (const l of ['alice', 'b'.repeat(63)]) NAMES.set(NSDK.namesLabelhash(l), { label: l, owner: '0x' + 'aa'.repeat(20), expires: 4102444800, nonce: 1, set: 1, moves: [], hash: '0x' + '77'.repeat(32), evm: Z40, gen: 1, z: '0x', r: '0x', block: 1234 });
// dave: the live finding of 2026-12-09, transferred by the old path (no clear) to 0xcc..: its
// record still holds its previous owner's p00l address, set before the transfer, so it pays nothing.
if (NSDK) NAMES.set(NSDK.namesLabelhash('dave'), { label: 'dave', owner: '0x' + 'cc'.repeat(20), expires: 4102444800, nonce: 2, set: 1, moves: [{ nonce: 2, block: 1300 }], hash: '0x' + '77'.repeat(32), evm: Z40, gen: 1, z: '0x', r: '0x', block: 1234 });
const extOf = (z, r) => (z === '0x' && r === '0x' ? '0x' + '0'.repeat(64) : NSDK.keccak256(NSDK.keccak256(z) + NSDK.keccak256(r).slice(2)));
const abiBytes = (h) => {
  const b = h.slice(2);
  return word(b.length / 2) + b.padEnd(Math.ceil(b.length / 64) * 64, '0');
};
function namesCall(d) {
  const sel = d.slice(0, 10);
  const lh = '0x' + d.slice(10, 74).toLowerCase();
  const r = NAMES.get(lh);
  const live = r && r.owner !== Z40 && r.expires > Date.now() / 1000;
  if (sel === NS.recordOf) return r ? '0x' + word(r.owner) + word(r.expires) + word(r.nonce) + r.hash.slice(2) + word(r.evm) + word(r.block) + word(r.gen) + extOf(r.z, r.r).slice(2) : '0x' + word(0).repeat(8);
  if (sel === NS.ownerOf) return '0x' + word(live ? r.owner : 0);
  if (sel === NS.available) return '0x' + word(live ? 0 : 1);
  if (sel === NS.reserved) return '0x' + word(0);
  if (sel === NS.keyRegistry) return '0x' + word(CFG.keyRegistry);
  return null;
}
function namesLogs(f) {
  const t = f.topics || [];
  const out = [];
  for (const [lh, r] of NAMES) {
    if (t[0] === NT.RecordSet && t[1] && t[1].toLowerCase() === lh) {
      out.push({ address: CFG.names.registry, topics: [NT.RecordSet, lh], blockNumber: '0x' + r.block.toString(16),
        data: '0x' + word(r.set ?? r.nonce) + r.hash.slice(2) + word(r.evm) + word(160) + word(160 + 32 + Math.ceil((r.z.length - 2) / 64) * 32) + abiBytes(r.z) + abiBytes(r.r) });
    }
    if (t[0] === NT.Transferred && t[1] && t[1].toLowerCase() === lh) {
      const lo = f.fromBlock === undefined ? 0 : Number(f.fromBlock);
      const hi = f.toBlock === undefined || f.toBlock === 'latest' ? Infinity : Number(f.toBlock);
      for (const m of r.moves || []) {
        if (m.block >= lo && m.block <= hi) out.push({ address: CFG.names.registry, topics: [NT.Transferred, lh, '0x' + word(r.owner)], blockNumber: '0x' + m.block.toString(16), data: '0x' + word(m.nonce) });
      }
    }
    // Renewed: the evidence names.js checkVoid needs for an intent after a set (audit-fable F-NAMES-02).
    if (t[0] === NT.Renewed && t[1] && t[1].toLowerCase() === lh) {
      const lo = f.fromBlock === undefined ? 0 : Number(f.fromBlock);
      const hi = f.toBlock === undefined || f.toBlock === 'latest' ? Infinity : Number(f.toBlock);
      for (const m of r.renewed || []) {
        if (m.block >= lo && m.block <= hi) out.push({ address: CFG.names.registry, topics: [NT.Renewed, lh], blockNumber: '0x' + m.block.toString(16), data: '0x' + word(r.expires) + word(m.nonce) });
      }
    }
    if (t[0] === NT.Claimed && t[2] && r.owner !== Z40 && t[2].toLowerCase() === '0x' + word(r.owner)) {
      out.push({ address: CFG.names.registry, topics: [NT.Claimed, lh, t[2]], blockNumber: '0x' + r.block.toString(16), data: '0x' + word(96) + word(r.expires) + word(0) + abiBytes('0x' + Buffer.from(r.label).toString('hex')) });
    }
  }
  return out;
}
/** A name intent as the executor and the registry take it: the refusal code, or null (applied). */
function nameIntent(it) {
  const m = it.message || {};
  const lh = NSDK.namesLabelhash(m.label);
  const r = NAMES.get(lh) || { label: m.label, owner: Z40, expires: 0, nonce: 0, hash: '0x' + '0'.repeat(64), evm: Z40, gen: 0, z: '0x', r: '0x', block: 0 };
  const primary = { claim: 'Claim', update: 'Update', renew: 'Renew', transfer: 'Transfer', release: 'Release' }[it.op];
  if (!primary) return 'bad_message';
  let who;
  try {
    who = NSDK.recover(NSDK.typedDataDigest(primary, { domain: { chainId: CFG.chainId, verifyingContract: CFG.names.registry }, message: m }), it.sig).toLowerCase();
  } catch {
    return 'bad_signature';
  }
  // A transfer that clears (2026-12-09): the owner's empty Update one nonce below, sent first.
  const step = it.clearSig ? 2 : 1;
  if (it.clearSig) {
    if (it.op !== 'transfer') return 'bad_message';
    const clear = { label: m.label, p00lAddrHash: '0x' + '0'.repeat(64), zcashShielded: '0x', resolverRef: '0x', evmOptIn: NSDK.checksumAddress(Z40), generation: m.generation, nonce: String(Number(m.nonce) - 1), deadline: m.deadline };
    try {
      if (NSDK.recover(NSDK.typedDataDigest('Update', { domain: { chainId: CFG.chainId, verifyingContract: CFG.names.registry }, message: clear }), it.clearSig).toLowerCase() !== r.owner) return 'bad_signature';
    } catch {
      return 'bad_signature';
    }
  }
  if (Number(m.nonce) - step + 1 <= r.nonce) return 'nonce_used';
  if (Number(m.nonce) !== r.nonce + step) return 'nonce_gap';
  const live = r.owner !== Z40 && r.expires > Date.now() / 1000;
  const next = { ...r, nonce: r.nonce + step, block: ++nblock };
  if (it.op === 'claim') {
    if (who !== String(m.owner).toLowerCase()) return 'bad_signature';
    if (live) return 'taken';
    if (!it.code) return 'no_code';
    Object.assign(next, { owner: who, set: next.nonce, expires: Math.floor(Date.now() / 1000) + 365 * 86400, gen: r.gen + 1, hash: m.p00lAddrHash.toLowerCase(), evm: m.evmOptIn.toLowerCase(), z: m.zcashShielded.toLowerCase(), r: m.resolverRef.toLowerCase() });
  } else {
    if (!live) return 'not_active';
    if (who !== r.owner) return 'not_owner';
    if (Number(m.generation) !== r.gen) return 'wrong_generation';
    if (it.op === 'update') Object.assign(next, { set: next.nonce, hash: m.p00lAddrHash.toLowerCase(), evm: m.evmOptIn.toLowerCase(), z: m.zcashShielded.toLowerCase(), r: m.resolverRef.toLowerCase() });
    if (it.op === 'transfer') {
      Object.assign(next, { owner: m.newOwner.toLowerCase(), moves: [...(r.moves || []), { nonce: next.nonce, block: next.block }] });
      if (it.clearSig) Object.assign(next, { set: next.nonce - 1, hash: '0x' + '0'.repeat(64), evm: Z40, z: '0x', r: '0x' });
    }
    if (it.op === 'renew') Object.assign(next, { expires: r.expires + 365 * 86400, renewed: [...(r.renewed || []), { nonce: next.nonce, block: next.block }] });
    if (it.op === 'release') Object.assign(next, { owner: Z40, expires: 0 });
  }
  NAMES.set(lh, next);
  return null;
}
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.json': 'application/json' };
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const HEAD = 0x200000;
// The multichain card's reads on /rpc/<id> (selectors from the SDK's mcCalldata): the route's terms, so the
// card opens and lists its amounts; everything else there is zeros.
const MC_SEL = { decimals: '0x313ce567', denominations: '0xf3ce61ad', assetIds: '0xd6acaa4e', routeOf: '0xe8fc4d58', exitsOpen: '0x610452fc', balanceOf: '0x70a08231' };
function mcRead(id, to, d) {
  const s = d.slice(0, 10);
  const sp = MCL[id];
  const other = MCL[id === 31338 ? 3133731 : 31338];
  const a = (x) => word(BigInt(x));
  if (s === MC_SEL.decimals) return '0x' + word(6);
  if (s === MC_SEL.denominations) return '0x' + word(10000000) + word(100000000) + word(1000000000);
  if (s === MC_SEL.assetIds) return '0x' + word(1) + word(2) + word(3) + word(0);
  if (s === MC_SEL.exitsOpen) return '0x' + word(1);
  if (s === MC_SEL.balanceOf) return '0x' + word(1000000000);
  if (s === MC_SEL.routeOf && sp && String(to).toLowerCase() === sp.P00lOutbox.toLowerCase()) {
    return '0x' + word(other.chainId) + a(other.PrivatePoolV2X) + a(other.P00lInbox) + word(11) + a(sp.P00lOutbox) + word(200000) + word(4) + word(5) + word(6) + word(0);
  }
  return '0x' + word(0).repeat(12);
}
function rpc(m, params, chain) {
  if (chain && m === 'eth_call') return mcRead(chain, params[0].to, String(params[0].data));
  if (chain && m === 'eth_getBalance') return '0x2386f26fc10000';
  switch (m) {
    case 'eth_chainId': return '0x14a34';
    case 'eth_blockNumber': return '0x' + HEAD.toString(16);
    case 'eth_getBlockByNumber': return { number: '0x' + HEAD.toString(16), timestamp: '0x' + Math.floor(Date.now() / 1000).toString(16), hash: '0x' + word(7), baseFeePerGas: '0x3b9aca00' };
    case 'eth_getLogs': return NSDK ? namesLogs(params[0] || {}) : [];
    case 'eth_getBalance': return '0x0';
    case 'eth_getTransactionReceipt': return MINED.has(String(params[0])) ? { transactionHash: params[0], status: '0x1', blockNumber: '0x' + HEAD.toString(16), logs: [] } : null;
    case 'eth_call': {
      // Every name is held (ownerOf) and points at a p00l address (recordOf, eight words), so
      // the names card's lookup offers "send to NAME"; every other read here is one zero word.
      const d = String(params[0].data);
      if (NSDK && String(params[0].to).toLowerCase() === CFG.names.registry.toLowerCase()) {
        const v = namesCall(d);
        if (v) return v;
      }
      // The key registry: every p00l key is published (a claim and an update point at one).
      if (NSDK && String(params[0].to).toLowerCase() === CFG.keyRegistry.toLowerCase() && d.startsWith(NS.publishedAt)) return '0x' + word(1000);
      if (d.startsWith('0xd1c60a3a')) return '0x' + word('0x' + 'aa'.repeat(20)) + word(4102444800) + word(1) + '77'.repeat(32) + word(0) + word(1234) + word(1) + word(0);
      if (d.startsWith('0x7dd56411')) return '0x' + word('0x' + 'aa'.repeat(20));
      return '0x' + word(0);
    }
    default: return undefined;
  }
}
const DESK = { v: 1, spreadBps: 50, quoteSecs: 30, limits: { swapUsd: ['1', '1000'], dayUsd: '2000', swapsDay: 10 },
  assets: [{ symbol: 'tzZEC', spreadBps: 100, source: 'feed 0x1111111111111111111111111111111111111111' }, { symbol: 'pUSD', spreadBps: 50, source: 'fixed 1 USD' },
    { symbol: 'pBTC', spreadBps: 50, source: 'feed 0x2222222222222222222222222222222222222222' }, { symbol: 'pETH', spreadBps: 50, source: 'feed 0x3333333333333333333333333333333333333333' }] };
// The desk's quote as swapdesk.rs quote_json writes it, at fixed test prices; the expiry is chain time
// (the stand-in's block time is the clock here). A quote of 0.3 tzZEC holds 3 s, every other DESK.quoteSecs.
const USD = { tzZEC: 45.5, pUSD: 1, pBTC: 97000, pETH: 3100 };
let quotes = 0;
function deskQuote(b) {
  const by = Object.fromEntries(CFG.pool.assets.map((a) => [a.symbol, a]));
  const [a, o] = [by[b.from], by[b.to]];
  if (b.op !== 'quote') return { ok: false, error: 'unknown_quote', detail: 'this stand-in only quotes' };
  if (!a || !o || a === o) return { ok: false, error: 'bad_pair', detail: '' };
  const dec = (x) => DESK.assets.find((d) => d.symbol === x.symbol);
  const spreadBps = Math.max(dec(a).spreadBps, dec(o).spreadBps);
  const inF = Number(BigInt(b.amountIn)) / 10 ** a.decimals;
  const usd = inF * USD[a.symbol];
  const outF = (usd * (1 - spreadBps / 1e4)) / USD[o.symbol];
  const d = Math.min(o.decimals, 8);
  const amountOut = BigInt(Math.floor(outF * 10 ** d)) * 10n ** BigInt(o.decimals - d);
  const secs = a.symbol === 'tzZEC' && b.amountIn === '30000000' ? 3 : DESK.quoteSecs;
  const leg = (x) => ({ asset: x.symbol, usd: String(USD[x.symbol]), source: dec(x).source, ageSecs: x.symbol === 'pUSD' ? null : 812, check: null });
  return { ok: true, quote: { id: (++quotes).toString(16).padStart(24, '0'), from: a.symbol, to: o.symbol, amountIn: b.amountIn, amountOut: String(amountOut),
    in: String(inF), out: outF.toFixed(d).replace(/\.?0+$/, ''), usd: usd.toFixed(2), spreadBps, expires: Math.floor(Date.now() / 1000) + secs, house: 'p00rpool1house',
    prices: [leg(a), leg(o)], attribution: null, demo: 'a demo swap of test assets with no value, on a test network' } };
}
const server = createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const send = (code, body, type = 'application/json') => {
    res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store' });
    res.end(body);
  };
  const mcPath = /^\/rpc\/(\d+)$/.exec(u.pathname);
  if ((u.pathname === '/rpc' || (mcPath && MCL[mcPath[1]])) && req.method === 'POST') {
    let b = '';
    req.on('data', (c) => (b += c));
    req.on('end', () => {
      const j = JSON.parse(b);
      const r = rpc(j.method, j.params, mcPath ? Number(mcPath[1]) : null);
      // The test zZEC token's balanceOf answers after 1.5 s (guided-saved-balance sees the read in flight).
      const slow = !mcPath && j.method === 'eth_call' && String(j.params[0].to).toLowerCase() === CFG.zzec && String(j.params[0].data).startsWith('0x70a08231');
      setTimeout(() => send(200, JSON.stringify(r === undefined ? { jsonrpc: '2.0', id: j.id, error: { code: -32601, message: `${j.method} is not in this stand-in` } } : { jsonrpc: '2.0', id: j.id, result: r })), slow ? 1500 : 0);
    });
    return;
  }
  // The house executor, for name intents only (NSDK): applied at once, "mined".
  if (NSDK && u.pathname === '/intent/v1/intent' && req.method === 'POST') {
    let b = '';
    req.on('data', (c) => (b += c));
    req.on('end', () => {
      let it;
      try {
        it = JSON.parse(b);
      } catch {
        return send(400, JSON.stringify({ error: 'bad_json' }));
      }
      if (it.kind !== 'name') return send(400, JSON.stringify({ error: 'unsupported_kind' }));
      const why = nameIntent(it);
      if (why) return send(400, JSON.stringify({ error: why }));
      const id = `name-${INTENTS.size + 1}`;
      const tx = '0x' + word(0xabc000 + INTENTS.size);
      MINED.add(tx);
      INTENTS.set(id, { state: 'mined', tx });
      return send(202, JSON.stringify({ id }));
    });
    return;
  }
  const st = /^\/intent\/v1\/intent\/([\w-]+)$/.exec(u.pathname);
  if (NSDK && st && INTENTS.has(st[1])) return send(200, JSON.stringify(INTENTS.get(st[1])));
  if (u.pathname === '/swapdesk/v1/swap/desk') return send(200, JSON.stringify(DESK));
  if (u.pathname === '/swapdesk/v1/swap' && req.method === 'POST') {
    let b = '';
    req.on('data', (c) => (b += c));
    req.on('end', () => {
      const r = deskQuote(JSON.parse(b));
      send(r.ok ? 200 : 400, JSON.stringify(r));
    });
    return;
  }
  const f = path.join(SITE, path.normalize(decodeURIComponent(u.pathname)).replace(/^(\.\.[/\\])+/, ''));
  if (f.startsWith(SITE) && existsSync(f) && statSync(f).isFile()) return send(200, readFileSync(f), TYPES[path.extname(f)] || 'application/octet-stream');
  send(404, JSON.stringify({ error: 'not_here' }));
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const BASE = `http://127.0.0.1:${server.address().port}/app/index.html`;
// --serve: only the build and the stand-in, kept up until Ctrl-C or SIGTERM (tools/browser/drive.mjs's
// smoke test drives it); the first line out is the page's address.
if (process.argv.includes('--serve')) {
  console.log(BASE);
  const stop = () => {
    server.close();
    rmSync(TMP, { recursive: true, force: true });
    process.exit(0);
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  await new Promise(() => {});
}

// ---- Chromium over the DevTools protocol
const browser = spawn(process.env.CHROMIUM || 'chromium', ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${path.join(TMP, 'profile')}`,
  '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--hide-scrollbars', '--mute-audio', '--disable-background-networking',
  '--disable-component-update', '--disable-sync', '--disable-extensions', '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1', 'about:blank'],
{ stdio: ['ignore', 'ignore', 'pipe'] });
const wsUrl = await new Promise((resolve, reject) => {
  let err = '';
  const t = setTimeout(() => reject(new Error(`chromium did not start: ${err.slice(-400)}`)), 20000);
  browser.stderr.on('data', (d) => {
    err += d;
    const m = /DevTools listening on (ws:\/\/\S+)/.exec(err);
    if (m) {
      clearTimeout(t);
      resolve(m[1]);
    }
  });
});
const ws = new WebSocket(wsUrl);
await new Promise((r, j) => {
  ws.onopen = r;
  ws.onerror = j;
});
let nextId = 0;
const waiting = new Map();
const listeners = new Set();
ws.onmessage = (ev) => {
  const m = JSON.parse(ev.data);
  if (m.id && waiting.has(m.id)) {
    const { resolve, reject } = waiting.get(m.id);
    waiting.delete(m.id);
    if (m.error) reject(new Error(`${m.error.message} ${m.error.data || ''}`));
    else resolve(m.result);
  } else for (const l of listeners) l(m);
};
const cdp = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
  const id = ++nextId;
  waiting.set(id, { resolve, reject });
  ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function tab(w, h) {
  const { targetId } = await cdp('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await cdp('Target.attachToTarget', { targetId, flatten: true });
  const s = (m, p) => cdp(m, p, sessionId);
  const mobile = w < 600;
  await s('Page.enable');
  await s('Runtime.enable');
  // A dialog (beforeunload, the words in memory) is accepted so the tab can close.
  listeners.add((m) => {
    if (m.sessionId === sessionId && m.method === 'Page.javascriptDialogOpening') s('Page.handleJavaScriptDialog', { accept: true }).catch(() => {});
  });
  await s('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile });
  if (mobile) await s('Emulation.setTouchEmulationEnabled', { enabled: true, maxTouchPoints: 5 });
  await s('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }, { name: 'prefers-color-scheme', value: 'light' }] });
  const ev = async (expr) => {
    const r = await s('Runtime.evaluate', { expression: `(async () => { ${expr} })()`, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(`in the page: ${r.exceptionDetails.exception ? r.exceptionDetails.exception.description : r.exceptionDetails.text}`);
    return r.result.value;
  };
  return { s, ev, close: () => cdp('Target.closeTarget', { targetId }) };
}

// ---- the page-side helpers: walking to a state, and measuring it
const PAGE = String.raw`
const $ = (id) => document.getElementById(id);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (f, ms = 20000, what = 'a state') => { for (let t = 0; t < ms; t += 100) { if (f()) return; await sleep(100); } throw new Error('timed out waiting for ' + what); };
const vis = (e) => !!e && e.offsetParent !== null && !e.disabled;
const click = async (id) => { await until(() => vis($(id)), 20000, id + ' to be clickable'); $(id).click(); await sleep(250); };
const type = (id, v) => { const e = $(id); e.value = v; e.dispatchEvent(new Event('input', { bubbles: true })); e.dispatchEvent(new Event('change', { bubbles: true })); };
async function save() {
  await until(() => $('words').children.length === 24, 20000, 'the words');
  const words = [...$('words').children].map((li) => li.textContent.trim());
  await click('b-written');
  const n = (id) => Number(/\d+/.exec($(id).textContent)[0]) - 1;
  type('i-w1', words[n('l-w1')]);
  type('i-w2', words[n('l-w2')]);
  await click('b-check');
  await until(() => !$('save-done').hidden, 5000, 'the keys saved');
}
async function guidedSaved() {
  await click('g-wallet');
  await click('g-keys');
  await save();
  await sleep(400);
}
async function advSaved() {
  location.hash = 'trip';
  await sleep(200);
  await click('b-make');
  await click('b-tabkey');
  await save();
}
async function poolTab(t) {
  await guidedSaved();
  await click('g-pgo');
  await until(() => $('g-pgo').textContent !== 'open my p00l wallet' || !$('g-prun').hidden, 30000, 'the p00l wallet');
  await sleep(300);
  if (t) await click('g-pt-' + t);
  await sleep(300);
}
// The stand-in chain has no logs, so a p00l wallet holds no note; the quote-first swap cases need notes
// to quote (a swap is checked as a send first). The page's pool worker is wrapped so its replies carry
// two 1 tzZEC notes and one 50 pUSD note beside what it read: nothing is proven or sent in these cases.
function withNotes() {
  if (window.__notes) return;
  window.__notes = true;
  const fake = [['1', '100000000'], ['1', '100000000'], ['2', '50000000']].map(([asset, value], i) => ({ asset: Number(asset), value, spent: false, leaf: 1000 + i }));
  const patch = (d) => {
    if (!d || !d.state || !Array.isArray(d.state.notes)) return d;
    const st = d.state;
    return { ...d, state: { ...st, notes: [...st.notes, ...fake], balance: { ...st.balance, 1: '200000000', 2: '50000000' }, spendable: { ...st.spendable, 1: '200000000', 2: '50000000' } } };
  };
  const Real = window.Worker;
  window.Worker = class extends Real {
    set onmessage(f) { super.onmessage = (e) => f({ data: patch(e.data) }); }
    get onmessage() { return super.onmessage; }
  };
}
const CODE = 'p00r-0123456789abcdef0123456789abcdef';
/** The quote shown in a line (the guided card's or the advanced step's): the price, the spread, the sources' ages, the countdown. */
const quoteShown = (t, amt) => t.startsWith("the desk's quote: " + amt + ' tzZEC for ') && / pUSD, about [0-9.]+ USD · spread 1\.00% · /.test(t) && /tzZEC 45\.5 USD \(feed 0x1111…1111, 812 s old\)/.test(t) && / · valid 0:\d\d$/.test(t);
/** The guided swap tab with notes, the code typed and an amount; the button says "get a quote". */
async function swapReady(amt) {
  withNotes();
  await poolTab('swap');
  type('i-pcode', CODE);
  type('i-pamount', amt);
  await until(() => vis($('g-pgo')) && $('g-pgo').textContent === 'get a quote', 20000, '"get a quote" enabled (' + $('g-pgo').textContent + ': ' + $('g-pwhy').textContent + ')');
}
// The bridge back's step in a state the stand-in chain cannot reach (no orders, no fills): its
// own elements given the words the page writes there (app.js entry, entryAfterPay; resume.js).
async function backSays({ words, wait = '', out = '', zweb = '' }) {
  await guidedSaved();
  await click('g-dir-back');
  const t = $('trip-entry');
  t.hidden = false;
  t.querySelector('.trip-words').textContent = words;
  if (wait) { $('entry-wait').hidden = false; $('entry-wait').textContent = wait; $('b-entry-stop').hidden = false; }
  if (out) $('entry-out').textContent = out;
  if (zweb) $('zweb-out').textContent = zweb;
  window.__keep = true;
  t.scrollIntoView();
}
// The bridge out's strip with the LP's payment seen in the mempool, not yet in a block (app.js
// watchMempool, model §1.3): the stand-in chain has no mempool, so its words are given.
async function outSeen() {
  await guidedSaved();
  await click('g-dir-out');
  const t = $('trip-exit');
  t.hidden = false;
  t.dataset.at = '1';
  t.dataset.seen = '1';
  t.setAttribute('data-wait', '');
  t.querySelector('.trip-words').textContent = '[x] locked on Base   [x] paid on the Zcash side: seen in the mempool, confirming   [ ] received';
  t.querySelector('.trip-time').textContent = SEEN + ' · 0:04 so far';
  $('exit-zec').textContent = 'Seen: 0.01000000 shielded test ZEC to this exit\'s receivers is in our Zcash chain\'s mempool. It is not spendable yet: it counts once a block holds it and your wallet finds it there (one block, about 25 s on average).';
  window.__keep = true;
  t.scrollIntoView();
  if (!vis(t) || !/seen in the mempool, confirming/.test(t.textContent) || !/not spendable/.test(t.textContent)) throw new Error('the strip does not say "seen, confirming" and "not spendable": ' + vis(t) + ' ' + t.className + ' ' + (t.closest('[hidden]') && t.closest('[hidden]').id) + ' ' + t.textContent);
}
const SEEN = 'seen in our chain\'s mempool, not yet in a block: not spendable until it is mined and your wallet finds it';
const NO_ORDER = 'no provider has 0.008 test zZEC on offer right now; the house refills its offer every 3 min; try a smaller amount up to 0.00507702, or wait';
const CLAIMED = 'the house claimed for you; it settles after the challenge window (~20 min)';
const LAPSED = 'lapsed: not paid by Zcash height 8880; the reservation is released when anyone calls expireFill, once claims on the fill close';
const GIFT_OUT = ['arrived: 0.30000000 test zZEC (0.00000 ETH of gas) · your balance 0.30000000 test zZEC',
  ...Array.from({ length: 8 }, (_, i) => '0x' + String(i + 1).repeat(64)),
  'your p00l holds 0.0118 tzZEC, 25 pUSD, 0.0005 pBTC, 0.015 pETH: test assets with no value, ready to swap or send inside the p00l, no deposit needed · 0:12'].join('\n');
window.__audit = () => {
  const W = innerWidth, H = innerHeight;
  const out = [];
  const name = (e) => e.tagName.toLowerCase() + (e.id ? '#' + e.id : '') + (!e.id && e.className && typeof e.className === 'string' ? '.' + e.className.trim().split(/\s+/).join('.') : '');
  const where = (e) => { const p = e.closest('[id]'); return p && p !== e ? ' in #' + p.id : ''; };
  const clipped = (e) => { for (let x = e; x && x !== document.body; x = x.parentElement) { const c = getComputedStyle(x); if (c.clip !== 'auto' || c.clipPath !== 'none') return true; } return false; };
  const scroller = (e) => { for (let x = e.parentElement; x && x !== document.body; x = x.parentElement) { const o = getComputedStyle(x).overflowX; if (o !== 'visible') return true; } return false; };
  const shown = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden' && !clipped(e); };
  const sw = document.documentElement.scrollWidth;
  if (sw > W + 1) out.push({ kind: 'hscroll', what: 'page', px: sw - W });
  const all = [...document.body.querySelectorAll('*')].filter((e) => !e.closest('.skip') && shown(e));
  for (const e of all) {
    const r = e.getBoundingClientRect();
    if ((r.right > W + 1 || r.left < -1) && !scroller(e) && !(e.parentElement && (e.parentElement.getBoundingClientRect().right > W + 1) && !e.parentElement.matches('body,main'))) out.push({ kind: 'overflow', what: name(e) + where(e), px: Math.round(Math.max(r.right - W, -r.left)) });
    const pos = getComputedStyle(e).position;
    if ((pos === 'fixed' || pos === 'sticky') && (r.bottom > H + 1 || r.top < -1) && pos === 'fixed') out.push({ kind: 'offscreen', what: name(e) + where(e) });
  }
  const inline = (e) => e.tagName === 'A' && getComputedStyle(e).display === 'inline' && e.parentElement && e.parentElement.textContent.trim().length > e.textContent.trim().length + 2;
  for (const e of all.filter((e) => e.matches('button,a[href],input:not([type=hidden]),select,textarea,summary,[role=button]'))) {
    if (inline(e)) continue;
    const r = e.getBoundingClientRect();
    if (r.height < 43.5 || r.width < 43.5) out.push({ kind: 'tap', what: name(e) + where(e) + ' "' + (e.textContent || e.value || '').trim().slice(0, 30) + '"', px: Math.round(r.width) + 'x' + Math.round(r.height) });
  }
  const seen = new Set();
  for (const e of all) {
    if (![...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim())) continue;
    if (e.matches('input,textarea,select,option,script,style') || e.closest('[aria-hidden=true]')) continue;
    const fs = parseFloat(getComputedStyle(e).fontSize);
    if (fs < 13.95) {
      const k = name(e) + where(e);
      if (seen.has(k)) continue;
      seen.add(k);
      out.push({ kind: 'text', what: k + ' "' + e.textContent.trim().slice(0, 30) + '"', px: Math.round(fs * 10) / 10 });
    }
  }
  return out;
};
`;

// The states: [name, address fragment, the walk there]. Guided first, then the advanced views.
const CASES = [
  ['guided-first', '', ''],
  ['guided-panel', '', `await click('g-wallet');`],
  ['guided-words', '', `await click('g-wallet'); await click('g-keys'); await until(() => $('words').children.length === 24);`],
  ['guided-saved', '', 'await guidedSaved();'],
  ['guided-back', '', `await guidedSaved(); await click('g-dir-back');`],
  ['guided-p00ls-deposit', '', 'await poolTab();'],
  ['guided-p00ls-send', '', `await poolTab('send'); type('i-pto', 'alice.p00r');`],
  ['guided-p00ls-withdraw', '', `await poolTab('withdraw');`],
  ['guided-p00ls-swap', '', `await poolTab('swap');`],
  // The live run of 2026-12-08 (tools/browser/scenarios/fresh-visitor.json, steps 38-45): a stop from
  // a press on the swap tab (1 tzZEC) stayed under the send tab after pUSD was picked and 1 typed,
  // as if it were about the pUSD send. A new tab, asset or amount clears it; the card's reason and
  // its max line speak of pUSD.
  ['guided-p00ls-swap-to-send', '', `await poolTab('swap');
    if ($('i-passet').selectedOptions[0].textContent.split(' ')[0] !== 'tzZEC') throw new Error('the swap tab did not open on tzZEC');
    $('g-prun').textContent = 'Stopped: not started: 1 tzZEC is more than the 0.0118 tzZEC you hold in this p00l. max now: 0.01037858 tzZEC: one send of tzZEC spends at most your two largest tzZEC notes.';
    $('g-prun').hidden = false;
    await click('g-pt-send');
    const sel = $('i-passet');
    sel.value = [...sel.options].find((o) => /^pUSD /.test(o.textContent)).value;
    sel.dispatchEvent(new Event('input', { bubbles: true }));
    sel.dispatchEvent(new Event('change', { bubbles: true }));
    type('i-pamount', '1');
    type('i-pto', 'itsrockinrobin.p00r');
    await until(() => /pUSD/.test($('pool-max').textContent), 20000, 'the max line for pUSD');
    await sleep(300);
    const said = [$('g-prun').hidden ? '' : $('g-prun').textContent, $('g-pwhy').textContent, $('pool-max').textContent].join(' | ');
    if ($('g-pcard').dataset.tab !== 'send' || !/^pUSD /.test(sel.selectedOptions[0].textContent)) throw new Error('not on the send tab with pUSD: ' + $('g-pcard').dataset.tab + ', ' + sel.selectedOptions[0].textContent);
    if (!$('g-prun').hidden) throw new Error('the stale stop is still shown: ' + said);
    if (/tzZEC you hold/.test(said) || !/pUSD/.test($('g-pwhy').textContent) || !$('g-pgo').disabled) throw new Error('the greyed reason or the max line is not about pUSD: ' + said);`],
  // After "save keys" the tab's key is there: the bridge card says "reading…" and then the test
  // zZEC balance, never "connect a wallet" (the live run of 2026-12-08). The stand-in answers the
  // token's balanceOf after 1.5 s, so the read is seen in flight.
  ['guided-saved-balance', '', `await click('g-wallet'); await click('g-keys'); await save();
    const seen = [];
    let pressed = false;
    for (let i = 0; i < 100; i++) {
      if (!pressed && vis($('g-dir-out'))) { $('g-dir-out').click(); pressed = true; }
      const t = $('g-from-sub').textContent;
      if (pressed && seen[seen.length - 1] !== t) seen.push(t);
      if (pressed && /^balance [0-9]/.test(t)) break;
      await sleep(100);
    }
    if (!pressed) throw new Error('no "out" direction button');
    if (seen.some((t) => /connect a wallet/.test(t))) throw new Error('the card said "connect a wallet" with the tab key in place: ' + seen.join(' -> '));
    if (!/^balance [0-9.,]+ test zZEC$/.test(seen[seen.length - 1])) throw new Error('no balance shown: ' + seen.join(' -> '));`],
  ['guided-names-claim', '', `await guidedSaved(); if ($('g-ncard')) { await click('g-nt-claim'); type('i-nlabel', 'alice'); }`],
  ['guided-names-pay', '', `await guidedSaved(); if ($('g-ncard')) { await click('g-nt-pay'); type('i-nlook', 'alice.p00r'); await click('g-ngo');
    await until(() => vis($('g-npay')), 20000, '"send to alice.p00r" after the lookup'); }`],
  // 2026-12-09: dave.p00r changed owner after its record was set (the live finding): the lookup
  // says it has no payment address and offers no "send to".
  ['guided-names-pay-moved', '', `await guidedSaved(); if ($('g-ncard')) { await click('g-nt-pay'); type('i-nlook', 'dave.p00r'); await click('g-ngo');
    await until(() => /changed owner and has no payment address yet/.test($('names-out').textContent), 20000, 'the lookup to say dave.p00r changed owner');
    await sleep(300); if (vis($('g-npay'))) throw new Error('"send to dave.p00r" offered for a name that changed owner');
    if (/payable in the p00ls/.test($('names-out').textContent)) throw new Error('dave.p00r said payable'); }`],
  ['guided-names-send', '', `await guidedSaved(); if ($('g-ncard')) { await click('g-nt-pay'); type('i-nlook', 'alice.p00r'); await click('g-ngo'); await click('g-npay');
    if ($('g-pcard').dataset.tab !== 'send' || $('i-pto').value !== 'alice.p00r') throw new Error('the p00ls card is not on "send to alice.p00r"'); window.__keep = true; }`],
  ['guided-names-mine', '', `await guidedSaved(); if ($('g-ncard')) { await click('g-nt-mine'); await click('g-ngo'); await until(() => $('names-out').textContent, 20000, 'the names read'); }`],
  // The names card at its longest (the quality pass of 2026-12-09): a 63-character label, the
  // longest the registry takes, in the stop line, in "mine"'s table and in the lookup's lines.
  ['guided-names-refused', '', `await guidedSaved(); if ($('g-ncard')) { await click('g-nt-claim'); type('i-nlabel', 'x_' + 'a'.repeat(61) + '.p00r'); await click('g-ngo');
    await until(() => !$('g-nrun').hidden && $('g-nrun').textContent, 20000, 'the stop line');
    if (!/only the letters a to z/.test($('g-nrun').textContent)) throw new Error('not the claimable stop: ' + $('g-nrun').textContent); }`],
  ['guided-names-mine-rows', '', `await guidedSaved(); if ($('g-ncard')) { await click('g-nt-mine');
    const t = $('names-mine'); const tr = document.createElement('tr');
    for (const v of ['a'.repeat(63) + '.p00r', 'active', '2027-12-09', '12', '3']) { const td = document.createElement('td'); td.textContent = v; tr.append(td); }
    const act = document.createElement('td');
    for (const op of ['renew', 'update', 'transfer', 'release']) { const b = document.createElement('button'); b.type = 'button'; b.textContent = op; act.append(b); }
    tr.append(act); t.tBodies[0].replaceChildren(tr, tr.cloneNode(true)); t.hidden = false; window.__keep = true; }`],
  // 2026-12-09: a name that came by a transfer, at its longest: its row says it has no payment
  // address and its update button reads "set your payment records" (names.js row, needsRecords).
  ['guided-names-mine-norecords', '', `await guidedSaved(); if ($('g-ncard')) { await click('g-nt-mine');
    const L = 'a'.repeat(63) + '.p00r'; const t = $('names-mine'); const tr = document.createElement('tr');
    for (const v of [L, 'active, no payment address', '2027-12-09', '14', '3']) { const td = document.createElement('td'); td.textContent = v; tr.append(td); }
    const act = document.createElement('td');
    for (const op of ['renew', 'set your payment records', 'transfer', 'release']) { const b = document.createElement('button'); b.type = 'button'; b.textContent = op; act.append(b); }
    tr.append(act); t.tBodies[0].replaceChildren(tr); t.hidden = false;
    $('names-out').textContent = '1 of them held by your name key now\\n' + L + ' has no payment address of yours yet (it came to your name key by a transfer, or its records were cleared): set your payment records with its "set your payment records" button';
    window.__keep = true; }`],
  // A row's update and transfer (the names parity pass): the edit box under the table at its
  // longest, a 63-character label in its title, a long Zcash address typed, the record's line.
  ['guided-names-update', '', `await guidedSaved(); if ($('g-ncard')) { await click('g-nt-mine');
    const L = 'a'.repeat(63) + '.p00r'; const t = $('names-mine'); const tr = document.createElement('tr');
    for (const v of [L, 'active', '2027-12-09', '12', '3']) { const td = document.createElement('td'); td.textContent = v; tr.append(td); }
    const act = document.createElement('td');
    for (const op of ['renew', 'update', 'transfer', 'release']) { const b = document.createElement('button'); b.type = 'button'; b.textContent = op; act.append(b); }
    tr.append(act); t.tBodies[0].replaceChildren(tr); t.hidden = false;
    $('names-edit').hidden = false; $('ne-update').hidden = false; $('ne-transfer').hidden = true;
    $('ne-title').textContent = 'update ' + L + ': one field of its record';
    $('i-nefield').value = 'zcash'; type('i-nevalue', 'utest1' + 'q'.repeat(200));
    $('ne-now').textContent = 'now: p00l 0x77777777…777777 · zcash utest1qqqqzwcx…lz8y7l · zcash-transparent none · evm none · resolver https://resolver.example/' + 'n'.repeat(80);
    $('b-nesend').textContent = 'sign and send: confirm';
    $('names-out').textContent = 'set ' + L + "'s zcash to utest1" + 'q'.repeat(200) + '? Press "sign and send" again to confirm.';
    window.__keep = true; $('names-edit').scrollIntoView(); }`],
  ['guided-names-transfer', '', `await guidedSaved(); if ($('g-ncard')) { await click('g-nt-mine');
    const L = 'b'.repeat(63) + '.p00r';
    $('names-edit').hidden = false; $('ne-update').hidden = true; $('ne-transfer').hidden = false;
    $('ne-title').textContent = 'transfer ' + L + ' to another name key';
    type('i-neto', '0x9999999999999999999999999999999999999999');
    $('ne-now').textContent = 'The new owner\\'s name key holds it then: your words can no longer update, renew or release it. Its payment records are cleared in the same step: payments to it stop until its new owner sets theirs.';
    window.__keep = true; $('names-edit').scrollIntoView(); }`],
  ['guided-names-lookup-long', '', `await guidedSaved(); if ($('g-ncard')) { await click('g-nt-pay'); type('i-nlook', 'b'.repeat(63) + '.pauvre'); await click('g-ngo');
    await until(() => vis($('g-npay')), 20000, 'the long name payable'); }`],
  ['guided-mc', '', `await guidedSaved(); if (!vis($('g-mgo'))) throw new Error('the multichain card\\'s button is not shown');`],
  ['guided-mc-open', '', `await guidedSaved(); await click('g-mgo');
    await until(() => $('g-mgo').textContent.startsWith('send') || !$('g-mrun').hidden, 60000, 'the multichain card to open');
    if (!$('g-mrun').hidden) throw new Error($('g-mrun').textContent);
    if ($('i-mamount').options.length !== 3) throw new Error('the route\\'s three amounts are not listed'); $('g-mmore').open = true;`],
  ['advanced-trip-first', '#trip', ''],
  ['advanced-trip-saved', '#trip', 'await advSaved(); location.hash = "bridge"; await sleep(300); scrollTo(0, 0);'],
  // Founder decision 2026-12-09, 3c: the bridge out's LP payment seen in the mempool, confirming.
  ['guided-out-seen', '', 'await outSeen();'],
  ['advanced-p00ls', '#pools', `await advSaved(); location.hash = 'pools'; await sleep(1500);`],
  ['advanced-names', '#names', `await advSaved(); location.hash = 'names'; await sleep(1500);`],
  ['advanced-names-edit', '#names', `await advSaved(); location.hash = 'names'; await sleep(1500);
    $('names-edit').hidden = false; $('ne-update').hidden = false; $('ne-title').textContent = 'update alice.p00r: one field of its record';
    $('i-nefield').value = 'resolver'; type('i-nevalue', 'https://resolver.example/names'); $('ne-now').textContent = 'now: p00l 0x77777777…777777 · zcash none · zcash-transparent none · evm none · resolver none';
    window.__keep = true; $('names-edit').scrollIntoView();`],
  ['advanced-chains', '#chains', `await advSaved(); location.hash = 'chains'; await until(() => /found|no journey/.test($('chains-out').textContent), 60000, 'the chains view to read');`],
  ['advanced-explorer', '#explorer', 'await sleep(800);'],
  // The faucet step with the p00l gift (DECISIONS 2026-12-08; web/app/run-gift.sh runs it for real):
  // its result as the claim leaves it, eight transaction ids (two payouts, six deposits) and the p00l line.
  ['guided-faucet-p00l', '', `await guidedSaved(); $('coins-out').textContent = GIFT_OUT; window.__keep = true; $('coins-out').scrollIntoView();`],
  // 2026-12-08 test B: no order with room for 0.008, said at once (resume.js noOrderLine), with the stop button.
  ['guided-back-no-order', '', `await backSays({ words: '[>] ' + NO_ORDER, wait: 'waiting for an order from a provider · ' + NO_ORDER + ' · looked 2 times · next look in 4 s · 0:06', out: NO_ORDER });`],
  // 2026-12-08 test A: the house claimed while the tab would have fallen back (resume.js claimedWords).
  ['guided-back-claimed', '', `await backSays({ words: '[x] reserved   [x] paid   [x] proven   [>] received: ' + CLAIMED, out: 'claim kit: handed to the house executor (kit-1); the sponsor claims within its head start\\n' + CLAIMED, zweb: CLAIMED });`],
  // 2026-12-08: fill 182 past its pay-by height (resume.js entryFillState): the guided list's chip (its first
  // clause, wrapping like a release's) and the advanced table's whole line.
  ['guided-acts-lapsed', '', `await guidedSaved();
    const li = document.createElement('li'); li.dataset.k = 'fill';
    const top = document.createElement('span'); top.className = 'act-what';
    const b = document.createElement('b'); b.textContent = '0.00800000 shielded test ZEC → test zZEC';
    const chip = document.createElement('span'); chip.className = 'chip'; chip.dataset.s = LAPSED.split(';')[0]; chip.textContent = LAPSED.split(';')[0];
    top.append(b, chip);
    const sub = document.createElement('span'); sub.className = 'act-sub'; sub.textContent = 'fill 182 · 21:04 UTC chain time';
    li.append(top, sub);
    $('g-acts').replaceChildren(li);
    window.__keep = true; $('g-acts').scrollIntoView();`],
  ['advanced-mine-lapsed', '#trip', `await advSaved(); location.hash = 'bridge'; await sleep(300);
    const tr = document.createElement('tr');
    for (const [h, v, n] of [['what', 'entry fill'], ['id', 'fill 182'], ['amount', '0.00800000', 1], ['state', LAPSED]]) { const td = document.createElement('td'); td.dataset.h = h; if (n) td.className = 'n'; td.textContent = v; tr.append(td); }
    $('mine').tBodies[0].replaceChildren(tr);
    window.__keep = true; $('mine').scrollIntoView();`],
  // 2026-12-08: over what one p00l send moves now (35.1 pUSD in one note of three): the send button greyed
  // before the press with the reason, and the one fix beside it (app.js gpWhy, gpCap, gpFix).
  ['guided-p00ls-send-over-max', '', `await poolTab('send');
    const sel = $('i-passet');
    sel.value = [...sel.options].find((o) => /^pUSD /.test(o.textContent)).value;
    sel.dispatchEvent(new Event('change', { bubbles: true }));
    type('i-pamount', '50');
    type('i-pto', 'itsrockinrobin.p00r');
    await sleep(300);
    $('g-pwhy').textContent = 'Max now: 35.1 pUSD: one send of pUSD spends one pUSD note (the other slot pays the fee in tzZEC); your largest holds 35.1 pUSD. Send the max now, then the rest note by note.';
    $('g-pwhy').hidden = false;
    $('g-pgo').disabled = true;
    $('g-pfix').textContent = 'use the max now: 35.1 pUSD';
    $('g-pfix').hidden = false;
    window.__keep = true; $('g-pwhy').scrollIntoView();
    if (!vis($('g-pfix'))) throw new Error('the fix button is not shown');`],
  // Quote first (the founder's decision of 2026-12-09): "get a quote" shows the price, the spread, the
  // sources' ages and a countdown by the chain's clock; only then "swap at this price", enabled while the
  // quote is live; a new amount drops the quote. The case ends with a quote shown (measured as such).
  ['guided-p00ls-swap-quote', '', `await swapReady('0.5');
    if ($('g-pget').textContent !== '≈ ?') throw new Error('a quote shown before the press: ' + $('g-pget').textContent);
    await click('g-pgo');
    await until(() => $('g-pgo').textContent === 'swap at this price', 20000, '"swap at this price" (' + $('g-prun').textContent + ')');
    const q1 = $('g-pquote').textContent;
    if (!quoteShown(q1, '0.5') || $('g-pget').textContent !== '≈ 22.5225' || $('g-pgo').disabled) throw new Error('the quote is not shown in full, or the swap button is greyed: ' + $('g-pget').textContent + ' | ' + q1);
    await sleep(2100);
    const q2 = $('g-pquote').textContent;
    if (q2 === q1 || !quoteShown(q2, '0.5')) throw new Error('the countdown does not move: ' + q1 + ' -> ' + q2);
    type('i-pamount', '0.4');
    await sleep(200);
    if ($('g-pgo').textContent !== 'get a quote' || $('g-pget').textContent !== '≈ ?' || !/^quoted when you press the button · spread 1\\.00%/.test($('g-pquote').textContent)) throw new Error('a new amount did not clear the quote: ' + $('g-pgo').textContent + ' | ' + $('g-pquote').textContent);
    await click('g-pgo');
    await until(() => $('g-pgo').textContent === 'swap at this price', 20000, 'the quote for 0.4');
    if (!quoteShown($('g-pquote').textContent, '0.4')) throw new Error('the second quote: ' + $('g-pquote').textContent);
    window.__keep = true; $('g-pcard').scrollIntoView();`],
  // The quote expires (the stand-in's 0.3 tzZEC quote holds 3 s): the swap is no longer offered, the
  // button asks for a new quote, and a press gets one, live again.
  ['guided-p00ls-swap-expired', '', `await swapReady('0.3');
    await click('g-pgo');
    await until(() => $('g-pgo').textContent === 'swap at this price', 20000, '"swap at this price"');
    await until(() => $('g-pgo').textContent === 'get a new quote', 8000, '"get a new quote" after the quote expired');
    if (!/ · expired: get a new quote$/.test($('g-pquote').textContent) || $('g-pgo').disabled) throw new Error('the expiry is not said, or the re-quote is greyed: ' + $('g-pquote').textContent);
    await click('g-pgo');
    await until(() => $('g-pgo').textContent === 'swap at this price' || !$('g-prun').hidden, 20000, 'the new quote');
    if (!$('g-prun').hidden || !quoteShown($('g-pquote').textContent, '0.3')) throw new Error('no new quote: ' + $('g-prun').textContent + ' | ' + $('g-pquote').textContent);
    await until(() => $('g-pgo').textContent === 'get a new quote', 8000, 'the new quote to expire too');
    window.__keep = true; $('g-pcard').scrollIntoView();`],
  // The advanced step: "get a quote" and "swap at this price", the second greyed until a live quote
  // is shown, greyed again after a new amount and after the expiry.
  ['advanced-p00ls-swap-quote', '#pools', `withNotes(); await advSaved(); location.hash = 'pools';
    await until(() => vis($('b-pquote')), 30000, '"get a quote" enabled');
    type('i-pcode', CODE);
    type('i-pamount', '0.5');
    if (!$('b-pswap').disabled || $('b-pswap').textContent !== 'swap at this price' || $('b-pquote').textContent !== 'get a quote') throw new Error('"swap at this price" is not greyed before a quote: ' + $('b-pswap').disabled + ' ' + $('b-pquote').textContent);
    await click('b-pquote');
    await until(() => !$('b-pswap').disabled, 20000, '"swap at this price" enabled (' + $('run').textContent + ')');
    if (!quoteShown($('pswap-quote').textContent, '0.5') || $('b-pquote').textContent !== 'get a new quote') throw new Error('the quote is not shown in the step: ' + $('pswap-quote').textContent);
    type('i-pamount', '0.4');
    await sleep(200);
    if (!$('b-pswap').disabled || !/^quoted when you press the button/.test($('pswap-quote').textContent)) throw new Error('a new amount did not clear the quote: ' + $('pswap-quote').textContent);
    type('i-pamount', '0.3');
    await click('b-pquote');
    await until(() => !$('b-pswap').disabled, 20000, 'the 0.3 quote');
    await until(() => $('b-pswap').disabled, 8000, '"swap at this price" greyed once the quote expired');
    if (!/ · expired: get a new quote$/.test($('pswap-quote').textContent) || $('b-pquote').disabled || $('b-pquote').textContent !== 'get a new quote') throw new Error('the expiry is not said in the step: ' + $('pswap-quote').textContent);
    window.__keep = true; $('p-swap').scrollIntoView();`],
  ['advanced-faucet-p00l', '#trip', `await advSaved(); location.hash = 'trip'; await sleep(300); $('coins-out').textContent = GIFT_OUT; window.__keep = true; $('coins-out').scrollIntoView();`],
];

const fails = [];
const report = [];
if (SHOTS) mkdirSync(SHOTS, { recursive: true });
try {
  for (const [w, h] of SIZES) {
    for (const [name, frag, walk] of CASES) {
      if (ONLY && !name.includes(ONLY)) continue;
      const t = await tab(w, h);
      let issues;
      let note = '';
      try {
        await t.s('Page.navigate', { url: BASE + frag });
        await t.ev(`for (let i = 0; i < 300; i++) { const b = document.getElementById('boot'); if (b && b.hidden) return; await new Promise((r) => setTimeout(r, 100)); } throw new Error('the app did not start: ' + (document.getElementById('fatal') || {}).textContent);`);
        await t.ev(`${PAGE}; window.__ok = true;`);
        await t.ev(`${PAGE}\n${walk}`);
        await sleep(500);
        await t.ev('if (!window.__keep) scrollTo(0, 0); await new Promise((r) => setTimeout(r, 200));');
        issues = await t.ev(`${PAGE}; return window.__audit();`);
      } catch (e) {
        note = String(e.message || e);
        issues = [{ kind: 'walk', what: note }];
      }
      if (SHOTS) {
        const file = path.join(SHOTS, `${name}-${w}x${h}`);
        const first = await t.s('Page.captureScreenshot', { format: 'png' });
        writeFileSync(`${file}.png`, Buffer.from(first.data, 'base64'));
        // The whole page at once: the phone's sticky card button laid where it sits in the card
        // (a capture taller than the window would pin it inside the cards below the fold; the page's
        // CSP refuses an inline style sheet, so it is set on each element).
        await t.ev("for (const e of document.querySelectorAll('.g-act')) e.style.setProperty('position', 'static', 'important');").catch(() => {});
        const m = await t.s('Page.getLayoutMetrics');
        const full = await t.s('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true, clip: { x: 0, y: 0, width: w, height: Math.min(m.cssContentSize.height, 12000), scale: 1 } });
        writeFileSync(`${file}-full.png`, Buffer.from(full.data, 'base64'));
      }
      await t.close();
      const bad = issues.filter((i) => ['hscroll', 'overflow', 'tap', 'text', 'walk'].includes(i.kind));
      report.push({ name, size: `${w}x${h}`, issues });
      const kinds = {};
      for (const i of issues) kinds[i.kind] = (kinds[i.kind] || 0) + 1;
      console.log(`${bad.length ? 'FAIL' : 'PASS'} | ${name} ${w}x${h} | ${Object.entries(kinds).map(([k, n]) => `${k} ${n}`).join(', ') || 'nothing'}`);
      if (AUDIT || bad.length) for (const i of issues) console.log(`       ${i.kind}: ${i.what}${i.px !== undefined ? ` (${i.px}${typeof i.px === 'number' ? ' px' : ''})` : ''}`);
      if (bad.length) fails.push(`${name} ${w}x${h}`);
    }
  }
} finally {
  if (SHOTS) writeFileSync(path.join(SHOTS, 'report.json'), JSON.stringify(report, null, 1));
  ws.close();
  browser.kill();
  server.close();
  rmSync(TMP, { recursive: true, force: true });
}
console.log(`${report.length - fails.length} of ${report.length} cases fit`);
process.exit(fails.length && !AUDIT ? 1 : 0);
