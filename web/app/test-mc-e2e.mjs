// The multichain card end to end: the built page in headless Chromium against three local anvils with the
// visitor-profile deploy (P2 verifiers), one journey each way, real P2 proofs made in the tab's pool worker.
// Stage: local testing; no network (Chromium maps every host but 127.0.0.1 to nowhere).
//
//   infra/multichain-pilot/mc-pilot.sh web-local-p2 &      (MCP_WEB_READY=FILE: it writes the run's directory there)
//   SDK_PKG=… POOL_PKG=… node web/app/test-mc-e2e.mjs --run RUN_DIR [--out FILE] [--shots DIR]
//
// The page is the app as built (web/app/build.py) with a config whose `mc` block is the run's three addresses
// files; /rpc/<id> goes to that chain's anvil with only the read methods and the three sends (as box C's filter
// with RPCFILTER_SENDS=1); /rpc is a stand-in for the Base page (zeros). The tab makes its 24 words and uses
// the key from them. The house (mc-pilot.sh's web-local-p2, by request files) funds that key, relays each root
// (push, the mocked rollup message, forward, accept) and moves the destination's clock past the claim delay.
// Each way: the card's send (approve, deposit, exit), the relay, the warp, the card's claim, the visitor's
// balance on the destination up by the amount. Prints and writes each spend's proving time, sizes and gas.
import { spawn, execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, existsSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const arg = (k, d) => {
  const i = process.argv.indexOf(k);
  return i > 0 ? process.argv[i + 1] : d;
};
const RUN = arg('--run');
const OUT = arg('--out');
const SHOTS = arg('--shots');
if (!RUN || !process.env.SDK_PKG || !process.env.POOL_PKG) throw new Error('usage: SDK_PKG=… POOL_PKG=… node web/app/test-mc-e2e.mjs --run RUN_DIR [--out FILE]');
const HOUSE = path.join(RUN, 'house');
const URLS = Object.fromEntries(readFileSync(path.join(HOUSE, 'urls'), 'utf8').trim().split('\n').map((l) => l.split(' ')).map(([c, u]) => [c, u]));
const ADDR = (c) => JSON.parse(readFileSync(path.join(RUN, `addresses-${c}.json`), 'utf8'));
const [LL1, LA, LB] = [31337, 31338, 3133731];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const t0 = Date.now();
const log = (s) => console.log(`[${((Date.now() - t0) / 1000).toFixed(0).padStart(4)} s] ${s}`);

// ---- the house, by request files
let reqN = 0;
async function house(line, ms = 600000) {
  const f = path.join(HOUSE, `${String(++reqN).padStart(2, '0')}-${line.split(' ')[0]}`);
  writeFileSync(`${f}.req`, line + '\n');
  for (let t = 0; t < ms; t += 500) {
    if (existsSync(`${f}.done`)) return;
    if (existsSync(`${f}.err`)) throw new Error(`the house's ${line}: ${readFileSync(`${f}.log`, 'utf8').slice(-800)}`);
    await sleep(500);
  }
  throw new Error(`the house did not answer ${line}`);
}

// ---- the build and its config
const TMP = mkdtempSync(path.join(tmpdir(), 'p00r-mc-e2e-'));
const SITE = path.join(TMP, 'site');
execFileSync('python3', ['-I', path.join(HERE, 'build.py'), '--out', SITE, '--sdk', process.env.SDK_PKG, '--pool', process.env.POOL_PKG], { stdio: ['ignore', 'ignore', 'inherit'] });
const A = (n) => '0x' + String(n).repeat(40).slice(0, 40);
const pick = (a, keys) => Object.fromEntries(keys.filter((k) => k in a).map((k) => [k, a[k]]));
const HUB_KEYS = ['chainId', 'P00lHubL1', 'EntrySwitch', 'PilotWorkRoot', 'operator', 'fromBlock'];
const SPOKE_KEYS = ['chainId', 'PrivatePoolV2X', 'P00lOutbox', 'P00lInbox', 'PoolStarkVerifierP2', 'mUSD', 'mBTC', 'mETH', 'assetIds', 'proofs', 'fromBlock'];
const mcChain = (c, keys, name) => ({ ...pick(ADDR(c), keys), name, rpc: `/rpc/${c}`, logChunk: 200 });
const CFG = {
  chainId: 84532, network: 'the Base test network', stage: 'local testing', transport: 'http', escrow: A(1), zzec: A(5), lightClient: A(2), fromBlock: 1000,
  tokenName: 'Test zZEC (unbacked testnet)', house: { executor: A(3), 'h3-lp': A(4) }, logChunk: 5000, keyRegistry: A('e'),
  // The Base page's p00l, as test-layout.mjs's stand-in (its reads are zeros here); the card does not use it.
  pool: {
    address: A('a'), depositRelay: A('b'), verifier: A('c'), relayer: A('d'), fromBlock: 1000, logChunk: 5000, roots: 'eager', proofs: 'stark',
    transport: 'http', feeAsset: 1, split: true, params: 'p2', swap: {},
    relay: { pricePerEth: { tzZEC: '190574000', pUSD: '1429010000', pBTC: '3049100', pETH: '1000000000000000000' }, marginBps: 2000, tipWei: '2000000', headroomBps: 2500, gas: { deposit: 1050000, transfer: 15200000, withdrawal: 15250000 } },
    assets: [[1, 'tzZEC', 8, '100000000'], [2, 'pUSD', 6, '100000000'], [3, 'pBTC', 8, '1000000'], [4, 'pETH', 18, '500000000000000000']]
      .map(([id, symbol, decimals, tryAmt]) => ({ id, name: `test ${symbol} (no value)`, symbol, decimals, token: A(id + 4), try: tryAmt })),
  },
  mc: { proofs: 'p2', hub: mcChain(LL1, HUB_KEYS, 'local hub'), spokes: [mcChain(LA, SPOKE_KEYS, 'local OP-like chain'), mcChain(LB, SPOKE_KEYS, 'local Arbitrum-like chain')] },
};
CFG.mc.proofs = CFG.mc.spokes.every((s) => s.proofs === 'p2') ? 'p2' : 'stand-in';
if (CFG.mc.proofs !== 'p2') throw new Error('the run\'s p00ls do not take P2 proofs');
writeFileSync(path.join(SITE, 'app', 'config.json'), JSON.stringify(CFG));

// ---- the server: the site, /rpc/<id> to the anvils through the filter's method list, a stand-in /rpc
const READ = new Set(['eth_chainId', 'eth_call', 'eth_getBlockByNumber', 'eth_getTransactionReceipt', 'eth_getLogs', 'eth_blockNumber', 'eth_getBalance']);
const SENDS = new Set(['eth_sendRawTransaction', 'eth_getTransactionCount', 'eth_estimateGas']);
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.json': 'application/json' };
const counts = {};
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
function standin(m) {
  switch (m) {
    case 'eth_chainId': return '0x14a34';
    case 'eth_blockNumber': return '0x200000';
    case 'eth_getBlockByNumber': return { number: '0x200000', timestamp: '0x' + Math.floor(Date.now() / 1000).toString(16), hash: '0x' + word(7), baseFeePerGas: '0x3b9aca00' };
    case 'eth_getLogs': return [];
    case 'eth_getBalance': return '0x0';
    case 'eth_getTransactionReceipt': return null;
    case 'eth_call': return '0x' + word(0);
    default: return undefined;
  }
}
const server = createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const send = (code, body, type = 'application/json') => {
    res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store' });
    res.end(body);
  };
  const mc = /^\/rpc\/(\d+)$/.exec(u.pathname);
  if ((u.pathname === '/rpc' || (mc && URLS[mc[1]])) && req.method === 'POST') {
    const parts = [];
    req.on('data', (c) => parts.push(c));
    req.on('end', async () => {
      const body = Buffer.concat(parts);
      const j = JSON.parse(body);
      if (!mc) {
        const r = standin(j.method);
        return send(200, JSON.stringify(r === undefined ? { jsonrpc: '2.0', id: j.id, error: { code: -32601, message: `${j.method}: not here` } } : { jsonrpc: '2.0', id: j.id, result: r }));
      }
      if (!READ.has(j.method) && !SENDS.has(j.method)) return send(200, JSON.stringify({ jsonrpc: '2.0', id: j.id, error: { code: -32601, message: `${j.method} is not forwarded` } }));
      counts[`${mc[1]} ${j.method}`] = (counts[`${mc[1]} ${j.method}`] || 0) + 1;
      try {
        const r = await fetch(URLS[mc[1]], { method: 'POST', headers: { 'content-type': 'application/json' }, body });
        send(r.status, Buffer.from(await r.arrayBuffer()));
      } catch (e) {
        send(502, JSON.stringify({ jsonrpc: '2.0', id: j.id, error: { code: -32000, message: String(e.message || e) } }));
      }
    });
    return;
  }
  const f = path.join(SITE, path.normalize(decodeURIComponent(u.pathname)).replace(/^(\.\.[/\\])+/, ''));
  if (f.startsWith(SITE) && existsSync(f) && statSync(f).isFile()) return send(200, readFileSync(f), TYPES[path.extname(f)] || 'application/octet-stream');
  send(404, JSON.stringify({ error: 'not_here' }));
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const BASE = `http://127.0.0.1:${server.address().port}/app/index.html`;
const anvil = async (c, method, params) => (await (await fetch(URLS[c], { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) })).json()).result;
const mUSD = async (c, who) => BigInt(await anvil(c, 'eth_call', [{ to: ADDR(c).mUSD, data: '0x70a08231' + word(BigInt(who)) }, 'latest']));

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
const { targetId } = await cdp('Target.createTarget', { url: 'about:blank' });
const { sessionId } = await cdp('Target.attachToTarget', { targetId, flatten: true });
const s = (m, p) => cdp(m, p, sessionId);
await s('Page.enable');
await s('Runtime.enable');
listeners.add((m) => {
  if (m.sessionId === sessionId && m.method === 'Page.javascriptDialogOpening') s('Page.handleJavaScriptDialog', { accept: true }).catch(() => {});
});
await s('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
const PAGE = String.raw`
const $ = (id) => document.getElementById(id);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (f, ms = 20000, what = 'a state') => { for (let t = 0; t < ms; t += 200) { if (f()) return; await sleep(200); } throw new Error('timed out waiting for ' + what + ($('g-mrun').hidden ? '' : ': ' + $('g-mrun').textContent)); };
const vis = (e) => !!e && e.offsetParent !== null && !e.disabled;
const click = async (id) => { await until(() => vis($(id)), 60000, id + ' to be clickable'); $(id).click(); await sleep(250); };
const type = (id, v) => { const e = $(id); e.value = v; e.dispatchEvent(new Event('input', { bubbles: true })); e.dispatchEvent(new Event('change', { bubbles: true })); };
const raw = () => JSON.parse($('chains-raw').textContent || '[]');
`;
const ev = async (expr) => {
  const r = await s('Runtime.evaluate', { expression: `(async () => { ${PAGE}\n${expr} })()`, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(`in the page: ${r.exceptionDetails.exception ? r.exceptionDetails.exception.description : r.exceptionDetails.text}`);
  return r.result.value;
};
const shot = async (name) => {
  if (!SHOTS) return;
  mkdirSync(SHOTS, { recursive: true });
  const m = await s('Page.getLayoutMetrics');
  const full = await s('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true, clip: { x: 0, y: 0, width: 1280, height: Math.min(m.cssContentSize.height, 9000), scale: 1 } });
  writeFileSync(path.join(SHOTS, `${name}.png`), Buffer.from(full.data, 'base64'));
};

const result = { run: RUN, journeys: [] };
let failed = null;
try {
  await s('Page.navigate', { url: BASE });
  await ev(`for (let i = 0; i < 300; i++) { const b = $('boot'); if (b && b.hidden) return; await sleep(100); } throw new Error('the app did not start: ' + ($('fatal') || {}).textContent);`);
  // The visitor: 24 words made in the tab, the key from them, two words typed back.
  const me = await ev(`
    await click('g-wallet'); await click('g-keys');
    await until(() => $('words').children.length === 24, 20000, 'the words');
    const words = [...$('words').children].map((li) => li.textContent.trim());
    await click('b-written');
    const n = (id) => Number(/[0-9]+/.exec($(id).textContent)[0]) - 1;
    type('i-w1', words[n('l-w1')]); type('i-w2', words[n('l-w2')]);
    await click('b-check');
    await until(() => !$('save-done').hidden, 5000, 'the keys saved');
    const m = /0x((?:[ ]?[0-9a-fA-F]{1,4}){10})/.exec($('who').textContent);
    return '0x' + m[1].replace(/[ ]/g, '');`);
  log(`the visitor's key from the words in the tab: ${me}`);
  await house(`fund ${me}`);
  log('the house funded it: 10 ETH on each anvil, 1,000 mUSD on the OP-like chain');
  await ev(`await click('g-mgo'); await until(() => $('g-mgo').textContent.startsWith('send'), 300000, 'the card to open');`);
  log('the card is open (the route\'s terms read; no earlier journey of these words)');
  for (const [src, dst, amount, label] of [[LA, LB, 100000000n, 'OP-like -> Arbitrum-like'], [LB, LA, 10000000n, 'Arbitrum-like -> OP-like']]) {
    const before = await mUSD(dst, me);
    const n0 = await ev('return raw().length;');
    await ev(`type('i-mfrom', '${src}'); await sleep(300); await until(() => $('i-mamount').options.length > 0 && $('g-mto').textContent, 60000, 'the amounts');
      type('i-mamount', '${amount}'); await sleep(300);
      await until(() => !$('g-mgo').disabled, 60000, 'send to be possible: ' + $('g-mwhy').textContent);`);
    const t1 = Date.now();
    await ev(`$('g-mgo').click(); await until(() => raw().length > ${n0} && raw()[raw().length - 1].exit && raw()[raw().length - 1].exit.part2, 900000, 'the exit');`);
    const J = (await ev('return raw();')).pop();
    log(`${label}: ${J.id} exited (deposit + exit in ${((Date.now() - t1) / 1000).toFixed(1)} s; exit proven in the tab in ${J.exit.proveMs} ms), leaf ${J.exit.leafIndex}`);
    await shot(`${J.id}-exited`);
    await house(`relay ${src} ${J.exit.part2}`);
    await house(`warp ${dst}`);
    log(`${label}: the house relayed the root and the clock passed the claim delay`);
    await ev(`$('b-mfind').click(); await until(() => vis($('g-mclaim')), 120000, 'the claim to be offered');`);
    const t2 = Date.now();
    await ev(`$('g-mclaim').click(); await until(() => { const j = raw().find((x) => x.id === '${J.id}'); return j && j.claim && j.claim.part2; }, 900000, 'the claim');`);
    const K = (await ev('return raw();')).find((x) => x.id === J.id);
    const after = await mUSD(dst, me);
    log(`${label}: claimed in ${((Date.now() - t2) / 1000).toFixed(1)} s (proven in the tab in ${K.claim.proveMs} ms); phase ${K.status.phase}; the visitor's mUSD on ${dst}: +${after - before}`);
    await shot(`${J.id}-claimed`);
    if (after - before !== amount) throw new Error(`${J.id}: the visitor received ${after - before}, not ${amount}`);
    if (K.status.phase !== 'claimed') throw new Error(`${J.id}: ${K.status.phase}, not claimed`);
    result.journeys.push({ id: K.id, src, dst, amount: String(amount), received: String(after - before), exit: K.exit, claim: K.claim });
  }
  // A fresh look from the same words finds both, claimed.
  const found = await ev(`$('b-mfind').click(); await sleep(3000); return raw().map((x) => [x.id, x.status && x.status.phase]);`);
  log(`journeys of these words: ${JSON.stringify(found)}`);
  result.rpc = counts;
} catch (e) {
  failed = e;
  await shot('failed').catch(() => {});
  console.error(String(e.stack || e));
} finally {
  writeFileSync(path.join(HOUSE, 'stop'), '');
  ws.close();
  browser.kill();
  server.close();
  rmSync(TMP, { recursive: true, force: true });
}
console.log('journey\tspend\tproveMs\ttotalMs\tpart1Bytes\tpart2Bytes\tpart1Gas\tpart2Gas');
for (const j of result.journeys) for (const k of ['exit', 'claim']) console.log([j.id, k, j[k].proveMs, j[k].totalMs, j[k].part1Bytes, j[k].part2Bytes, j[k].part1Gas, j[k].part2Gas].join('\t'));
if (OUT) writeFileSync(OUT, JSON.stringify(result, null, 1));
console.log(failed ? 'FAIL' : `PASS: ${result.journeys.length} journeys, each way, real P2 proofs in the tab`);
process.exit(failed ? 1 : 0);
