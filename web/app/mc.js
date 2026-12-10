// Moving between chains in the tab (an internal record, "The p00ls tab's card").
// Stage: private testnet; test assets with no value; unaudited.
//
// A journey moves one fixed denomination of a test asset (mUSD, mBTC, mETH) from one chain's multichain p00l
// (PrivatePoolV2X) to the other's: a deposit to the journey's own one-time p00l key, an exit of that note to
// the source outbox (a P2 STARK proven in this tab), the route root carried by the rollup to the hub on
// Ethereum Sepolia and on to the destination, then a claim (a second proof) paid out to the visitor's 0x there.
// It is the CLI's `p00r mc send` / `status` / `claim` (crates/p00r-cli/src/mc.rs, mc_p2.rs): the same requests,
// the same checks before anything is sent (the SDK's mcCheckSpend: part 1 decodes with the SDK's ABI and its
// public values are the proof's), the same two transactions per spend with `part1State` read between them.
//
// Sends: from the visitor's EVM side, on each chain's own route through this site (/rpc/<chain id>: the
// box's filter passes the reads and, there only, eth_sendRawTransaction, eth_getTransactionCount and
// eth_estimateGas). The key from the words signs here (TabKey.signTx); a browser wallet signs and sends in
// the wallet. Gas is the visitor's own ETH on each chain.
//
// Nothing is stored (the page's rule): a journey's seed is derived from the words and its index,
// keccak256("p00rtal-mc-tab-journey-v1" ‖ BIP-39 seed ‖ u32 index), and its one-time p00l key from that seed
// as the CLI's (journeyPoolSeed). A tab opened later with the same words finds its journeys again by scanning
// both p00ls for notes to those keys (index 0, 1, … up to the first unused), so a closed tab can still claim.
//
// `mcCore` is the logic (no DOM; web/app/test-mc.mjs drives it on a stand-in chain); `mcView` the screens.

export const JOURNEY_TAG = 'p00rtal-mc-tab-journey-v1';
export const POOL_KEY_TAG = 'p00rtal-mc-journey-pool-key-v1';
export const ASSETS = ['mUSD', 'mBTC', 'mETH'];
// Arbitrum's block.number inside a contract is the Ethereum block number: a deploy's recorded fromBlock on
// Arbitrum is not a block eth_getLogs counts. Without the config's fromBlockL2, scan this many L2 blocks back
// from the head (about 3.5 h at Arbitrum's 4 blocks a second) and say so.
export const ARB_WINDOW = 50000;
// Part 2's gas when the node cannot estimate it (the CLI's PART2_GAS_P2: 4.17 M measured, with margin).
export const PART2_GAS = 7000000n;
export const DEADLINE_S = 3600;
const MAX_JOURNEYS = 64;
const REORG = 12;
// The honest waits (the measured pilot, an internal record): from the OP chain the
// root waits for a proof and then the challenge window; from Arbitrum for the rollup's assertion.
export const WAITS = {
  11: 'from Base Sepolia: the house proves the root on Ethereum Sepolia about 1.3 h after the push (4,711 s in the pilot\'s measured run), then the challenge window of about 5 days, then about 13 min to arrive on Arbitrum Sepolia and 10 min before the claim opens',
  12: 'from Arbitrum Sepolia: about 20 to 52 min until the rollup confirms the root on Ethereum Sepolia, then about 6 min to arrive on Base Sepolia and 10 min before the claim opens',
};
export const WAITS_LOCAL = 'on the local anvils the house relay stands in for the rollups: about a minute';

const ascii = (s) => [...new TextEncoder().encode(s)].map((b) => b.toString(16).padStart(2, '0')).join('');
const strip = (h) => String(h).replace(/^0x/, '');
export const bytesOf = (h) => Uint8Array.from(strip(h).match(/../g) || [], (x) => parseInt(x, 16));
export const hexOf = (b) => '0x' + [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const word = (n) => '0x' + BigInt(n).toString(16).padStart(64, '0');
const lc = (a) => String(a).toLowerCase();

/** A journey's 32-byte seed (0x hex) from the 64-byte BIP-39 seed of the words and its index. */
export function journeySeed(sdk, seed64, j) {
  return sdk.keccak256('0x' + ascii(JOURNEY_TAG) + strip(hexOf(seed64)) + (j >>> 0).toString(16).padStart(8, '0'));
}

/** The journey's one-time p00l key as the CLI's journey_pool_seed: keccak256(tag ‖ seed ‖ i), i = 0, 1. */
export function journeyPoolSeed(sdk, seed) {
  const out = new Uint8Array(64);
  for (let i = 0; i < 2; i++) out.set(bytesOf(sdk.keccak256('0x' + ascii(POOL_KEY_TAG) + strip(seed) + i.toString(16).padStart(2, '0'))), 32 * i);
  return out;
}

/** The deposit note's rseed, keccak256(seed ‖ "deposit/rseed") as the CLI's, so a resent deposit is the same note. */
export const depositRseed = (sdk, seed) => bytesOf(sdk.keccak256(seed + ascii('deposit/rseed')));

/** 'p2' when the card runs, 'cli' when the build names the chains but not P2 proofs, null without them. */
export const mcMode = (cfg) => (!cfg || !cfg.mc || !Array.isArray(cfg.mc.spokes) ? null : cfg.mc.proofs === 'p2' ? 'p2' : 'cli');

/** The config's two spokes (the OP chain first, then Arbitrum's), with the SDK's kind codes. */
export function spokesOf(cfg) {
  return cfg.mc.spokes.map((s, i) => ({
    ...s, chainId: Number(s.chainId), kind: i === 0 ? 'op' : 'arb', srcKind: i === 0 ? 11 : 12,
    pool: s.PrivatePoolV2X, outbox: s.P00lOutbox, inbox: s.P00lInbox, tokens: [s.mUSD, s.mBTC, s.mETH],
  }));
}

/** The first block to scan on a spoke (see ARB_WINDOW): {from, window}. */
export function logFrom(sp, head) {
  if (Number.isInteger(sp.fromBlockL2)) return { from: sp.fromBlockL2, window: false };
  if (sp.fromBlockIsL1) return { from: Math.max(0, head - ARB_WINDOW), window: true };
  return { from: Number(sp.fromBlock || 0), window: false };
}

/** A base-unit amount in words, trailing zeros dropped. */
export function fmtUnits(v, d) {
  const x = BigInt(v);
  const s = x.toString().padStart(d + 1, '0');
  const i = s.slice(0, s.length - d);
  const f = d ? s.slice(s.length - d).replace(/0+$/, '') : '';
  return f ? `${i}.${f}` : i;
}

const ago = (s) => (s < 90 ? `${Math.round(s)} s` : s < 5400 ? `${Math.round(s / 60)} min` : s < 172800 ? `${(s / 3600).toFixed(1)} h` : `${(s / 86400).toFixed(1)} days`);
export const utc = (t) => new Date(t * 1000).toISOString().replace('T', ' ').slice(0, 16) + 'Z';

/** One chain through its own route on this site: reads, logs in fixed ranges (cached), receipts. */
export function chainOf(sdk, id, post, { chunk = 200, prio = 1000000n, pollMs = 1500 } = {}) {
  const cache = new Map();
  const c = {
    id, post, prio, pollMs,
    call: (to, data) => post('eth_call', [{ to, data }, 'latest']),
    async read(to, name, args = {}) {
      return sdk.mcDecodeReturn(name, await c.call(to, sdk.mcCalldata(name, args)));
    },
    head: async () => parseInt(await post('eth_blockNumber', []), 16),
    block: (n) => post('eth_getBlockByNumber', [typeof n === 'number' ? '0x' + n.toString(16) : n, false]),
    time: async (n = 'latest') => Number((await c.block(n)).timestamp),
    balance: async (a) => BigInt(await post('eth_getBalance', [a, 'latest'])),
    /** eth_getLogs of {address, topics?} from `from` to the head, `chunk` blocks a request; kept per filter. */
    async logs(filter, from) {
      const key = JSON.stringify([lc(filter.address), filter.topics || null]);
      let k = cache.get(key);
      if (!k || from < k.lo) cache.set(key, (k = { lo: from, hi: from - 1, logs: [] }));
      const head = await c.head();
      const again = Math.max(k.lo, Math.min(k.hi, head) - REORG + 1);
      if (again <= k.hi) {
        k.logs = k.logs.filter((l) => Number(l.blockNumber) < again);
        k.hi = again - 1;
      }
      for (let b = k.hi + 1; b <= head; b += chunk) {
        const e = Math.min(b + chunk - 1, head);
        const got = await post('eth_getLogs', [{ ...filter, fromBlock: '0x' + b.toString(16), toBlock: '0x' + e.toString(16) }]);
        k.logs.push(...got);
        k.hi = e;
      }
      return k.logs.filter((l) => Number(l.blockNumber) >= from);
    },
    async receipt(hash, ms = 300000) {
      for (let t = 0; t <= ms; t += c.pollMs) {
        const r = await post('eth_getTransactionReceipt', [hash]);
        if (r) return r;
        await new Promise((res) => setTimeout(res, c.pollMs));
      }
      throw new Error(`no receipt for ${hash} after ${ms / 1000} s on chain ${id}`);
    },
  };
  return c;
}

/**
 * The card's logic. ctx: {cfg, sdk, signer: {address, signTx?(tx) | sendTx?(chainId, tx)}, post(chainId, method,
 * params), ask(msg, transfer) (the pool worker), seed64() (the words' BIP-39 seed, a fresh copy), say?(line),
 * pollMs?}. Journeys live in `journeys` (this tab's memory only).
 */
export function mcCore(ctx) {
  const { cfg, sdk, ask } = ctx;
  const say = ctx.say || (() => {});
  const SP = spokesOf(cfg);
  const hubCfg = cfg.mc.hub;
  const local = Number(hubCfg.chainId) === 31337;
  const opts = (id) => ({ chunk: Number((SP.find((s) => s.chainId === id) || hubCfg).logChunk || 200), prio: id === Number(hubCfg.chainId) && !local ? 1500000000n : 1000000n, pollMs: ctx.pollMs || 1500 });
  const chains = new Map([...SP.map((s) => s.chainId), Number(hubCfg.chainId)].map((id) => [id, chainOf(sdk, id, (m, p) => ctx.post(id, m, p), opts(id))]));
  const ch = (id) => chains.get(Number(id));
  const hub = ch(hubCfg.chainId);
  const other = (s) => SP.find((x) => x.chainId !== s.chainId);
  const spoke = (id) => SP.find((s) => s.chainId === Number(id));
  const T = sdk.mcPilot().topics;
  const me = () => sdk.checksumAddress(ctx.signer.address);
  const journeys = [];
  const timings = [];
  let next = null; // the first unused journey index, once found
  const sel = (sig) => sdk.keccak256('0x' + ascii(sig)).slice(0, 10);

  // ---- sends
  async function send(c, to, data, label, { gas, value = 0n } = {}) {
    const from = me();
    let hash;
    if (ctx.signer.signTx) {
      const [nonce, blk] = await Promise.all([c.post('eth_getTransactionCount', [from, 'pending']), c.block('latest')]);
      let g = gas;
      if (!g) {
        try {
          g = (BigInt(await c.post('eth_estimateGas', [{ from, to, data, value: '0x' + value.toString(16) }])) * 5n) / 4n + 20000n;
        } catch (e) {
          throw new Error(`${label}: the chain refuses it (${String(e.message || e).slice(0, 300)})`);
        }
      }
      const base = BigInt(blk.baseFeePerGas || 0);
      const tx = { chainId: c.id, nonce: String(BigInt(nonce)), maxPriorityFeePerGas: String(c.prio), maxFeePerGas: String(2n * base + c.prio), gas: String(g), to, value: String(value), data };
      const signed = await ctx.signer.signTx(tx);
      const got = await c.post('eth_sendRawTransaction', [signed.raw]);
      if (lc(got) !== lc(signed.hash)) throw new Error(`${label}: the node names another transaction (${got})`);
      hash = signed.hash;
    } else {
      hash = await ctx.signer.sendTx(c.id, { from, to, data, value: '0x' + value.toString(16), gas: gas ? '0x' + BigInt(gas).toString(16) : undefined });
    }
    say(`${label}: sent ${hash}`);
    const rc = await c.receipt(hash);
    if (rc.status !== '0x1') throw new Error(`${label}: reverted on chain ${c.id} (${hash})`);
    return rc;
  }
  const logsAt = (rc, addr) => rc.logs.filter((l) => lc(l.address) === lc(addr));
  const decoded = (l) => {
    try {
      return sdk.mcDecodeLog(l.topics, l.data);
    } catch {
      return undefined;
    }
  };

  // ---- the journey's p00l key in the worker
  async function open(J, s) {
    const name = `j${J.j}-${s.chainId}`;
    const c = ch(s.chainId);
    const { from } = logFrom(s, await c.head());
    const seed = journeyPoolSeed(sdk, J.seed);
    const r = await ask({ cmd: 'open', name, seed, chainId: s.chainId, pool: s.pool, birthday: from }, [seed.buffer]);
    if (r.setup && r.setup.queries !== 46) throw new Error(`this build's pool module proves with ${r.setup.queries} queries, not P2's 46: these p00ls refuse its proofs`);
    const logs = (await c.logs({ address: s.pool }, from)).map((l) => ({ blockNumber: l.blockNumber, topics: l.topics, data: l.data }));
    const g = await ask({ cmd: 'ingest', name, logs });
    return { name, state: g.state };
  }
  const close = (name) => ask({ cmd: 'close', name }).catch(() => {});

  /** The route notes of journey J on its destination (the source outbox's Exited logs), its p00l's spends read. */
  async function routeNotes(J) {
    const d = await open(J, J.dst);
    try {
      const sc = ch(J.src.chainId);
      const { from } = logFrom(J.src, await sc.head());
      const logs = await sc.logs({ address: J.src.outbox, topics: [T.exited, word(J.dst.chainId)] }, from);
      const r = await ask({ cmd: 'mcIngestRoute', name: d.name, logs: logs.map((l) => ({ blockNumber: l.blockNumber, topics: l.topics, data: l.data })), srcChainId: J.src.chainId, srcOutbox: J.src.outbox });
      return { name: d.name, route: r.route, logs };
    } catch (e) {
      await close(d.name);
      throw e;
    }
  }

  // ---- a route's terms (the CLI's plan_send)
  const terms = new Map();
  async function routeTerms(src, asset) {
    const key = `${src.chainId}/${asset}`;
    if (terms.has(key)) return terms.get(key);
    const c = ch(src.chainId);
    const dst = other(src);
    const [decimals, dens, ids, route, open, decimalsDst] = await Promise.all([
      c.read(src.tokens[asset], 'decimals'), c.read(src.outbox, 'denominations', { assetIndex: asset }), c.read(src.pool, 'assetIds'),
      c.read(src.outbox, 'routeOf', { destChainId: dst.chainId }), c.read(src.outbox, 'exitsOpen'), ch(dst.chainId).read(dst.tokens[asset], 'decimals')]);
    if (lc(route.destPool) !== lc(dst.pool)) throw new Error(`the route's destination p00l is ${route.destPool}, not this build's ${dst.pool}: not sent`);
    const min = BigInt(await c.read(src.pool, 'minDeposit', { assetId: ids[asset] }));
    const t = { src, dst, asset, symbol: ASSETS[asset], decimals: Number(decimals), decimalsDst: Number(decimalsDst), denominations: dens.map(BigInt).filter((x) => x > 0n),
      srcAssetId: Number(ids[asset]), dstAssetId: Number(route.dstAssetIds[asset]), open: !!open, min, messenger: route.messenger };
    terms.set(key, t);
    return t;
  }

  /** What a send of `value` needs and what the visitor holds: {ok, why, ...}. */
  async function plan(srcId, asset, value) {
    const t = await routeTerms(spoke(srcId), asset);
    const v = BigInt(value);
    const carry = BigInt(sdk.mcCarryFee(String(v), '1'));
    const deposit = v + carry > t.min ? v + carry : t.min;
    const sc = ch(t.src.chainId);
    const dc = ch(t.dst.chainId);
    const [ethSrc, ethDst, held] = await Promise.all([sc.balance(me()), dc.balance(me()), sc.read(t.src.tokens[asset], 'balanceOf', { who: me() })]);
    const p = { ...t, value: v, carry, deposit, ethSrc, ethDst, held: BigInt(held) };
    const amt = (x) => `${fmtUnits(x, t.decimals)} ${t.symbol}`;
    p.why = !t.open ? `Exits are paused on ${t.src.name} (the hub's switch).`
      : !t.denominations.includes(v) ? `${amt(v)} is not a denomination of this route; it takes ${t.denominations.map(amt).join(', ')}.`
        : ethSrc === 0n ? `You have no ETH on ${t.src.name} for the gas of the deposit and the exit.`
          : p.held < deposit ? `You hold ${amt(p.held)} on ${t.src.name}; this send needs ${amt(deposit)} (the amount and its carry fee of ${amt(carry)}).` : '';
    p.warn = ethDst === 0n ? `You have no ETH on ${t.dst.name} yet: the claim there needs a little.` : '';
    return p;
  }

  /** A spend's two parts: part 1, part1State read, part 2 with it (the CLI's mc_p2::spend). */
  async function spend(J, what, c, pool, out, want) {
    const checked = sdk.mcCheckSpend(out, c.id, pool);
    // What part 1 names is what this tab asked for: who sends part 2, where the value goes, and an exit's route.
    const bad = [];
    if (lc(checked.executor) !== lc(me())) bad.push(`executor ${checked.executor}`);
    if (lc(checked.recipient) !== lc(want.recipient)) bad.push(`recipient ${checked.recipient}`);
    if (want.withdraw0 !== undefined && BigInt(checked.withdraw0) !== BigInt(want.withdraw0)) bad.push(`withdraw0 ${checked.withdraw0}`);
    if (!!checked.exit !== !!want.exit) bad.push(checked.exit ? 'an exit' : 'no exit');
    else if (want.exit && (Number(checked.exit.destChainId) !== want.exit.destChainId || lc(checked.exit.destPool) !== lc(want.exit.destPool))) bad.push(`the route to ${checked.exit.destChainId} ${checked.exit.destPool}`);
    if (bad.length) throw new Error(`the ${what}'s part 1 names ${bad.join(', ')}, not what this tab asked: stopped before sending`);
    J[what] = { proveMs: out.proveMs, totalMs: out.totalMs, part1Bytes: out.split.part1Bytes, part2Bytes: out.split.part2Bytes };
    timings.push({ what, chainId: c.id, proveMs: out.proveMs, totalMs: out.totalMs });
    say(`${what}: proven and verified in this tab in ${(out.proveMs / 1000).toFixed(1)} s (P2 STARK; part 1 ${out.split.part1Bytes} B, part 2 ${out.split.part2Bytes} B); its public values are the SDK's`);
    const rc1 = await send(c, pool, out.split.calldata1, `${what} part 1`);
    const begun = logsAt(rc1, pool).map(decoded).find((e) => e && e.event === 'TransactBegun');
    if (!begun) throw new Error(`${what} part 1 left no TransactBegun`);
    const state = sdk.mcDecodeReturn('part1State', await c.call(pool, sdk.mcCalldata('part1State', { part1: out.split.calldata1, extHash: checked.extHash })));
    if ((await c.time()) > Number(begun.until)) throw new Error(`${what}: part 1's lock passed before part 2; send again (a new proof)`);
    const part2 = sdk.mcWithState(out.split.calldata2, state);
    let gas;
    try {
      gas = (BigInt(await c.post('eth_estimateGas', [{ from: me(), to: pool, data: part2 }])) * 5n) / 4n + 20000n;
    } catch {
      gas = PART2_GAS;
    }
    const rc2 = await send(c, pool, part2, `${what} part 2`, { gas });
    Object.assign(J[what], { part1: rc1.transactionHash, part2: rc2.transactionHash, part1Gas: Number(rc1.gasUsed), part2Gas: Number(rc2.gasUsed), block: Number(rc2.blockNumber), time: await c.time(Number(rc2.blockNumber)) });
    return rc2;
  }

  /** Deposit (when the journey's key holds no note to spend) and exit: a new journey, or resuming J. */
  async function sendJourney(srcId, asset, value, J0) {
    const p = await plan(srcId, asset, value);
    if (p.why) throw new Error(p.why);
    if (next === null) await find();
    const J = J0 || { j: next, seed: null, src: p.src, dst: p.dst, asset, symbol: p.symbol, decimals: p.decimals, value: p.value, carry: p.carry };
    if (!J0) {
      const s64 = ctx.seed64();
      J.seed = journeySeed(sdk, s64, J.j);
      s64.fill(0);
      J.id = `${p.src.kind === 'op' ? 'b2a' : 'a2b'}-${J.seed.slice(2, 10)}`;
      journeys.push(J);
      next += 1;
    }
    const c = ch(p.src.chainId);
    say(`journey ${J.id}: ${fmtUnits(p.value, p.decimals)} ${p.symbol} from ${p.src.name} to ${p.dst.name}`);
    let s = await open(J, p.src);
    try {
      const have = (s.state.notes || []).filter((n) => n.spendable && n.asset === p.srcAssetId).reduce((a, n) => a + BigInt(n.value), 0n);
      if (have < p.value + p.carry) {
        const allowance = BigInt(await c.read(p.src.tokens[asset], 'allowance', { owner: me(), spender: p.src.pool }));
        if (allowance < p.deposit) await send(c, p.src.tokens[asset], sdk.mcCalldata('approve', { spender: p.src.pool, value: String(p.deposit) }), 'approve');
        const note = await ask({ cmd: 'mcDepositNote', name: s.name, asset: p.srcAssetId, amount: String(p.deposit), rseed: depositRseed(sdk, J.seed) });
        const rc = await send(c, p.src.pool, sdk.mcCalldata('deposit', { assetId: p.srcAssetId, amount: String(p.deposit), p: note.p, ciphertext: note.ciphertext }), 'deposit');
        const dep = logsAt(rc, p.src.pool).map(decoded).find((e) => e && e.event === 'Deposited');
        if (!dep) throw new Error('the deposit left no Deposited');
        const ours = await ask({ cmd: 'commitment', asset: dep.assetId, amount: String(p.deposit), p: note.p, leaf: dep.leafIndex });
        if (BigInt(ours.cm) !== BigInt(dep.commitment)) throw new Error('the p00l\'s deposit commitment is not the wallet module\'s: stopped before the exit');
        J.deposit = { tx: rc.transactionHash, leafIndex: dep.leafIndex };
        await close(s.name);
        s = await open(J, p.src);
      }
      const root = s.state.root;
      const onchain = await c.read(p.src.pool, 'currentRoot');
      if (!root || BigInt(root.root) !== BigInt(onchain.root)) throw new Error('this tab\'s root of the source p00l is not the p00l\'s current root (a log missing): try again');
      const request = { asset: p.srcAssetId, value: String(p.value), carryFee: String(p.carry), outbox: p.src.outbox, destChainId: p.dst.chainId, destPool: p.dst.pool,
        destAsset: p.dstAssetId, executor: me(), deadline: (await c.time()) + DEADLINE_S };
      say('exit: proving in this tab (a P2 STARK; about a second natively, longer in a browser)');
      const { out } = await ask({ cmd: 'mcExit', name: s.name, request });
      const rc = await spend(J, 'exit', c, p.src.pool, out, { recipient: p.src.outbox, withdraw0: p.value + p.carry, exit: { destChainId: p.dst.chainId, destPool: p.dst.pool } });
      const ex = logsAt(rc, p.src.outbox).map(decoded).find((e) => e && e.event === 'Exited');
      if (!ex) throw new Error('the exit left no Exited');
      Object.assign(J.exit, { leafIndex: ex.leafIndex, value: ex.value, carryFee: ex.carryFee });
      say(`exit: route leaf ${ex.leafIndex} toward ${p.dst.name}`);
    } finally {
      await close(s.name);
    }
    await read(J);
    return J;
  }

  /** Finds this tab's journeys again from the words: indexes 0, 1, … until one with no note on either p00l. */
  async function find() {
    const s64 = ctx.seed64();
    try {
      for (let j = 0; j < MAX_JOURNEYS; j++) {
        const seed = journeySeed(sdk, s64, j);
        let seen = false;
        for (const src of SP) {
          const probe = { j, seed };
          const s = await open(probe, src);
          await close(s.name);
          const dep = (s.state.notes || []).find((n) => BigInt(n.value) > 0n);
          if (!dep) continue;
          seen = true;
          if (journeys.some((x) => x.j === j)) break;
          const asset = (await ch(src.chainId).read(src.pool, 'assetIds')).findIndex((id) => Number(id) === dep.asset);
          const J = { j, seed, id: `${src.kind === 'op' ? 'b2a' : 'a2b'}-${seed.slice(2, 10)}`, src, dst: other(src), asset, symbol: ASSETS[asset], found: true };
          const t = await routeTerms(src, asset);
          J.decimals = t.decimals;
          const r = await routeNotes(J);
          await close(r.name);
          const note = r.route.notes[0];
          if (note) {
            const l = r.logs.map((x) => ({ x, e: decoded(x) })).find(({ e }) => e && e.event === 'Exited' && e.leafIndex === note.leaf);
            J.value = BigInt(note.value);
            J.exit = { leafIndex: note.leaf, block: l ? Number(l.x.blockNumber) : null, time: l ? await ch(src.chainId).time(Number(l.x.blockNumber)) : null, part2: l ? l.x.transactionHash : null };
            if (note.spent) J.claim = { spent: true };
          } else {
            const v = t.denominations.find((d) => d + BigInt(sdk.mcCarryFee(String(d), '1')) === BigInt(dep.value));
            J.value = v || BigInt(dep.value);
            J.carry = v ? BigInt(sdk.mcCarryFee(String(v), '1')) : 0n;
            J.deposit = { leafIndex: dep.leaf, resume: !dep.spent };
          }
          journeys.push(J);
          break;
        }
        if (!seen) {
          next = j;
          break;
        }
      }
      if (next === null) next = MAX_JOURNEYS;
    } finally {
      s64.fill(0);
    }
    journeys.sort((a, b) => a.j - b.j);
    for (const J of journeys) if (J.exit) await read(J).catch((e) => (J.error = String(e.message || e)));
    return journeys;
  }

  // ---- where a journey stands (the CLI's `read`)
  async function findPush(J) {
    if (J.push && J.push.tx) return;
    const sc = ch(J.src.chainId);
    const from = J.scanSrc || J.exit.block || logFrom(J.src, await sc.head()).from;
    const logs = await sc.logs({ address: J.src.outbox, topics: [T.rootPushed, word(J.dst.chainId)] }, from);
    for (const l of logs) {
      const e = decoded(l);
      if (!e || e.event !== 'RootPushed' || !(e.leafCount > J.exit.leafIndex)) continue;
      const rc = await sc.receipt(l.transactionHash);
      const t = await routeTerms(J.src, J.asset);
      const msg = logsAt(rc, t.messenger).map(decoded).find((m) => m && (m.event === 'OpMessage' || m.event === 'ArbMessage'));
      if (!msg) throw new Error('the push receipt has no L2 -> L1 message of the route\'s messenger');
      J.push = { tx: l.transactionHash, block: Number(l.blockNumber), time: await sc.time(Number(l.blockNumber)), leafCount: msg.rootMsg.leafCount, pusher: msg.rootMsg.pusher,
        msgHash: msg.rootMsg.msgHash, rootMsg: msg.rootMsg, data: msg.event === 'OpMessage' ? msg.withdrawal.data : msg.message.data, op: msg.event === 'OpMessage' ? { withdrawal: msg.withdrawal, withdrawalHash: msg.withdrawalHash } : null, arb: msg.event === 'ArbMessage' ? msg.message : null };
      return;
    }
    J.scanSrc = (await sc.head()) + 1;
  }

  async function forwardedAt(J) {
    if (J.forward && J.forward.time) return J.forward.time;
    const from = J.scanHub || Number(hubCfg.fromBlock || 0);
    const logs = await hub.logs({ address: hubCfg.P00lHubL1, topics: [T.forwarded, J.push.msgHash] }, from);
    if (logs[0]) {
      J.forward = { tx: logs[0].transactionHash, time: await hub.time(Number(logs[0].blockNumber)) };
      return J.forward.time;
    }
    return undefined;
  }

  async function opProof(J) {
    const portal = (await hub.read(hubCfg.P00lHubL1, 'spokeOf', { chainId: J.src.chainId })).l1Receiver;
    for (const w of [hubCfg.operator, me()]) {
      const r = await hub.read(portal, 'provenWithdrawals', { withdrawalHash: J.push.op.withdrawalHash, submitter: w });
      if (BigInt(r.disputeGameProxy) !== 0n) return { portal, who: w, game: r.disputeGameProxy, at: Number(r.timestamp) };
    }
    return { portal };
  }
  const num = async (to, sig) => Number(BigInt(await hub.call(to, sel(sig))));

  async function read(J) {
    const d = ch(J.dst.chainId);
    const reads = { srcKind: J.src.srcKind, dstChainId: J.dst.chainId, now: await d.time() };
    if (J.claim && (J.claim.part2 || J.claim.spent)) {
      reads.claimed = true;
    } else if (J.exit && J.exit.leafIndex !== undefined) {
      if (J.exit.time) reads.exitedAt = J.exit.time;
      const route = (await d.read(J.dst.inbox, 'inboxRouteOf', { srcChainId: J.src.chainId })).route;
      J.route = route;
      const st = await d.read(J.dst.inbox, 'inboxStateOf', { route });
      reads.delivered = st.leafCount > J.exit.leafIndex;
      if (reads.delivered) {
        const f = await d.read(J.dst.pool, 'currentForeignRoot', { route });
        reads.foreignAt = Number(f.at);
        reads.claimDelay = Number(await d.read(J.dst.pool, 'claimDelay'));
        reads.ringStep = Number(await d.read(J.dst.pool, 'ringStep'));
      } else {
        await findPush(J);
        if (J.push && J.push.tx) {
          reads.pushedAt = J.push.time;
          const at = Number(await hub.read(hubCfg.P00lHubL1, 'arrivedAt', { msgHash: J.push.msgHash }));
          if (at > 0) {
            reads.hubArrivedAt = at;
            const fw = await forwardedAt(J);
            if (fw) reads.forwardedAt = fw;
          } else if (J.src.kind === 'op' && !local) {
            const pr = await opProof(J);
            if (pr.game) {
              reads.provenAt = pr.at;
              reads.gameStatus = await num(pr.game, 'status()').catch(() => undefined);
              reads.gameCreatedAt = await num(pr.game, 'createdAt()').catch(() => undefined);
              reads.gameResolvedAt = await num(pr.game, 'resolvedAt()').catch(() => undefined);
              reads.maturityDelay = await num(pr.portal, 'proofMaturityDelaySeconds()').catch(() => 0);
              reads.finalityDelay = await num(pr.portal, 'disputeGameFinalityDelaySeconds()').catch(async () => {
                const asr = '0x' + strip(await hub.call(pr.portal, sel('anchorStateRegistry()'))).slice(24);
                return num(asr, 'disputeGameFinalityDelaySeconds()').catch(() => 0);
              });
              J.proof = pr;
            }
          }
        }
      }
    } else {
      J.status = { phase: 'started', actor: 'you', next: J.deposit && J.deposit.resume ? 'the exit (send again to go on)' : 'the deposit and the exit', eta: null, source: 'this tab', doItMyself: [] };
      return J.status;
    }
    for (const k of Object.keys(reads)) if (reads[k] === undefined) delete reads[k];
    J.reads = reads;
    J.status = sdk.mcStatus(reads);
    return J.status;
  }

  /** The claim of J's route note under the carried root, paid out to the visitor's 0x on the destination. */
  async function claim(J) {
    const st = await read(J);
    if (st.phase !== 'claimable') throw new Error(`not claimable yet: ${st.next}${st.eta ? ` (earliest ${utc(st.eta)})` : ''}`);
    const d = ch(J.dst.chainId);
    const r = await routeNotes(J);
    try {
      const note = r.route.notes.find((n) => n.leaf === J.exit.leafIndex) || r.route.notes[0];
      if (!note) throw new Error(`no route note of this journey among the ${r.route.leaves} leaves of ${J.src.name} -> ${J.dst.name}`);
      if (note.spent) throw new Error('this journey is claimed already');
      const f = await d.read(J.dst.pool, 'currentForeignRoot', { route: J.route });
      const request = { recipient: me(), executor: me(), deadline: (await d.time()) + DEADLINE_S, foreignRoot: word(f.root), rootIndex: word(f.rootIndex), leaf: note.leaf };
      say('claim: proving in this tab (a P2 STARK)');
      const { out } = await ask({ cmd: 'mcClaim', name: r.name, request });
      await spend(J, 'claim', d, J.dst.pool, out, { recipient: me(), withdraw0: note.value, exit: null });
      say(`claim: ${fmtUnits(note.value, J.decimals)} ${J.symbol} paid to ${me()} on ${J.dst.name}`);
    } finally {
      await close(r.name);
    }
    await read(J);
    return J;
  }

  /** Do it yourself: push (the route root, from the source), forward (the hub, to an OP-chain destination),
   * finalize (the OP portal, once proven and mature). Executing an Arbitrum message is the CLI's (p00r mc execute). */
  async function diy(J, step) {
    if (step === 'push') {
      await findPush(J);
      if (J.push && J.push.tx) return say(`push: a push already covers leaf ${J.exit.leafIndex} (${J.push.tx})`);
      const t = await routeTerms(J.src, J.asset);
      const gas = Math.max(300000, Number((await ch(J.src.chainId).read(J.src.outbox, 'routeOf', { destChainId: J.dst.chainId })).minGas));
      await send(ch(J.src.chainId), J.src.outbox, sdk.mcCalldata('push', { destChainId: J.dst.chainId, beneficiary: me(), gasLimit: gas }), 'push');
      J.scanSrc = undefined;
      void t;
    } else if (step === 'forward') {
      await findPush(J);
      if (!J.push || !J.push.data) throw new Error('no push covers this journey yet');
      if (J.dst.kind === 'arb') throw new Error('forwarding to Arbitrum pays a retryable ticket the tab does not price: p00r mc forward');
      const sp = await hub.read(hubCfg.P00lHubL1, 'spokeOf', { chainId: J.dst.chainId });
      await send(hub, hubCfg.P00lHubL1, sdk.mcCalldata('forward', { message: J.push.data, forwarder: me(), gasLimit: Math.max(800000, Number(sp.minGas)) /* VP-01: a three-asset first root needs ~653k */, maxSubmissionCost: '0', maxFeePerGas: '0' }), 'forward');
    } else if (step === 'finalize') {
      if (local) throw new Error('on the local anvils the OP portal is a mock: the house relay finalizes');
      if (J.src.kind !== 'op') throw new Error('finalize is Base Sepolia\'s step; from Arbitrum: p00r mc execute');
      await findPush(J);
      const pr = await opProof(J);
      if (!pr.who) throw new Error('not proven yet: the house proves it once a dispute game covers the push');
      await send(hub, pr.portal, sdk.mcCalldata('opFinalizeExternal', { withdrawal: J.push.op.withdrawal, submitter: pr.who }), 'finalize');
    } else if (step === 'execute') {
      throw new Error('executing an Arbitrum message needs the rollup\'s confirmed assertion and an outbox proof: p00r mc execute (the CLI)');
    } else throw new Error(`${step}: not a step`);
    return read(J);
  }

  /** The card's line for a journey: phase, who acts, the earliest time. */
  function line(J) {
    const s = J.status;
    if (!s) return `${J.id}: ${J.error || 'not read yet'}`;
    const amt = J.value !== undefined ? `${fmtUnits(J.value, J.decimals)} ${J.symbol}` : J.symbol;
    if (s.phase === 'claimed') return `${J.id}: ${amt} from ${J.src.name} reached ${J.dst.name}: claimed.`;
    if (s.phase === 'claimable') return `${J.id}: ${amt} from ${J.src.name} can be claimed on ${J.dst.name} now.`;
    const eta = s.eta ? ` Earliest ${utc(s.eta)} (in ${ago(Math.max(0, s.eta - (J.reads ? J.reads.now : 0)))}).` : '';
    return `${J.id}: ${amt}, ${J.src.name} to ${J.dst.name}: ${s.phase}. Next: ${s.next} (${s.actor}).${eta}`;
  }

  async function balances() {
    const out = {};
    for (const s of SP) out[s.chainId] = await ch(s.chainId).balance(me());
    return out;
  }

  return { SP, chains, hub, local, journeys, timings, plan, routeTerms, sendJourney, find, read, claim, diy, line, balances, waits: (k) => (local ? WAITS_LOCAL : WAITS[k]), get next() { return next; } };
}

// ------------------------------------------------------------------ the screens

/** The guided card's dynamic parts and the advanced "chains" view. ctx: mcCore's, plus {$, el, workerUrl, onChange}. */
export function mcView(ctx) {
  const { cfg, sdk, $, el } = ctx;
  let worker = null;
  let seq = 0;
  const pending = new Map();
  function ask(msg, transfer = []) {
    const id = ++seq;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      worker.postMessage({ ...msg, id }, transfer);
    }).then((r) => {
      if (!r.ok) throw new Error(r.error);
      return r;
    });
  }
  const lines = [];
  const say = (l) => {
    lines.push(l);
    if (lines.length > 40) lines.shift();
    $('chains-out').textContent = lines.join('\n');
    $('g-mline').textContent = l;
    $('g-mline').hidden = false;
  };
  const core = mcCore({ ...ctx, ask, say });
  const V = { src: core.SP[0].chainId, asset: 0, value: null, plan: null, J: null, busy: false, timer: null };

  async function start() {
    worker = new Worker(ctx.workerUrl('pool-worker.js'), { type: 'module' });
    worker.onmessage = (e) => {
      const p = pending.get(e.data.id);
      if (p) {
        pending.delete(e.data.id);
        p.resolve(e.data);
      }
    };
    worker.onerror = (e) => {
      for (const p of pending.values()) p.reject(new Error(`the pool worker stopped: ${e.message || 'no message'}`));
      pending.clear();
    };
    $('chains-net').textContent = `${cfg.stage} · the multichain p00ls on ${core.SP.map((s) => `${s.name} (${s.chainId})`).join(' and ')}, carried through the hub on ${cfg.mc.hub.name} (${cfg.mc.hub.chainId}) · test assets with no value · P2 STARK proofs made in this tab`;
    fillFrom();
    await fillAmounts();
    say('looking for journeys made earlier with these words (both p00ls)');
    await core.find();
    V.J = core.journeys.filter((J) => !J.status || J.status.phase !== 'claimed').pop() || null;
    say(core.journeys.length ? `found ${core.journeys.length} journey(s) of these words` : 'no journey of these words yet');
    draw();
    poll();
  }

  function fillFrom() {
    $('i-mfrom').replaceChildren(...core.SP.map((s) => el('option', s.name, { value: String(s.chainId) })));
    $('i-mfrom').value = String(V.src);
    $('i-masset').replaceChildren(...ASSETS.map((a, i) => el('option', a, { value: String(i) })));
    $('i-masset').value = String(V.asset);
  }

  async function fillAmounts() {
    const t = await core.routeTerms(core.SP.find((s) => s.chainId === V.src), V.asset);
    $('i-mamount').replaceChildren(...t.denominations.map((d) => el('option', fmtUnits(d, t.decimals), { value: d.toString() })));
    V.value = t.denominations.length ? (t.denominations.map(String).includes(String(V.value)) ? V.value : t.denominations[0].toString()) : null;
    if (V.value) $('i-mamount').value = V.value;
    $('g-mto').textContent = t.dst.name;
    await refreshPlan();
  }

  async function refreshPlan() {
    if (!V.value) return;
    V.plan = await core.plan(V.src, V.asset, V.value);
    const p = V.plan;
    // Gas balances to 6 decimals, rounded down (a wei-exact figure says nothing more here).
    const eth = (x) => `${fmtUnits((BigInt(x) / 10n ** 12n) * 10n ** 12n, 18)} ETH`;
    $('g-mhave').textContent = `you hold ${fmtUnits(p.held, p.decimals)} ${p.symbol}`;
    $('g-meth').textContent = `Gas is your own ETH: ${eth(p.ethSrc)} on ${p.src.name}, ${eth(p.ethDst)} on ${p.dst.name}. The exit needs ETH on the chain it leaves, the claim on the chain it reaches. `
      + `Our faucet pays test ETH on Base Sepolia (84532) only today; for Arbitrum Sepolia, get test ETH from a public Arbitrum Sepolia faucet or bridge some from Ethereum Sepolia. `
      + `Test ${p.symbol} come from the house on request; no faucet pays them yet. The carry fee is ${fmtUnits(p.carry, p.decimals)} ${p.symbol}.`;
    $('g-mwaits').textContent = `The waits: ${core.local ? core.waits(11) : `${core.waits(11)}. And ${core.waits(12)}`}. A guide, never a promise; the line above follows the chains.`;
  }

  function draw() {
    const J = V.J;
    $('g-mclaim').hidden = !(J && J.status && J.status.phase === 'claimable');
    if (J) {
      $('g-mline').textContent = core.line(J);
      $('g-mline').hidden = false;
    }
    const why = V.plan ? V.plan.why : '';
    if (!V.busy) $('g-mgo').disabled = !!why;
    $('g-mwhy').textContent = why || (V.plan ? V.plan.warn : '');
    $('g-mwhy').hidden = !$('g-mwhy').textContent;
    $('g-mlist').replaceChildren(...(core.journeys.length ? core.journeys.map((x) => el('li', core.line(x))) : [el('li', 'Nothing yet.', { class: 'empty' })]));
    table();
    if (ctx.onChange) ctx.onChange();
  }

  function table() {
    const body = $('chains-list').tBodies[0];
    body.replaceChildren();
    for (const J of core.journeys) {
      const s = J.status || {};
      const amt = J.value !== undefined ? `${fmtUnits(J.value, J.decimals)} ${J.symbol}` : J.symbol;
      const steps = el('td', '', { 'data-h': 'do it myself' });
      const can = new Set(s.doItMyself || []);
      if (J.exit && !(J.push && J.push.tx) && s.phase && s.phase !== 'claimed' && !(J.reads && J.reads.delivered)) can.add('push');
      for (const k of ['push', 'forward', 'finalize', 'execute']) {
        if (!can.has(k)) continue;
        steps.append(el('button', k, { type: 'button', 'data-op': k, 'data-j': String(J.j) }));
      }
      if (s.phase === 'claimable') steps.append(el('button', 'claim', { type: 'button', 'data-op': 'claim', 'data-j': String(J.j) }));
      steps.append(el('button', 'read', { type: 'button', 'data-op': 'read', 'data-j': String(J.j) }));
      const tr = el('tr');
      tr.append(el('td', J.id, { 'data-h': 'journey' }), el('td', `${J.src.name} → ${J.dst.name}`, { 'data-h': 'route' }), el('td', amt, { 'data-h': 'amount', class: 'n' }),
        el('td', s.phase || '', { 'data-h': 'phase' }), el('td', s.next ? `${s.next} (${s.actor})` : J.error || '', { 'data-h': 'next' }),
        el('td', s.eta ? utc(s.eta) : '', { 'data-h': 'earliest' }), steps);
      body.append(tr);
    }
    $('chains-list').hidden = core.journeys.length === 0;
    $('chains-raw').textContent = JSON.stringify(core.journeys.map((J) => ({ id: J.id, reads: J.reads, status: J.status, exit: J.exit, push: J.push && { tx: J.push.tx, msgHash: J.push.msgHash, pusher: J.push.pusher }, forward: J.forward, claim: J.claim })), (k, v) => (typeof v === 'bigint' ? v.toString() : v), 1);
  }

  /** Reads every open journey again every 30 s while this tab is open (nothing runs after it closes). */
  function poll() {
    clearTimeout(V.timer);
    V.timer = setTimeout(async () => {
      if (!V.busy) {
        for (const J of core.journeys) if (J.exit && (!J.status || J.status.phase !== 'claimed')) await core.read(J).catch((e) => (J.error = String(e.message || e)));
        draw();
      }
      poll();
    }, ctx.pollEvery || 30000);
  }

  async function busy(f) {
    V.busy = true;
    $('g-mgo').disabled = true;
    try {
      return await f();
    } finally {
      V.busy = false;
      draw();
    }
  }

  const byJ = (j) => core.journeys.find((x) => x.j === Number(j));
  const buttons = {
    async go() {
      return busy(async () => {
        const resume = core.journeys.find((J) => J.deposit && J.deposit.resume && !J.exit && J.src.chainId === V.src && J.asset === V.asset);
        V.J = await core.sendJourney(V.src, V.asset, V.value, resume);
        await refreshPlan();
        return V.J;
      });
    },
    async claim() {
      return busy(async () => core.claim(V.J));
    },
    async find() {
      return busy(async () => core.find());
    },
    async row(e) {
      const b = e.target.closest('button[data-op]');
      if (!b) return null;
      const J = byJ(b.dataset.j);
      return busy(async () => {
        if (b.dataset.op === 'read') return core.read(J);
        if (b.dataset.op === 'claim') return core.claim(J);
        return core.diy(J, b.dataset.op);
      });
    },
    async from() {
      V.src = Number($('i-mfrom').value);
      return busy(fillAmounts);
    },
    async asset() {
      V.asset = Number($('i-masset').value);
      return busy(fillAmounts);
    },
    async amount() {
      V.value = $('i-mamount').value;
      return busy(refreshPlan);
    },
  };
  return { core, start, draw, buttons, V, stop: () => clearTimeout(V.timer) };
}
