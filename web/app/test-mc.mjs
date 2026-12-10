// The multichain card's logic (web/app/mc.js mcCore) against the shared multichain vectors and a stand-in
// for the three chains, in Node. Stage: local testing; no network, no prover (the pool worker is a stand-in
// that answers with the vectors' spends, as the wallet module's output; the real module runs in the e2e).
//
//   node web/app/test-mc.mjs <sdk node pkg>     (crates/p00r-sdk-wasm/build.sh OUT/node)
//
// 1. The pure helpers: the journey seeds (from the words and an index; distinct; the one-time p00l key is
//    64 bytes as the CLI's), the deposit's rseed, the card's mode from the config, Arbitrum's scan start.
// 2. One journey Base Sepolia -> Arbitrum Sepolia on the stand-in: the plan reads the route's terms and
//    refuses a non-denomination; send approves, deposits (the Deposited commitment checked), exits (the
//    request is the CLI's; the spend checked by the SDK and against what was asked; part 1, part1State,
//    part 2 with the state); every transaction signed in the tab with the shared vector's key and sent raw.
// 3. The status from the chains as the CLI reads it: exited (push for you to do), you push (the messenger's
//    message decoded), at the hub, forwarded, delivered, claimable after the claim delay; then the claim is
//    proven, checked and paid to the visitor's own 0x; claimed.
// 4. A spend naming another recipient is refused before anything is sent; a fresh tab with the same words
//    finds the journey again (claimed) and the next free index.
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import * as mc from './mc.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const pkg = process.argv[2];
if (!pkg) throw new Error('usage: node web/app/test-mc.mjs <sdk node pkg dir>');
const sdk = createRequire(import.meta.url)(path.resolve(pkg, 'p00r_sdk_wasm.js'));
const V = JSON.parse(readFileSync(path.join(HERE, '../../crates/p00r-sdk/tests/vectors/mc-v1.json'), 'utf8'));

let n = 0;
async function check(name, f) {
  await f();
  n++;
  console.log(`PASS | ${name}`);
}

const word = (x) => BigInt(x).toString(16).padStart(64, '0');
const wa = (a) => word(BigInt(a));
const lc = (a) => String(a).toLowerCase();
const BASE = 84532;
const ARB = 421614;
const HUB = 11155111;
const P = V.pilot;
const cfg = {
  chainId: BASE, stage: 'private testnet',
  mc: {
    proofs: 'p2',
    hub: { ...P[HUB], chainId: HUB, name: 'Ethereum Sepolia', rpc: `/rpc/${HUB}`, fromBlock: 10, logChunk: 200 },
    spokes: [
      { ...P[BASE], chainId: BASE, proofs: 'p2', fromBlock: 10, name: 'Base Sepolia', rpc: `/rpc/${BASE}`, logChunk: 200 },
      { ...P[ARB], chainId: ARB, proofs: 'p2', fromBlock: 12297491, fromBlockIsL1: true, fromBlockL2: 10, name: 'Arbitrum Sepolia', rpc: `/rpc/${ARB}`, logChunk: 200 },
    ],
  },
};
const POOL = P[BASE].PrivatePoolV2X;
const OUTBOX = P[BASE].P00lOutbox;
const INBOX = P[BASE].P00lInbox;
const HUBADDR = P[HUB].P00lHubL1;
const MESSENGER = '0x' + '4e'.repeat(20);
const PORTAL = '0x' + '90'.repeat(20);
const TOK = P[BASE].mUSD;
const DENS = [10000000n, 100000000n, 1000000000n];
const ROOT = 7947325258497142772045310339552249662435818196078597061748627510549636607284n;

// ---- the visitor's key: the shared vector's (a public fixture); it signs every transaction here
const key = sdk.TabKey.fromEntropy(Uint8Array.from(Buffer.from(V.tx.secret.slice(2), 'hex')));
const ME = key.address();
assert.equal(ME, V.sender);
const sent = new Map(); // hash -> the tx the tab signed
const signer = {
  address: ME,
  signTx: async (tx) => {
    const s = key.signTx(tx);
    sent.set(s.hash, tx);
    return s;
  },
};

// ---- the vectors' spends, as the wallet module would answer (the stand-in proof; the e2e runs the real one)
const spendOf = (params) => {
  const plan = sdk.mcPlanSpend(params);
  return { plan, out: { split: { calldata1: plan.part1, calldata2: plan.part2, part1Bytes: (plan.part1.length - 2) / 2, part2Bytes: (plan.part2.length - 2) / 2 },
    publicValues: plan.publicValues.map(Number), extHash: plan.extHash, proveMs: 1, totalMs: 2 } };
};
const EXIT = spendOf(V.spends[0].params);
const CLAIM = spendOf({ ...V.spends[2].params, recipient: ME });
const CLAIM_ELSEWHERE = spendOf(V.spends[2].params); // pays 0x7777…: not what the tab asks

// ---- the three chains
const SEL = {};
const sel = (name, args = {}) => (SEL[name] = sdk.mcCalldata(name, args).slice(0, 10));
sel('decimals'); sel('denominations', { assetIndex: 0 }); sel('assetIds'); sel('routeOf', { destChainId: 1 }); sel('exitsOpen');
sel('minDeposit', { assetId: 1 }); sel('balanceOf', { who: ME }); sel('allowance', { owner: ME, spender: ME }); sel('currentRoot');
sel('inboxStateOf', { route: 1 }); sel('currentForeignRoot', { route: 1 }); sel('claimDelay'); sel('ringStep');
sel('arrivedAt', { msgHash: '0x' + '00'.repeat(32) }); sel('spokeOf', { chainId: 1 }); sel('provenWithdrawals', { withdrawalHash: '0x' + '00'.repeat(32), submitter: ME });
sel('approve', { spender: ME, value: '1' }); sel('push', { destChainId: 1, beneficiary: ME, gasLimit: 1 });
SEL.deposit = sdk.mcCalldata('deposit', { assetId: 1, amount: '1', p: '1' }).slice(0, 10);
SEL.part1State = sdk.mcCalldata('part1State', { part1: EXIT.plan.part1, extHash: EXIT.plan.extHash }).slice(0, 10);
const bytesAnswer = (h) => {
  const b = h.slice(2);
  return '0x' + word(32) + word(b.length / 2) + b.padEnd(Math.ceil(b.length / 64) * 64, '0');
};
const withUntil = (log, until) => ({ ...log, data: log.data.slice(0, 2 + 128) + word(until) + log.data.slice(2 + 192) });

class Chain {
  constructor(id) {
    Object.assign(this, { id, n: 100, t: 1765000000, times: new Map([[100, 1765000000]]), logs: [], rcs: new Map(), nonce: 0, allowance: 0n,
      arrived: 0, foreign: null, delivered: 0, claimed: false, calls: [] });
  }
  mine(hash, logs) {
    this.n += 1;
    this.t += 2;
    this.times.set(this.n, this.t);
    const blockNumber = '0x' + this.n.toString(16);
    const rc = { transactionHash: hash, blockNumber, status: '0x1', gasUsed: '0x7a120', logs: logs.map((l, i) => ({ ...l, blockNumber, transactionHash: hash, logIndex: '0x' + i.toString(16) })) };
    this.logs.push(...rc.logs);
    this.rcs.set(hash, rc);
    return rc;
  }
  warp(s) {
    this.t += s;
    this.n += 1;
    this.times.set(this.n, this.t);
  }
}
const C = { [BASE]: new Chain(BASE), [ARB]: new Chain(ARB), [HUB]: new Chain(HUB) };
const dec = (l) => sdk.mcDecodeLog(l.topics, l.data);
const LOG = V.logs;
const EXITED = { ...LOG.exited, address: OUTBOX };
const LEAF = dec(EXITED).leafIndex;

function call(c, to, data) {
  const s = data.slice(0, 10);
  c.calls.push(s);
  const t = lc(to);
  const ids = c.id === BASE ? P[BASE].assetIds : P[ARB].assetIds;
  if (s === SEL.decimals) return '0x' + word(6);
  if (s === SEL.denominations) return '0x' + DENS.map(word).join('');
  if (s === SEL.assetIds) return '0x' + [...ids, 0].map(word).join('');
  if (s === SEL.routeOf && t === lc(OUTBOX)) {
    const dst = c.id === BASE ? ARB : BASE;
    const dids = dst === ARB ? P[ARB].assetIds : P[BASE].assetIds;
    return '0x' + word(dst) + wa(POOL) + wa(INBOX) + word(11) + wa(MESSENGER) + word(200000) + [...dids, 0].map(word).join('');
  }
  if (s === SEL.routeOf && t === lc(INBOX)) return '0x' + word(1) + wa(OUTBOX) + wa(MESSENGER);
  if (s === SEL.exitsOpen) return '0x' + word(1);
  if (s === SEL.minDeposit) return '0x' + word(1000);
  if (s === SEL.balanceOf) return '0x' + word(5000000000n);
  if (s === SEL.allowance) return '0x' + word(c.allowance);
  if (s === SEL.currentRoot) return '0x' + word(ROOT) + word(5);
  if (s === SEL.part1State) return bytesAnswer(c.id === BASE ? EXIT.plan.state : CLAIM.plan.state);
  if (s === SEL.inboxStateOf) return '0x' + word(c.delivered) + word(c.delivered ? c.t : 0) + word(c.delivered ? 1 : 0) + word(0).repeat(8);
  if (s === SEL.currentForeignRoot) return '0x' + word(c.foreign ? c.foreign.root : 0) + word(c.foreign ? c.foreign.rootIndex : 0) + word(c.foreign ? c.foreign.at : 0);
  if (s === SEL.claimDelay) return '0x' + word(600);
  if (s === SEL.ringStep) return '0x' + word(10);
  if (s === SEL.arrivedAt) return '0x' + word(c.arrived);
  if (s === SEL.spokeOf) return '0x' + word(BASE) + wa(OUTBOX) + wa(INBOX) + word(11) + wa(PORTAL) + word(1) + wa(MESSENGER) + word(200000);
  if (s === SEL.provenWithdrawals) return '0x' + word(0) + word(0);
  throw new Error(`the stand-in has no answer for ${s} on ${c.id} at ${to}`);
}

function sendRaw(c, raw) {
  const hash = sdk.keccak256(raw);
  const tx = sent.get(hash);
  assert.ok(tx, 'a raw transaction the tab signed');
  assert.equal(Number(tx.chainId), c.id, 'signed for the chain it is sent to');
  assert.equal(Number(tx.nonce), c.nonce, 'the pending nonce');
  c.nonce += 1;
  const s = tx.data.slice(0, 10);
  if (s === SEL.approve) {
    c.allowance = BigInt('0x' + tx.data.slice(74));
    c.mine(hash, []);
  } else if (s === SEL.deposit) {
    assert.equal(lc(tx.to), lc(POOL));
    c.mine(hash, [{ ...LOG.deposited, address: POOL }]);
  } else if (tx.data === EXIT.plan.part1 || tx.data === CLAIM.plan.part1) {
    c.mine(hash, [withUntil({ ...LOG.transactBegun, address: POOL }, c.t + 600)]);
  } else if (tx.data === EXIT.plan.part2) {
    assert.equal(c.id, BASE);
    c.mine(hash, [EXITED]);
  } else if (tx.data === CLAIM.plan.part2) {
    assert.equal(c.id, ARB);
    c.claimed = true;
    c.mine(hash, []);
  } else if (s === SEL.push) {
    assert.equal(lc(tx.to), lc(OUTBOX));
    c.mine(hash, [{ ...LOG.rootPushed, address: OUTBOX }, { ...LOG.opMessagePassed, address: MESSENGER }]);
  } else throw new Error(`the stand-in does not take ${s}`);
  return hash;
}

function inRange(l, f) {
  const b = Number(l.blockNumber);
  if (b < Number(f.fromBlock) || b > Number(f.toBlock) || lc(l.address) !== lc(f.address)) return false;
  return (f.topics || []).every((t, i) => t === null || lc(l.topics[i] || '') === lc(t));
}

const requests = [];
async function post(id, method, params) {
  const c = C[id];
  requests.push([id, method, method === 'eth_getLogs' ? Number(params[0].fromBlock) : null]);
  switch (method) {
    case 'eth_blockNumber': return '0x' + c.n.toString(16);
    case 'eth_getBlockByNumber': {
      const b = params[0] === 'latest' ? c.n : Number(params[0]);
      return { number: '0x' + b.toString(16), timestamp: '0x' + (c.times.get(b) || c.t).toString(16), baseFeePerGas: '0x3b9aca00' };
    }
    case 'eth_call': return call(c, params[0].to, params[0].data);
    case 'eth_getLogs':
      assert.ok(Number(params[0].toBlock) - Number(params[0].fromBlock) < 200, 'a range of at most logChunk blocks');
      return c.logs.filter((l) => inRange(l, params[0]));
    case 'eth_getBalance': return '0xde0b6b3a7640000';
    case 'eth_getTransactionCount': return '0x' + c.nonce.toString(16);
    case 'eth_estimateGas': return '0x7a1200';
    case 'eth_sendRawTransaction': return sendRaw(c, params[0]);
    case 'eth_getTransactionReceipt': return c.rcs.get(params[0]) || null;
    default: throw new Error(`${method}: not in the stand-in`);
  }
}

// ---- the pool worker's stand-in: the journey key's notes from what the chains hold
const asked = [];
const SEED64 = new Uint8Array(64).fill(7);
function stub(claimOut) {
  const sessions = new Map();
  return async (m) => {
    asked.push(m);
    switch (m.cmd) {
      case 'open':
        assert.equal(m.seed.length, 64);
        sessions.set(m.name, { chainId: m.chainId });
        return { ok: true, address: 'p00rpool1stand-in', setup: { queries: 46 } };
      case 'ingest': {
        const s = sessions.get(m.name);
        const j0 = m.name.startsWith('j0-');
        const dep = j0 && s.chainId === BASE && m.logs.some((l) => dec(l) && dec(l).event === 'Deposited');
        const spent = C[BASE].logs.some((l) => lc(l.topics[0]) === lc(EXITED.topics[0]));
        const notes = dep ? [{ asset: P[BASE].assetIds[0], value: '100100000', leaf: 4, spent, spendable: !spent }] : [];
        if (j0 && s.chainId === ARB && C[ARB].claimed) notes.push({ asset: P[ARB].assetIds[0], value: '0', leaf: 9, spent: false, spendable: false });
        return { ok: true, events: m.logs.length, state: { notes, root: { root: '0x' + word(ROOT), rootIndex: 5 } } };
      }
      case 'mcDepositNote':
        assert.equal(m.rseed.length, 32);
        return { ok: true, p: '0x' + '11'.repeat(31) + '00', ciphertext: 'zero' };
      case 'commitment':
        return { ok: true, cm: '777' };
      case 'mcExit':
        return { ok: true, out: EXIT.out };
      case 'mcIngestRoute': {
        const hit = m.name.startsWith('j0-') && m.logs.some((l) => dec(l) && dec(l).event === 'Exited' && dec(l).leafIndex === LEAF);
        return { ok: true, route: { tag: 1, leaves: m.logs.length, notes: hit ? [{ leaf: LEAF, asset: P[ARB].assetIds[0], value: '100000000', spent: C[ARB].claimed }] : [] } };
      }
      case 'mcClaim':
        return { ok: true, out: claimOut.out };
      case 'close':
        return { ok: true };
      default:
        throw new Error(`the worker stand-in has no ${m.cmd}`);
    }
  };
}
const lines = [];
const core = (claimOut = CLAIM) => mc.mcCore({ cfg, sdk, signer, post, ask: stub(claimOut), seed64: () => SEED64.slice(), say: (l) => lines.push(l), pollMs: 1 });

await check('helpers: journey seeds from the words and an index, the one-time p00l key, the rseed, the mode, Arbitrum\'s scan start', () => {
  const a = mc.journeySeed(sdk, SEED64, 0);
  assert.match(a, /^0x[0-9a-f]{64}$/);
  assert.equal(mc.journeySeed(sdk, SEED64, 0), a, 'deterministic');
  assert.notEqual(mc.journeySeed(sdk, SEED64, 1), a);
  assert.notEqual(mc.journeySeed(sdk, new Uint8Array(64).fill(8), 0), a, 'other words, other journeys');
  const k = mc.journeyPoolSeed(sdk, a);
  assert.equal(k.length, 64);
  assert.equal(mc.hexOf(k.slice(0, 32)), sdk.keccak256('0x' + Buffer.from(mc.POOL_KEY_TAG).toString('hex') + a.slice(2) + '00'), 'the CLI\'s journey_pool_seed, i = 0');
  assert.equal(mc.hexOf(mc.depositRseed(sdk, a)), sdk.keccak256(a + Buffer.from('deposit/rseed').toString('hex')));
  assert.equal(mc.mcMode(cfg), 'p2');
  assert.equal(mc.mcMode({ mc: { ...cfg.mc, proofs: 'stand-in' } }), 'cli');
  assert.equal(mc.mcMode({}), null);
  assert.deepEqual(mc.logFrom({ fromBlock: 12297491, fromBlockIsL1: true }, 336100000), { from: 336100000 - mc.ARB_WINDOW, window: true }, 'never from the L1 number');
  assert.deepEqual(mc.logFrom({ fromBlock: 12297491, fromBlockIsL1: true, fromBlockL2: 336000000 }, 336100000), { from: 336000000, window: false });
  assert.deepEqual(mc.logFrom({ fromBlock: 69187909 }, 69190000), { from: 69187909, window: false });
  assert.equal(mc.fmtUnits(100100000n, 6), '100.1');
  assert.equal(mc.fmtUnits(5n, 18), '0.000000000000000005');
});

const m = core();
let J;
await check('plan: the route\'s denominations and carry fee; a non-denomination is refused', async () => {
  const p = await m.plan(BASE, 0, '100000000');
  assert.equal(p.why, '');
  assert.equal(p.carry, 100000n);
  assert.equal(p.deposit, 100100000n);
  assert.deepEqual(p.denominations, DENS);
  assert.equal(p.dstAssetId, P[ARB].assetIds[0]);
  const q = await m.plan(BASE, 0, '123');
  assert.match(q.why, /0.000123 mUSD is not a denomination of this route; it takes 10 mUSD, 100 mUSD, 1000 mUSD/);
});

await check('send Base Sepolia -> Arbitrum Sepolia: approve, deposit (commitment checked), the exit (the CLI\'s request; checked; part 1, part1State, part 2), signed in the tab', async () => {
  J = await m.sendJourney(BASE, 0, '100000000');
  const ex = asked.find((a) => a.cmd === 'mcExit').request;
  assert.deepEqual(ex, { asset: P[BASE].assetIds[0], value: '100000000', carryFee: '100000', outbox: OUTBOX, destChainId: ARB, destPool: POOL, destAsset: P[ARB].assetIds[0], executor: ME, deadline: ex.deadline });
  assert.ok(ex.deadline > C[BASE].t && ex.deadline <= C[BASE].t + 3600);
  const order = [...sent.values()].map((t) => t.data.slice(0, 10));
  assert.deepEqual(order, [SEL.approve, SEL.deposit, EXIT.plan.part1.slice(0, 10), EXIT.plan.part2.slice(0, 10)]);
  assert.equal([...sent.values()][3].data, EXIT.plan.part2, 'part 2 carries part1State\'s answer');
  assert.equal(J.exit.leafIndex, LEAF);
  assert.equal(J.deposit.leafIndex, 4);
  assert.equal(J.id.slice(0, 4), 'b2a-');
  assert.equal(J.status.phase, 'exited');
  assert.deepEqual(J.status.doItMyself, ['push']);
  assert.ok(lines.some((l) => /public values are the SDK's/.test(l)));
  // Arbitrum's scans start at fromBlockL2, never at the recorded L1 number.
  const arbFrom = requests.filter(([id, mth]) => id === ARB && mth === 'eth_getLogs').map((r) => r[2]);
  assert.ok(arbFrom.length && Math.min(...arbFrom) === 10, `Arbitrum scanned from fromBlockL2: ${Math.min(...arbFrom)}`);
});

await check('status: you push (the messenger\'s message read back), the hub, forwarded, delivered, claimable after the delay', async () => {
  await m.diy(J, 'push');
  assert.equal(J.push.leafCount, 3);
  assert.equal(lc(J.push.pusher), lc(dec(LOG.rootPushed).pusher));
  assert.match(J.push.msgHash, /^0x[0-9a-f]{64}$/);
  assert.equal(J.status.phase, 'pushed');
  C[HUB].arrived = C[HUB].t;
  assert.equal((await m.read(J)).phase, 'at-hub');
  C[HUB].mine('0x' + 'f1'.repeat(32), [{ address: HUBADDR, topics: [sdk.mcPilot().topics.forwarded, J.push.msgHash, '0x' + word(ARB)], data: '0x' + wa(ME) }]);
  assert.equal((await m.read(J)).phase, 'forwarded'); // no-ip-ok: the hub's Forwarded event (a root carried on), not an HTTP header
  C[ARB].delivered = 3;
  C[ARB].foreign = { root: 4964838491n, rootIndex: BigInt(V.spends[2].params.rootIndex), at: C[ARB].t };
  const d = await m.read(J);
  assert.equal(d.phase, 'delivered');
  assert.ok(d.eta >= C[ARB].t + 600);
  await assert.rejects(() => m.claim(J), /not claimable yet/);
  C[ARB].warp(700);
  assert.equal((await m.read(J)).phase, 'claimable');
  assert.match(m.line(J), /can be claimed on Arbitrum Sepolia now/);
});

await check('a claim whose part 1 pays someone else is refused before anything is sent', async () => {
  const other = core(CLAIM_ELSEWHERE);
  other.journeys.push(J);
  const before = sent.size;
  await assert.rejects(() => other.claim(J), /names recipient 0x7777777777777777777777777777777777777777, not what this tab asked: stopped before sending/);
  assert.equal(sent.size, before);
});

await check('claim: the carried root, proven, checked, paid to the visitor\'s 0x on Arbitrum Sepolia; claimed', async () => {
  await m.claim(J);
  const rq = asked.filter((a) => a.cmd === 'mcClaim').pop().request;
  assert.equal(rq.recipient, ME);
  assert.equal(rq.executor, ME);
  assert.equal(rq.leaf, LEAF);
  assert.equal(BigInt(rq.foreignRoot), 4964838491n);
  assert.equal(rq.rootIndex, '0x' + word(V.spends[2].params.rootIndex));
  assert.equal(J.status.phase, 'claimed');
  assert.equal([...sent.values()].pop().data, CLAIM.plan.part2);
  assert.equal(m.timings.length, 2);
});

await check('a tab opened later with the same words finds the journey (claimed) and the next free index', async () => {
  const later = core();
  const js = await later.find();
  assert.equal(js.length, 1);
  assert.equal(js[0].id, J.id);
  assert.equal(js[0].exit.leafIndex, LEAF);
  assert.equal(js[0].value, 100000000n);
  assert.equal(js[0].status.phase, 'claimed');
  assert.equal(later.next, 1);
});

key.free();
console.log(`mc: ${n} of ${n} checks pass`);
