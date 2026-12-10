// The p00ls view (roadmaps C2 and B11; PQ13). Stage: local testing; unaudited.
//
// Loaded by app.js the first time the visitor opens #pools, so the bridge page never fetches it
// or the prover. The pool wallet lives in a worker (pool-worker.js, the pinned pool module):
// keys from the visitor's 24 words (a ZIP 32 registered path), notes found by trial decryption
// of the pool's logs, which this page reads through /rpc, and the hash-based STARK proof of each
// transfer and withdrawal (PrivatePoolV2: no proving key, no trusted setup, about 100 KB, blinded
// so that two proofs of one statement differ). The visitor holds no ETH: a deposit is signed (a
// token permit and the DepositRelay's `Deposit`; the pool computes the note's commitment, no
// proof) and a transfer or withdrawal is proven here, and the house's pool relayer sends them
// (the worker's `pool-relayer`, through this site's /poolrelay/ route; a dev stand-in only in a
// --dev build whose config says transport "dev"), paid in the asset itself. The pool pushes a
// root with every action, so a new note is spendable as soon as the page has read its event: no
// fold keeper, no wait. Nothing is stored; nothing but the signed deposit and the proven
// transaction leaves the tab.
//
// From config.json's `pool`: `fromBlock`, the pool's deploy block (the wallet's birthday: no log
// before it is read; every leaf is needed for the paths); `logChunk`, the blocks per eth_getLogs
// (200 on the Base test network, whose public RPC caps a range at 200 blocks; 10,000 otherwise);
// `relay`, what the relayer charges (its POOLRELAY_PRICES, margin and tip cap, and the gas bound
// per kind from the measured gas; see relayFee).

import { nameIn, resolveName, endingHint, lookalikeNote } from './names.js';

/** Why `amount` of asset `a` cannot move in one spend of `kind` ('withdrawal' | 'transfer'), from
 *  `m` (maxNow's result) and the fee asset `F`; null when it can, or when the max is not known.
 *  Returns { why, fix, max, merge }: `why` the reason in words ("not started: … max now: …");
 *  `fix` the one action that helps: 'merge' ("merge my notes": the fee asset, whose two largest
 *  notes one spend takes, and a third note worth more than the fee) or 'max' (put the max now in
 *  the amount, then the rest note by note: another asset's spend takes one note of it, its other
 *  slot pays the fee, so its notes cannot be merged in this p00l's two-input proofs). Pure: the
 *  card greys its button with it before the press, and canSpend refuses with the same words. */
export function overMax({ amount, m, a, F, kind, fmt }) {
  if (!m || m.why || amount <= m.max) return null;
  const sum = (vs) => vs.reduce((s, v) => s + v, 0n);
  const sym = (v) => `${fmt(v, a.decimals)} ${a.symbol}`;
  const total = sum(m.xs);
  const what = kind === 'withdrawal' ? 'withdraw' : 'send';
  const one = kind === 'withdrawal' ? 'withdrawal' : 'send';
  const over = amount > total ? `${sym(amount)} is more than the ${sym(total)} you hold in this p00l. ` : '';
  let how;
  if (m.f === 0n || a.id === F.id) {
    how = `one ${one} spends at most your two largest ${a.symbol} notes (${sym(sum(m.xs.slice(0, 2)))})${m.f ? `, less the relayer fee of ${sym(m.f)}` : ''}`;
    const small = m.xs.slice(2).filter((v) => v <= m.f);
    if (m.merge) how += `. To move more, "merge my notes" first (it sends ${sym(m.merge)} to yourself inside the p00l for one fee), or ${what} the max now, then the rest`;
    else if (m.xs.length > 2) how += `. Your other ${small.length === 1 ? 'note is' : 'notes are'} no larger than the fee, so ${small.length === 1 ? 'it is' : 'they are'} not worth spending`;
  } else {
    how = `one ${one} of ${a.symbol} spends one ${a.symbol} note (the other slot pays the fee in ${F.symbol}); your largest holds ${sym(m.max)}${m.xs.length > 1 ? `. ${what[0].toUpperCase() + what.slice(1)} the max now, then the rest note by note` : ''}`;
  }
  return { why: `not started: ${over}max now: ${sym(m.max)}: ${how}.`, fix: m.merge > 0n ? 'merge' : m.max > 0n ? 'max' : null, max: m.max, merge: m.merge };
}

export function poolsView(ctx) {
  const { cfg, sdk, rpc, read, word, S, $, el, check, report, dev } = ctx;
  const P = cfg.pool;
  const me = () => S.signer.address;
  const assets = P.assets;
  const byId = (id) => assets.find((a) => a.id === Number(id));
  // The one fee asset (the relayer's POOLRELAY_FEE_ASSET; test zZEC, asset 1, by default): every
  // relayed transfer and withdrawal pays its fee from a note of it in the proof's second slot, so
  // a transfer names no other asset on chain (DECISIONS 2026-12-05).
  const F = byId(P.feeAsset || 1);
  if (!F) throw new Error(`the pool config's fee asset ${P.feeAsset} is not one of its assets`);
  // A previous p00l (config `withdrawOnly`, DECISIONS 2026-12-07): the build kept for the notes
  // still in it. It withdraws only; deposits, sends and swaps go to the current p00l.
  const ONLY_OUT = !!P.withdrawOnly;
  const onlyOut = () => {
    throw new Error('previous p00l (withdraw only): deposits, sends and swaps go to the current p00l');
  };

  // ---------------------------------------------------------------- amounts
  const fmt = (v, dec) => {
    const n = BigInt(v);
    if (dec === 0) return n.toString();
    const s = n.toString().padStart(dec + 1, '0');
    const frac = s.slice(-dec).replace(/0+$/, '');
    return frac ? `${s.slice(0, -dec)}.${frac}` : s.slice(0, -dec);
  };
  // ".25", "0.25", "0,25" and "5." all read: digits on at least one side of the point; a comma
  // is read as the decimal point (as many visitors type it).
  const parse = (text, dec) => {
    const m = /^\s*(\d{0,12})(?:[.,](\d*))?\s*$/.exec(String(text));
    if (!m || !(m[1] || m[2]) || (m[2] || '').length > dec) throw new Error(`"${text}" is not an amount: digits, and at most ${dec} after the point`);
    return BigInt(m[1] || '0') * 10n ** BigInt(dec) + BigInt((m[2] || '').padEnd(dec, '0') || '0');
  };

  // ---------------------------------------------------------------- the worker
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
  const birthday = Number(P.fromBlock || 0);
  const logChunk = Number(P.logChunk || (cfg.chainId === 84532 ? 200 : 10000));
  const W = { info: null, address: null, state: null, last: birthday - 1, friends: new Map(), times: [] };

  async function start() {
    if (worker) return W;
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
    const seed = sdk.seedBytes(S.words.join(' '));
    const r = await ask({ cmd: 'open', name: 'me', seed, chainId: cfg.chainId, pool: P.address, birthday }, [seed.buffer]);
    W.info = r;
    W.address = r.address;
    $('pool-addr').textContent = r.address;
    $('pool-load').textContent = `pool module: ${(r.bytes / 1024).toFixed(0)} KiB, SHA-256 ${r.sha256.slice(0, 16)}… matched the pin; loaded in ${r.loadMs} ms. Proofs: ${r.setup.label}`;
    payFromLink();
    shortCard();
    await sync();
    return W;
  }

  /** A second pool wallet in the worker, from fresh words (the gate's recipient). */
  async function friend(name) {
    const words = sdk.seedWords(crypto.getRandomValues(new Uint8Array(32)));
    const seed = sdk.seedBytes(words);
    const r = await ask({ cmd: 'open', name, seed, chainId: cfg.chainId, pool: P.address, birthday }, [seed.buffer]);
    W.friends.set(name, { address: r.address, last: birthday - 1 });
    return r.address;
  }

  async function logsSince(from) {
    const to = parseInt(await rpc('eth_blockNumber'), 16);
    if (to < from) return { logs: [], to: from - 1 };
    // In chunks of fixed size from the pool's deploy block, as every visitor asks (public RPCs
    // cap a range; Base: 200 blocks).
    const logs = [];
    for (let b = from; b <= to; b += logChunk) {
      const e = Math.min(b + logChunk - 1, to);
      logs.push(...(await rpc('eth_getLogs', [{ address: P.address, fromBlock: '0x' + b.toString(16), toBlock: '0x' + e.toString(16) }])));
    }
    return { logs: logs.map((l) => ({ blockNumber: l.blockNumber, topics: l.topics, data: l.data })), to };
  }

  /** Reads the pool's new logs and hands them to the worker; returns the wallet's state. One
   * read at a time, so no log reaches a wallet twice. */
  let syncing = Promise.resolve();
  function sync(name = 'me') {
    const next = syncing.then(() => syncOnce(name));
    syncing = next.catch(() => {});
    return next;
  }
  async function syncOnce(name) {
    const rec = name === 'me' ? W : W.friends.get(name);
    const { logs, to } = await logsSince(rec.last + 1);
    const r = await ask({ cmd: 'ingest', name, logs });
    rec.last = to;
    if (name === 'me') {
      W.state = r.state;
      await render();
    }
    return r.state;
  }

  async function onChain(a) {
    return BigInt(sdk.decodeWord(await read(a.token, 'balanceOf', { owner: me() })));
  }

  async function render() {
    const st = W.state;
    if (!st) return;
    const rows = [];
    for (const a of assets) {
      const inPool = st.balance[a.id] || '0';
      const now = st.spendable[a.id] || '0';
      const mine = S.signer ? await onChain(a) : 0n;
      const tr = el('tr');
      tr.append(el('td', a.symbol, { 'data-h': 'asset' }), el('td', fmt(inPool, a.decimals), { 'data-h': 'in the pool', class: 'n' }),
        el('td', fmt(now, a.decimals), { 'data-h': 'spendable now', class: 'n' }), el('td', fmt(mine, a.decimals), { 'data-h': 'your EVM address', class: 'n' }));
      rows.push(tr);
    }
    $('pool-assets').tBodies[0].replaceChildren(...rows);
    showMax().catch((e) => {
      $('pool-max').textContent = `max now: not known (${e.message || e})`;
    });
    const f = st.root;
    $('pool-tot').replaceChildren(
      ...[['notes found', `${st.notes.filter((n) => !n.spent && n.value !== '0').length} unspent of ${st.notes.length}`],
        ['notes checked', String(st.outputsScanned)],
        ['notes in the pool', f ? `${f.size} (root ${f.root.slice(0, 10)}…)` : 'none yet'],
        ['read to block', String(st.lastBlock)]].map(([k, v]) => {
        const d = el('div');
        d.append(el('span', k), el('b', v));
        return d;
      }),
    );
  }

  // ---------------------------------------------------------------- sending through the house
  const relayer = P.relayer;
  const devRelay = P.transport === 'dev';
  if (devRelay && !(dev && dev.pool)) throw new Error('this config names the dev stand-in for the pool relayer, which only a --dev build has');
  /** The invite code in the pools' field, checked as the relayer and the desk check it (4 to 64
   * characters, A-Z a-z 0-9 - _); a pasted invitation link gives its code. `who`: for the message. */
  function inviteCode(who) {
    const t = $('i-pcode').value.trim();
    const u = String(t).normalize('NFKC').replace(/[\u200B-\u200D\u2060\uFEFF]/g, '');
    const re = /p[0o]{2}r-([0-9a-f]{32})(?![0-9a-f])/i;
    const m = u.match(re) || u.replace(/\s/g, '').match(re);
    const code = m ? `p00r-${m[1].toLowerCase()}` : (/#r=/.test(t) && sdk.faucetCode(t)) || t;
    if (!code) throw new Error(`${who} needs your invite code: the one from your invitation (p00r-…)`);
    if (code.length < 4 || code.length > 64 || !/^[A-Za-z0-9_-]+$/.test(code)) {
      throw new Error(`that is not an invite code (${code.length} characters there): the code from your invitation is p00r- and 32 characters 0-9 and a-f; not your pool address or your EVM address`);
    }
    return code;
  }

  /** Sends through the house's pool relayer; returns the receipt and the milliseconds from the
   * request to the receipt. */
  async function relay(to, data, what) {
    const t = performance.now();
    let rc;
    if (devRelay) {
      rc = await dev.pool.relay(to, data, what);
    } else {
      const code = inviteCode('the pool relayer');
      const r = await fetch('/poolrelay/v1/pool/relay', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ v: 1, code, to, data }) });
      const j = await r.json().catch(() => ({}));
      if (j.error === 'bad_code') throw new Error('the pool relayer did not accept that code: use the invite code from your invitation');
      if (!r.ok || !j.ok) throw new Error(`the pool relayer refused the ${what}: ${j.error || r.status}${j.tag ? ` (tag ${j.tag})` : ''}`);
      rc = await ctx.receipt(j.tx);
    }
    if (rc.status !== '0x1') throw new Error(`the ${what} was sent but reverted on chain (${rc.transactionHash})`);
    return { rc, ms: Math.round(performance.now() - t) };
  }

  /** The P2 split pool (`PrivatePoolV2Split`, DECISIONS 2026-12-07): a P2 spend is over the
   * 131,072-byte transaction limit, so the relayer sends it in two transactions, part 1 then
   * part 2, from one request. While it works, the page watches part 1 land (the pool's
   * `lockedUntil(nullifier)`, selector 0x7cd78b02, turns non-zero) to show the step. */
  async function relaySplit(r, what, out) {
    if (devRelay) throw new Error('the split pool needs the worker relayer (POOL_RELAY=worker): the dev stand-in sends one transaction');
    const t = performance.now();
    const s = r.split;
    out(`${what}: step 1 of 2: the relayer checks both halves of the proof, then sends part 1 (${s.part1Bytes.toLocaleString('en')} B of proof, ${((s.calldata1.length - 2) / 2).toLocaleString('en')} B of calldata: the header, the out-of-domain check and ${s.lower} of ${s.queries} queries), which locks your note for 30 blocks`);
    const code = inviteCode('the pool relayer');
    const req = fetch('/poolrelay/v1/pool/relay', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ v: 1, code, to: P.address, data: s.calldata1, data2: s.calldata2 }) });
    let done = false;
    const watch = (async () => {
      const data = '0x7cd78b02' + BigInt(r.args.nullifiers[0]).toString(16).padStart(64, '0');
      while (!done) {
        const until = BigInt(await rpc('eth_call', [{ to: P.address, data }, 'latest']).catch(() => '0x0'));
        if (until > 0n) {
          out(`${what}: step 2 of 2: part 1 landed (the note is locked through block ${until}); the relayer sends part 2 (${s.part2Bytes.toLocaleString('en')} B of proof: the other ${s.queries - s.lower} queries), which spends it`);
          return true;
        }
        await new Promise((res) => setTimeout(res, 500));
      }
      return false;
    })();
    const resp = await req;
    const j = await resp.json().catch(() => ({}));
    done = true;
    const seen = await watch;
    if (j.error === 'bad_code') throw new Error('the pool relayer did not accept that code: use the invite code from your invitation');
    if (!resp.ok || !j.ok) throw new Error(`the pool relayer refused the ${what}: ${j.error || resp.status}${j.tx1 ? ` after part 1 (${j.tx1}; your note is free again after 30 blocks)` : ''}${j.tag ? ` (tag ${j.tag})` : ''}`);
    const rc1 = await ctx.receipt(j.tx1);
    const rc = await ctx.receipt(j.tx);
    if (rc1.status !== '0x1' || rc.status !== '0x1') throw new Error(`the ${what} was sent but a part reverted on chain (${j.tx1}, ${j.tx})`);
    if (!seen) out(`${what}: step 2 of 2: part 1 landed in block ${parseInt(rc1.blockNumber, 16)}; part 2 sent`);
    out(`${what}: part 1 in block ${parseInt(rc1.blockNumber, 16)} (${parseInt(rc1.gasUsed, 16).toLocaleString('en')} gas), part 2 in block ${parseInt(rc.blockNumber, 16)} (${parseInt(rc.gasUsed, 16).toLocaleString('en')} gas)`);
    return { rc, rc1, ms: Math.round(performance.now() - t) };
  }

  /** The pool's root in ring slot `i` (`roots(uint256)`, selector 0xc2b40ae4), read through /rpc. */
  async function chainRoot(i) {
    const data = '0xc2b40ae4' + BigInt(i).toString(16).padStart(64, '0');
    return rpc('eth_call', [{ to: P.address, data }, 'latest']);
  }

  /** After an action: reads its event so the new notes are spendable (the pool pushed a root with
   * it; there is no fold to wait for), and checks that the root computed in the worker from the
   * pool's leaves is the one the pool keeps in that ring slot. Returns the state and the ms. */
  async function folded(out) {
    const t = performance.now();
    const st = await sync();
    if (st.root) {
      const onChain = await chainRoot(st.root.rootIndex);
      if (BigInt(onChain) !== BigInt(st.root.root)) throw new Error(`the root computed in this tab from the pool's leaves (${st.root.root.slice(0, 12)}…) is not the pool's root in slot ${st.root.rootIndex} (${onChain.slice(0, 12)}…): read the pool's logs again from its deploy block`);
    }
    const ms = Math.round(performance.now() - t);
    if (ms > 2500) out(`the pool's new notes read after ${(ms / 1000).toFixed(0)} s`);
    return { st, ms };
  }

  const latest = () => rpc('eth_getBlockByNumber', ['latest', false]);
  const deadline = async (s) => Number((await latest()).timestamp) + s;

  /** The relayer's fee for a `kind` ('deposit' | 'transfer' | 'withdrawal') of asset `a`, in its
   * base units. The relayer (the worker's poolrelay.rs) refuses a fee under
   * gas x (2 x base fee + tip) x price x (1 + margin) / 10^18, with its eth_estimateGas, its tip
   * (at most MAX_TIP_WEI) and its POOLRELAY_PRICES entry (base units per ETH). The page asks that
   * with a fixed gas bound per kind (above the measured gas) and `headroomBps` over it, as a
   * base fee may rise before the relayer prices it. A price is a nominal test ratio for assets
   * with no value, set by the house; there is no oracle. */
  async function relayFee(a, kind) {
    const R = P.relay;
    if (!R) return BigInt((P.fees && P.fees[a.symbol]) || 0); // the dev stand-in takes what the config says
    const perEth = BigInt(R.pricePerEth[a.symbol] || 0);
    if (perEth === 0n) throw new Error(`the pool relayer has no price for ${a.symbol}`);
    const gas = BigInt(R.gas[kind]);
    const perGas = 2n * BigInt((await latest()).baseFeePerGas) + BigInt(R.tipWei || 0);
    const num = gas * perGas * perEth * BigInt(10000 + R.marginBps) * BigInt(10000 + (R.headroomBps || 0));
    const den = 10n ** 18n * 10n ** 8n;
    return (num + den - 1n) / den;
  }

  // ---------------------------------------------------------------- the four actions
  async function faucet(a, amount) {
    if (!(dev && dev.pool)) throw new Error('test assets come from the faucet with your code (B4a); the dev stand-in runs only in a local test');
    return dev.pool.faucet(a.token, me(), amount);
  }

  async function deposit(a, amount, out) {
    if (ONLY_OUT) onlyOut();
    const owner = me();
    const f = await relayFee(a, 'deposit');
    const note = await ask({ cmd: 'depositNote', name: 'me', asset: a.id, amount: String(amount) });
    let nonce;
    for (;;) {
      nonce = BigInt('0x' + [...crypto.getRandomValues(new Uint8Array(6))].map((b) => b.toString(16).padStart(2, '0')).join(''));
      if (!(sdk.decodeSmall(await read(P.depositRelay, 'relayNonceUsed', { owner, nonce: String(nonce) }), 8))) break;
    }
    const dl = await deadline(3600);
    const value = String(amount + f);
    const permit = { owner, spender: P.depositRelay, value, nonce: sdk.decodeWord(await read(a.token, 'permitNonce', { owner })), deadline: String(dl) };
    const psig = await S.signer.signTypedData('Permit', { domain: { name: a.name, chainId: cfg.chainId, verifyingContract: a.token }, message: permit });
    const dep = { owner, pool: P.address, assetId: a.id, amount: String(amount), fee: String(f), p: note.p, ciphertext: note.ciphertext, executor: relayer, nonce: String(nonce), deadline: String(dl) };
    const req = { domain: { chainId: cfg.chainId, verifyingContract: P.depositRelay }, message: dep };
    const dsig = await S.signer.signTypedData('Deposit', req);
    const ours = sdk.typedDataDigest('Deposit', req);
    const theirs = sdk.decodeBytes32(await read(P.depositRelay, 'relayDigestOf', { deposit: dep }));
    out(`signed: a permit for the DepositRelay and a Deposit (digest ${ours.slice(0, 18)}…; the relay's digestOf agrees: ${ours === theirs}); relayer fee ${fmt(f, a.decimals)} ${a.symbol}`);
    const data = sdk.calldata('depositFor', { deposit: dep, sig: dsig, permit: { value, deadline: String(dl), sig: psig } });
    const { rc, ms } = await relay(P.depositRelay, data, 'deposit');
    // The pool computed the note's commitment from the public asset and amount and our P: the
    // same commitment as the worker's, for the leaf index in the pool's Deposited event.
    const DEPOSITED = '0x5e3c3eafd3caa96f7a574f5bf9a527e03765b7731d8dd1d4ef39c1c7343c46a6';
    const ev = rc.logs.find((l) => l.address.toLowerCase() === P.address.toLowerCase() && l.topics[0] === DEPOSITED);
    let cmAgrees = false;
    if (ev) {
      const cmOnChain = '0x' + ev.data.slice(2 + 64, 2 + 128);
      const leaf = parseInt(ev.data.slice(2 + 128, 2 + 192), 16);
      const { cm } = await ask({ cmd: 'commitment', asset: a.id, amount: String(amount), p: note.p, leaf });
      cmAgrees = BigInt(cm) === BigInt(cmOnChain);
    }
    out(`deposit: mined in block ${parseInt(rc.blockNumber, 16)}, ${parseInt(rc.gasUsed, 16).toLocaleString('en')} gas paid by the house, ${(ms / 1000).toFixed(1)} s from the request to the receipt; the pool's commitment ${cmAgrees ? 'equals' : 'is NOT'} the tab's`);
    return { rc, ms, fee: f, digestAgrees: ours === theirs, cmAgrees };
  }

  async function prove(request, out, what) {
    await sync();
    out(`proving the ${what} in this tab…`);
    const r = await ask({ cmd: 'transact', name: 'me', request });
    W.times.push({ what, proveMs: r.proveMs, totalMs: r.totalMs });
    out(`${what}: STARK proof in ${(r.proveMs / 1000).toFixed(2)} s (verified here first), ${((r.calldata.length - 2) / 2).toLocaleString('en')} bytes of calldata, spending note(s) at leaf ${r.spends.join(' and ')}`);
    return r;
  }

  /** The browser-made proof is blinded: the same transfer request, proven twice in the worker
   * with the same notes' randomness (one statement), gives two different proofs. Nothing is sent. */
  async function blindCheck(a, amount, to) {
    await sync();
    const request = { asset: a.id, amount: String(amount), to, executor: relayer, fee: '0', validAfter: 0, deadline: await deadline(3600) };
    return ask({ cmd: 'blindCheck', name: 'me', request });
  }

  /** The wallet's unspent notes of asset `a` (values, base units). */
  const notesOf = (st, a) => st.notes.filter((n) => !n.spent && n.asset === a.id && n.value !== '0').map((n) => BigInt(n.value));

  /** A transfer of `amount` of `a` (not the fee asset) that leaves change in `a` needs a whole
   * small fee note (between the fee and twice it), as a 2-in/2-out proof has no third output for
   * the fee note's change. Makes one when there is none: a transfer of the fee asset to this
   * wallet, 1.5 times the fee. Returns that transfer, or null. */
  async function feeNoteFor(a, amount, f, out, what) {
    const st = await sync();
    const fs = notesOf(st, F);
    if (!fs.some((v) => v >= f)) throw new Error(`no ${F.symbol} note in your pool wallet: every relayer fee is paid in ${F.symbol}, so deposit a little ${F.symbol} first`);
    if (what !== 'transfer' || notesOf(st, a).includes(amount) || fs.some((v) => v >= f && v <= 2n * f)) return null;
    out(`a fee note first: ${fmt((f * 3n) / 2n, F.decimals)} ${F.symbol} sent to yourself inside the pool (your transfer leaves change in ${a.symbol}, so its fee is a whole small ${F.symbol} note)`);
    const made = await transact(F, (f * 3n) / 2n, { to: W.address }, out, 'transfer');
    await folded(out);
    return made;
  }

  async function transact(a, amount, extra, out, what) {
    const f = await relayFee(F, what);
    const made = f > 0n && a.id !== F.id ? await feeNoteFor(a, amount, f, out, what) : null;
    const request = { asset: a.id, amount: String(amount), executor: relayer, fee: String(f), feeAsset: F.id, maxFee: String(2n * f), validAfter: 0, deadline: await deadline(3600), ...(P.split ? { split: true } : {}), ...extra };
    const r = await prove(request, out, what);
    const fee = BigInt(r.fee);
    out(`${what}: relayer fee ${fmt(fee, F.decimals)} ${F.symbol}, paid from your ${F.symbol} note in the pool (the calldata names ${r.args.slotAssets.filter((x) => x).map((x) => byId(x).symbol).join(' and ') || 'no asset'})`);
    // The worker's calldata: PrivatePoolV2.transact(TxArgs, ExtData) with the STARK proof; on the
    // split pool, transactPart1 and transactPart2 with its two halves.
    const { rc, rc1, ms } = P.split ? await relaySplit(r, what, out) : await relay(P.address, r.calldata, what);
    const gas = parseInt(rc.gasUsed, 16) + (rc1 ? parseInt(rc1.gasUsed, 16) : 0);
    out(`${what}: mined in block ${parseInt(rc.blockNumber, 16)}, ${gas.toLocaleString('en')} gas paid by the house${rc1 ? ' (both parts)' : ''}, ${(ms / 1000).toFixed(1)} s from the request to the receipt`);
    // `fees`: everything this action paid the relayer in the fee asset, the fee note's own transfer included.
    return { r, rc, rc1, gas, ms, fee, feeAsset: F, made, fees: fee + (made ? made.fees : 0n), relays: 1 + (made ? made.relays : 0) };
  }

  const transfer = async (a, amount, to, out) => {
    if (ONLY_OUT) onlyOut();
    return transact(a, amount, { to }, out, 'transfer');
  };
  const withdraw = (a, amount, out) => transact(a, amount, { recipient: me() }, out, 'withdrawal');

  // ---------------------------------------------------------------- what one spend can move
  // The worker's plan (p00r-pool-wasm `plan`) spends at most two notes: the fee asset (or any
  // asset when there is no fee) from its two largest notes, less the fee; another asset from one
  // note of it, with the fee from a separate fee-asset note. Checked here before any proving.
  const desc = (vs) => [...vs].sort((x, y) => (y > x ? 1 : y < x ? -1 : 0));
  const sum = (vs) => vs.reduce((s, v) => s + v, 0n);
  /** `kind` 'withdrawal' | 'transfer'. Returns { max, f, xs, why, merge }: `why` a plain reason
   * nothing can move now (or ''), `merge` the amount a send-to-self of the two largest notes
   * moves when that raises the max (a third note worth more than the fee), else 0n. */
  async function maxNow(a, kind, fresh = true) {
    const st = fresh ? await sync() : W.state;
    if (!st) return { max: 0n, f: 0n, xs: [], why: 'the p00l is still being read', merge: 0n };
    const f = await relayFee(F, kind);
    const xs = desc(notesOf(st, a));
    const r = { max: 0n, f, xs, why: '', merge: 0n };
    if (!xs.length) return { ...r, why: noteFirst(a), none: true };
    if (f === 0n || a.id === F.id) {
      const two = sum(xs.slice(0, 2));
      r.max = two > f ? two - f : 0n;
      if (!r.max) r.why = `your ${a.symbol} notes (${fmt(two, a.decimals)}) do not cover the relayer fee of ${fmt(f, F.decimals)} ${F.symbol}`;
      if (xs.length > 2 && xs[2] > f && two > f) r.merge = two - f;
      return r;
    }
    const fs = desc(notesOf(st, F));
    if (!fs.length || fs[0] < f) {
      const has = fs.length ? `your largest ${F.symbol} note holds ${fmt(fs[0], F.decimals)}` : `you have no ${F.symbol} note in this p00l`;
      return { ...r, feeNote: true, why: `the relayer fee is paid in ${F.symbol}: it needs one ${F.symbol} note of at least ${fmt(f, F.decimals)}, and ${has}${ONLY_OUT ? ', and this previous p00l takes no deposits' : `. Deposit a little ${F.symbol} first`}` };
    }
    r.max = xs[0];
    return r;
  }
  /** What a send, withdrawal or swap of `a` needs first while the p00l holds no note of it
   * (the founder's test of 2026-12-08: "not started: no pUSD note in this p00l"). */
  function noteFirst(a) {
    if (ONLY_OUT) return `you have no ${a.symbol} note in this p00l, and this previous p00l takes no deposits`;
    const fee = a.id === F.id ? '' : `, and a little ${F.symbol} beside it: every send, withdrawal and swap pays the relayer's fee from a ${F.symbol} note in the p00l`;
    return `deposit first: press "sign the deposit" (step 2) with ${a.symbol}${fee}. This p00l holds no ${a.symbol} note of yours yet`;
  }
  /** Why a send, withdrawal or swap waits, from the notes last read (no network): '' when it can
   * be tried. Greys those buttons, with the reason, in the advanced steps and the guided card. */
  let spendBlock = '';
  function spendWhy() {
    return spendBlock;
  }
  /** Refuses `amount` of `a` before any proving, with the reason in words. */
  async function canSpend(a, amount, kind) {
    const m = await maxNow(a, kind);
    if (m.why) throw new Error(`not started: ${m.why}`);
    if (amount <= m.max) {
      if (kind === 'transfer' && a.id !== F.id && m.f > 0n && !m.xs.includes(amount)) {
        // Change in the asset: the fee is a whole small fee note, made first when there is none.
        const fs = desc(notesOf(W.state, F));
        if (!fs.some((v) => v >= m.f && v <= 2n * m.f) && sum(fs.slice(0, 2)) < (m.f * 5n) / 2n) throw new Error(`not started: this send leaves change in ${a.symbol}, so its fee is a whole small ${F.symbol} note; making one costs ${fmt((m.f * 5n) / 2n, F.decimals)} ${F.symbol} and your two largest ${F.symbol} notes hold ${fmt(sum(fs.slice(0, 2)), F.decimals)}`);
      }
      return m;
    }
    throw new Error(overMax({ amount, m, a, F, kind, fmt }).why);
  }
  /** `amount` of the asset picked over what one spend of `kind` moves now, from the max the card
   *  last drew (no network): overMax's { why, fix, max, merge }, or null. */
  function overNow(amount, kind) {
    const a = selected();
    if (!lastMax || lastMax.asset !== a.id || !lastMax.ms[kind]) return null;
    return overMax({ amount, m: lastMax.ms[kind], a, F, kind, fmt });
  }
  /** The max of each kind showMax last drew, for overNow: { asset, ms: { withdrawal, transfer } }. */
  let lastMax = null;
  /** The "max now" line beside the amount, and the merge button when merging raises the max. */
  async function showMax() {
    const a = selected();
    const kinds = ONLY_OUT ? ['withdrawal'] : ['withdrawal', 'transfer'];
    // From the state just read (render runs inside sync, so no sync here).
    const ms = await Promise.all(kinds.map((k) => maxNow(a, k, false)));
    lastMax = { asset: a.id, ms: Object.fromEntries(kinds.map((k, i) => [k, ms[i]])) };
    const lo = ms.reduce((x, m) => (m.max < x.max ? m : x));
    // No note of the asset, or no fee note: the buttons that spend wait, with the reason.
    spendBlock = lo.none || lo.feeNote ? lo.why.replace(/^./, (c) => c.toUpperCase()) + '.' : '';
    for (const id of ['b-ptransfer', 'b-pwithdraw', 'b-pquote']) {
      if (!document.getElementById(id)) continue;
      if (spendBlock) $(id).disabled = true;
      else if ($(id).dataset.held) $(id).disabled = false;
      if (spendBlock) $(id).dataset.held = '1';
      else delete $(id).dataset.held;
      ctx.why && ctx.why(id, spendBlock);
    }
    if (ctx.onSpendWhy) ctx.onSpendWhy(spendBlock);
    $('pool-max').textContent = lo.why ? `max to ${ONLY_OUT ? 'withdraw' : 'send or withdraw'} now: 0 (${lo.why})` : `max to ${ONLY_OUT ? 'withdraw' : 'send or withdraw'} now: ${fmt(lo.max, a.decimals)} ${a.symbol} in one ${ONLY_OUT ? 'withdrawal' : 'spend'} (a deposit takes what your EVM address holds)`;
    // A fee note too small is the one stop a tester cannot read their way out of: offer the deposit that fixes it.
    $('b-pfeenote').hidden = ONLY_OUT || !(lo.why && /relayer fee is paid in/.test(lo.why));
    $('b-pmax').hidden = !lo.max;
    $('b-pmax').dataset.v = fmt(lo.max, a.decimals);
    $('b-pmerge').hidden = !(ms[ms.length - 1].merge > 0n);
    return lo;
  }
  /** "add tzZEC for fees": selects the fee asset and 0.2 of it for a deposit (about seven relayer fees). */
  function bFeeNote() {
    const sel = $('i-passet');
    const fa = [...sel.options].find((o) => byId(o.value) === F);
    if (fa) { sel.value = fa.value; sel.dispatchEvent(new Event('change')); }
    $('i-pamount').value = '0.2';
    $('b-pdeposit').scrollIntoView({ block: 'center' });
    $('b-pdeposit').focus();
  }
  function bMax() {
    if ($('b-pmax').dataset.v) $('i-pamount').value = $('b-pmax').dataset.v;
  }
  /** "merge my notes": the two largest notes of the fee asset sent to this wallet in one note,
   * through the transfer path (allowed in a withdraw-only build: it moves nothing out of the
   * wallet). */
  async function bMerge() {
    const a = selected();
    const out = lines('pool-out');
    const m = await maxNow(a, 'transfer');
    if (!m.merge) throw new Error(`nothing to merge: ${a.symbol} ${m.xs.length < 3 ? 'has at most two notes, and one spend already takes both' : 'notes past the two largest are no larger than the fee'}`);
    out(`merge my notes: ${fmt(m.merge, a.decimals)} ${a.symbol} to yourself inside the p00l (your two largest ${a.symbol} notes become one, for a relayer fee of ${fmt(m.f, F.decimals)} ${F.symbol})`);
    await transact(a, m.merge, { to: W.address }, out, 'transfer');
    await folded(out);
    await showMax();
    out(`merged: ${$('pool-max').textContent}`);
  }

  // ---------------------------------------------------------------- the S0 swap desk (B5c)
  // A demo swap of test assets with no value, on a test network: the house quotes a pair from
  // its price feeds (a stale or missing price refuses), the visitor sends A to the house's pool
  // address by an ordinary private transfer, and the house sends B back the same way. Two
  // transfers, not one atomic swap: the visitor trusts the house for the second leg.
  const deskOn = !!P.swap && !ONLY_OUT;
  async function desk(body) {
    const code = inviteCode('the swap desk');
    let r;
    try {
      r = await fetch('/swapdesk/v1/swap', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ v: 1, code, ...body }) });
    } catch (x) {
      throw Object.assign(new Error(`the swap desk did not answer (${x.message || x})`), { code: 'desk_down', detail: '' });
    }
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.ok) {
      const e = new Error(`the swap desk refused: ${j.error || r.status}${j.detail ? ` (${j.detail})` : ''}`);
      // No answer of its own (the site's route answered for it: 502, 504): the desk is down.
      e.code = j.error || (r.status >= 500 ? 'desk_down' : String(r.status));
      e.detail = j.detail || '';
      throw e;
    }
    return j;
  }

  /** A quote for `amount` base units of `a` into `b`; throws with `code` on a refusal. */
  async function quote(a, b, amount, out) {
    const { quote: q } = await desk({ op: 'quote', from: a.symbol, to: b.symbol, amountIn: String(amount), payTo: W.address });
    // B5f: the second source's name and age when it agreed (never its number), or "unchecked".
    const chk = (c) => (!c ? '' : typeof c === 'string' ? ` (${c})` : ` (checked against ${c.source}, ${c.ageSecs} s old)`);
    const src = q.prices.map((p) => `${p.asset} ${p.usd} USD from ${p.source}${p.ageSecs === null ? '' : `, ${p.ageSecs} s old`}${chk(p.check)}`).join('; ');
    out(`quote: ${q.in} ${q.from} for ${q.out} ${q.to} (spread ${(q.spreadBps / 100).toFixed(2)}%, about ${q.usd} USD); ${src}; valid until block time ${q.expires}${q.attribution ? `. ${q.attribution}` : ''}`);
    return q;
  }

  /** Asks the desk to pay for the visitor's payment `tx`. The payment has already left the
   * wallet, so a desk that has not read it yet (or does not answer) is asked again for about a
   * minute; past that, or on any other refusal, the stop says what went where and what to do. */
  async function settle(a, q, tx, out) {
    const waits = [3, 5, 8, 10, 10, 10, 10];
    for (let i = 0; ; i++) {
      try {
        return await desk({ op: 'settle', quote: q.id, tx });
      } catch (e) {
        const again = ['desk_down', 'chain_unavailable', 'tx_not_found', 'payment_not_found'].includes(e.code);
        if (!again || i >= waits.length) {
          const why = REFUSED[e.code] ? `${REFUSED[e.code]} (${e.code})` : e.code || e.message;
          throw Object.assign(new Error(`your ${q.in} ${a.symbol} reached the house (transaction ${tx}), but the desk has not confirmed its payout of ${q.out} ${q.to}: ${why} Keep this page open: the ${q.to} shows in your p00l wallet once it lands. If it has not within a few minutes, tell the project with that transaction; a payment the desk could not settle is paid back by hand.`), { paid: true });
        }
        out(`the desk has not confirmed your payment yet (${e.code}): asking again in ${waits[i]} s`);
        await new Promise((res) => setTimeout(res, waits[i] * 1000));
      }
    }
  }

  /** What a page around the view may follow (the guided p00ls card): `quoted(q, secsLeft)` once
   * the desk quoted (secsLeft: the quote's time left by the chain's clock), `settled(s)` once the
   * house's payout landed. Display only: the swap runs the same without them. */
  const hooks = {};

  // Quote first (the founder's decision of 2026-12-09: "we could quote before swapping, so user
  // knows the price"): one press asks the desk and shows its quote, a second press pays that very
  // quote, never a second one. `held` is the quote shown and not yet paid: { q, a, b, amount, pre,
  // left }. A new amount, asset or pair drops it (dropQuote; app.js calls it on every change).
  let held = null;
  const heldQuote = () => held;
  function dropQuote() {
    held = null;
  }
  /** The quote's seconds left by the chain's clock (the latest block's time), 0 once expired. */
  async function secsLeft(q) {
    return Math.max(0, q.expires - Number((await latest()).timestamp));
  }

  /** The quote press: the fee note (when the payment needs one), then the desk's quote, held to be
   * paid by `swap`. The fee note comes before the quote, so the quote's time is the payment's. */
  async function quoteFirst(a, b, amount, out) {
    held = null;
    const f0 = await relayFee(F, 'transfer');
    const pre = f0 > 0n && a.id !== F.id ? await feeNoteFor(a, amount, f0, out, 'transfer') : null;
    const q = await quote(a, b, amount, out);
    const left = await secsLeft(q);
    held = { q, a, b, amount, pre, left };
    if (hooks.quoted) hooks.quoted(q, left);
    return held;
  }

  /** The whole swap: send A to the house at the quote, settle, wait for the house's B to fold.
   * `Q` is a quote from quoteFirst (the quote shown); without one it is asked here first (the
   * L-22 gate's own calls). A quote expired by the chain's clock is refused before anything is
   * proven or sent. On the split p00l the visitor's payment and the house's payout each land in
   * two parts (the settle names part 2, where the payment's outputs are; the desk answers with
   * both of its parts). */
  async function swap(a, b, amount, out, landed = () => {}, Q = null) {
    const t = performance.now();
    if (Q) {
      if (Q.a.id !== a.id || Q.b.id !== b.id || Q.amount !== amount) throw new Error('not sent: the quote shown is for another amount or pair. Get a new quote.');
      const left = await secsLeft(Q.q);
      if (!left) {
        if (held === Q) held = null;
        throw new Error(`not sent: the quote expired before the press (its time, block time ${Q.q.expires}, has passed on the chain). Nothing was sent. Get a new quote.`);
      }
      out(`paying the quote shown: ${Q.q.in} ${Q.q.from} for ${Q.q.out} ${Q.q.to}, ${left} s left by the chain's clock`);
    } else Q = await quoteFirst(a, b, amount, out);
    // A quote is paid once: the next swap asks for a new one.
    if (held === Q) held = null;
    const { q, pre } = Q;
    const sent = await transfer(a, BigInt(q.amountIn), q.house, out);
    if (pre) Object.assign(sent, { made: sent.made || pre, fees: sent.fees + pre.fees, relays: sent.relays + pre.relays });
    out(`paid the house; waiting for its payout of ${q.out} ${q.to}${P.split ? ' (two parts on the split p00l)' : ''}`);
    const s = await settle(a, q, sent.rc.transactionHash, out);
    const rc1 = s.tx1 ? await ctx.receipt(s.tx1) : null;
    const rc = await ctx.receipt(s.tx);
    if (rc.status !== '0x1' || (rc1 && rc1.status !== '0x1')) throw new Error(`the house's payment reverted (${s.tx1 ? `${s.tx1}, ` : ''}${s.tx})`);
    const where = rc1 ? `in two parts, blocks ${parseInt(rc1.blockNumber, 16)} and ${parseInt(rc.blockNumber, 16)}` : `block ${parseInt(rc.blockNumber, 16)}`;
    out(`the house sent ${fmt(s.amount, b.decimals)} ${s.asset} back by a private transfer${s.late ? ' (your payment landed after the quote expired: paid back in the asset you sent)' : ''}, ${where}`);
    if (hooks.settled) hooks.settled(s);
    landed(s);
    const f = await folded(out);
    return { q, sent, settle: s, rc, rc1, st: f.st, foldMs: f.ms, ms: Math.round(performance.now() - t) };
  }


  // ---------------------------------------------------------------- short p00l addresses (version 5)
  // DECISIONS 2026-12-07 (an internal record). A short p00l address carries the
  // classical keys and a 32-byte hash of the ML-KEM-768 key; the key itself comes from the
  // P00lKeyRegistry (config.json's `keyRegistry`: published once as event data) or from a payment
  // link, and the pool module checks it against that hash before anything is encrypted to it.
  // Note encryption stays hybrid post-quantum (ML-KEM-768 + X25519): a key that does not match is
  // refused, never replaced by X25519 alone. A plain 0x address receives at the p00l address it
  // registered; an unregistered one can only receive a public withdrawal.
  const KR = cfg.keyRegistry ? sdk.checksumAddress(cfg.keyRegistry) : null;
  // p00rnames (config.json `names`): "send to" also takes LABEL.ENDING.
  const NAMES = cfg.names && cfg.names.registry && sdk.namesLabelhash
    ? { net: { chainId: cfg.chainId, registry: sdk.checksumAddress(cfg.names.registry) }, endings: (cfg.names.endings || ['p00r']).map((e) => String(e).toLowerCase()) }
    : null;
  const KEY_OF = '0xfa073d76'; // keyOf(address) -> (bytes32 addrHash, uint64 publishedBlock, uint64 nonce)
  const PUBLISHED_AT = '0xf7473ff4'; // publishedAt(bytes32) -> uint64
  const KEY_PUBLISHED = '0x41f6c567ca1f4f5733e739b1bb30eb96cfcbe9456c4381d4332509e987e5def9'; // KeyPublished(bytes32,bytes32,bytes32,bytes32,bytes)
  const ZERO32 = '0x' + '0'.repeat(64);
  const ADDR0X = /^0x[0-9a-fA-F]{40}$/;
  const REG_INDEX = 1; // the 0x suggested for p00ls: m/44'/60'/0'/0/1 of the words, not the trip key
  const regCall = (data) => rpc('eth_call', [{ to: KR, data }, 'latest']);
  const w64 = (r, i) => '0x' + r.slice(2 + 64 * i, 2 + 64 * (i + 1));

  async function keyOf(owner) {
    const r = await regCall(KEY_OF + owner.slice(2).toLowerCase().padStart(64, '0'));
    return { addrHash: w64(r, 0), block: BigInt(w64(r, 1)), nonce: BigInt(w64(r, 2)) };
  }

  /** The key published for `addrHash` in block `block`, checked by the pool module against the
   * address hash (pk, kpk, the ML-KEM key's hash, the key's FIPS 203 check): {short, full}. */
  async function keyFromLog(addrHash, block) {
    const b = '0x' + block.toString(16);
    const logs = await rpc('eth_getLogs', [{ address: KR, fromBlock: b, toBlock: b, topics: [KEY_PUBLISHED, addrHash] }]);
    let why = 'no KeyPublished event in that block';
    for (const l of logs) {
      try {
        return await ask({ cmd: 'resolveKeyLog', addrHash, data: l.data });
      } catch (e) {
        why = e.message;
      }
    }
    throw new Error(`the key registry's published key does not check out (${why}): not sent; nothing is encrypted to X25519 alone`);
  }

  /** A payment link's token from what was pasted: the token itself, or a link with #pay= / ?pay=. */
  function payToken(text) {
    const m = /[#?&]pay=([^&#\s]+)/.exec(text);
    return m ? decodeURIComponent(m[1]) : text;
  }

  /** Who "send to" names: {kind: 'p00l', to (the full address the proof encrypts to), short, source}
   * or {kind: 'public', to (a 0x), why} when only a public withdrawal can reach it. */
  async function recipient(text) {
    const t = payToken(String(text || '').trim());
    if (!t) throw new Error(`"send to" is empty: a p00l address (p00rpool1…), a payment link, a 0x address${NAMES ? ', or a name (name.p00r)' : ''}`);
    if (ADDR0X.test(t)) {
      const to = sdk.checksumAddress(t);
      if (!KR) return { kind: 'public', to, why: 'the key registry is not in this build, so a 0x address can only receive a public withdrawal' };
      const k = await keyOf(to);
      if (k.addrHash === ZERO32) return { kind: 'public', to, why: 'this 0x address has not registered a p00l address, so it can only receive a public withdrawal' };
      const r = await keyFromLog(k.addrHash, k.block);
      return { kind: 'p00l', to: r.full, short: r.short, source: `the key registry (registered by ${to}, published in block ${k.block}); the key matched the address's hash` };
    }
    // A p00rname (RUNBOOK-p00rnames-84532 §8.5): the record's p00lAddrHash is a short address's
    // hash, so the key registry's published key (checked against that hash) pays it; no resolver.
    if (NAMES && nameIn(t, NAMES.endings)) {
      const kr = KR && {
        publishedAt: async (hash) => BigInt(await regCall(PUBLISHED_AT + hash.slice(2))),
        keyFromLog,
        hashOf: async (short) => (await ask({ cmd: 'parseAddress', text: short })).parsed.addrHash,
      };
      // One block for every read (head, then recordOf and ownerOf at it); getLogs: the record's
      // RecordSet and, when intents followed its set, the label's Renewed logs up to that block (a
      // name whose values no renewal accounts for pays nothing: names.js checkVoid).
      const r = await resolveName({ sdk, ethCall: (to, data, block) => rpc('eth_call', [{ to, data }, block === undefined ? 'latest' : '0x' + block.toString(16)]), getLogs: (f) => rpc('eth_getLogs', [f]),
        head: async () => parseInt(await rpc('eth_blockNumber'), 16), logChunk }, NAMES.net, t, NAMES.endings, kr);
      return { kind: 'p00l', to: r.full, short: r.short, name: r.name, source: `the name ${r.name} (the P00rNameRegistry's record, active, owner ${sdk.checksumAddress(r.owner)}), then the key registry (published in block ${r.at}); the key matched the record's address hash` };
    }
    // alice.eth, bob.p0or: a name with an ending this registry does not list, said as such
    // (not "not a p00l address").
    const hint = NAMES && endingHint(t, NAMES.endings);
    if (hint) throw new Error(hint);
    const { parsed: a } = await ask({ cmd: 'parseAddress', text: t });
    if (a.kind === 'v4') return { kind: 'p00l', to: a.full, short: a.short, source: 'the full address (version 4, the key inline)' };
    if (a.kind === 'link') return { kind: 'p00l', to: a.full, short: a.short, source: 'the payment link; its key matched the short address\'s hash' };
    if (!KR) throw new Error('a short p00l address needs its ML-KEM-768 key, from the key registry, which is not in this build: ask the recipient for a payment link');
    const at = BigInt(await regCall(PUBLISHED_AT + a.addrHash.slice(2)));
    if (at === 0n) throw new Error('the key of this short p00l address is not published in the key registry: ask the recipient for a payment link');
    const r = await keyFromLog(a.addrHash, at);
    if (r.short !== a.short) throw new Error('the key registry\'s key is for another address: not sent');
    return { kind: 'p00l', to: r.full, short: r.short, source: `the key registry (published in block ${at}); the key matched the address's hash` };
  }

  /** A public withdrawal to a 0x address that has no p00l address: the amount and that address
   * are public on the way out, as in step 4. */
  const withdrawTo = (a, amount, to, out) => transact(a, amount, { recipient: to }, out, 'withdrawal');

  /** The 0x suggested for p00ls: a separate key of the words (index 1), never the trip key. */
  function regKey() {
    if (!sdk.TabKey.fromSeedWordsAt) throw new Error('this build\'s SDK has no second key of the words (fromSeedWordsAt)');
    return sdk.TabKey.fromSeedWordsAt(S.words.join(' '), REG_INDEX);
  }

  /** Registers the suggested 0x for p00ls: the owner signs P00lKey with its own key, and the house
   * executor sends it (intent kind "keyreg"; no ETH), then keyOf is read until it shows. One at a
   * time: a second press (or the names card's claim) while one is in flight waits for that one,
   * instead of signing the same registration number again (which the executor refuses: nonce_used). */
  let regInFlight = null;
  function registerKey(out) {
    if (!regInFlight) regInFlight = registerKeyOnce(out).finally(() => { regInFlight = null; });
    else out('your p00l key is being published already: waiting for that one');
    return regInFlight;
  }
  async function registerKeyOnce(out) {
    if (!KR) throw new Error('the key registry is not in this build');
    const key = regKey();
    try {
      const owner = sdk.checksumAddress(key.address());
      const { fields: f } = await ask({ cmd: 'myShort', name: 'me' });
      const cur = await keyOf(owner);
      if (cur.addrHash.toLowerCase() === f.addrHash.toLowerCase()) {
        out(`${owner} already receives at your short p00l address (registration ${cur.nonce})`);
        return { owner, already: true };
      }
      const message = { owner, pk: f.pk, kpk: f.kpk, ekHash: f.ekHash, nonce: String(cur.nonce + 1n), deadline: String(await deadline(1800)) };
      const sig = key.signTypedData('P00lKey', { domain: { chainId: cfg.chainId, verifyingContract: KR }, message });
      out(`signed by ${owner} (a key of your words at index ${REG_INDEX}, not your trip key): P00lKey, registration ${message.nonce}`);
      const rc = await ctx.viaExecutor({ v: 1, kind: 'keyreg', message, ek: f.ek, sig }, out);
      for (let i = 0; i < 30; i++) {
        const k = await keyOf(owner);
        if (k.addrHash.toLowerCase() === f.addrHash.toLowerCase()) {
          out(`registered: ${owner} now receives at your short p00l address (key published in block ${k.block}); payments to it stay private`);
          return { owner, rc };
        }
        await new Promise((res) => setTimeout(res, 2000));
      }
      throw new Error('the registration was sent, but the key registry does not show it yet: read again later');
    } finally {
      if (key.free) key.free();
    }
  }

  /** Fills the short address card once the wallet is open. */
  async function shortCard() {
    const box = $('pool-short-box');
    if (!box) return;
    try {
      const { short, link } = await ask({ cmd: 'myShort', name: 'me' });
      W.short = short;
      W.link = `${location.origin}${location.pathname}#pools?pay=${link}`;
      $('pool-short').textContent = short;
      $('pool-short-len').textContent = `${short.length} characters, against ${W.address.length} for the full address; the payment link (${W.link.length} characters) carries the key itself.`;
      $('b-pshort-copy').disabled = false;
      $('b-plink-copy').disabled = false;
    } catch (e) {
      $('pool-short').textContent = e.message;
    }
    if (!KR) {
      $('pool-reg-to').textContent = 'the key registry is not in this build';
      return;
    }
    try {
      const key = regKey();
      const owner = sdk.checksumAddress(key.address());
      if (key.free) key.free();
      $('pool-reg-to').textContent = owner;
      const k = await keyOf(owner);
      $('b-preg').disabled = false;
      if (k.addrHash !== ZERO32) $('pool-reg-to').textContent = `${owner} (registered: registration ${k.nonce})`;
    } catch (e) {
      $('pool-reg-to').textContent = e.message;
    }
  }

  // The "send to" field: a payment link opened as this page's address (#pools?pay=…) fills it.
  function payFromLink() {
    const m = /[?&]pay=([^&]+)/.exec(location.hash);
    if (m && $('i-pto') && !$('i-pto').value.trim()) $('i-pto').value = decodeURIComponent(m[1]);
  }

  // ---------------------------------------------------------------- the page's buttons
  function selected() {
    return byId($('i-passet').value);
  }
  function lines(id) {
    const box = $(id);
    box.textContent = '';
    return (l) => {
      box.textContent += (box.textContent ? '\n' : '') + l;
    };
  }
  async function bFaucet() {
    const a = selected();
    const out = lines('pool-out');
    const amount = parse($('i-pamount').value, a.decimals) * 10n;
    const rc = await faucet(a, amount);
    out(`faucet (dev stand-in): ${fmt(amount, a.decimals)} ${a.symbol} to your EVM address, ${rc.transactionHash}`);
    if (a.id !== F.id && !(W.state && notesOf(W.state, F).length)) {
      // Every relayer fee is paid in the fee asset: some of it too, to deposit beside the asset.
      const rf = await faucet(F, BigInt(F.try));
      out(`faucet (dev stand-in): ${fmt(F.try, F.decimals)} ${F.symbol} too, for the relayer's fees (deposit it as well), ${rf.transactionHash}`);
    }
    await render();
  }
  // W6b: the pool's strip, in the step clicked: the coin slips in on a deposit, out on a
  // withdrawal, across on a send; on a swap two coins cross once both legs have landed.
  const trip = (at, o) => ctx.trip('pool-trip', at, o);
  const proving = () => 'prove';
  async function bDeposit() {
    const a = selected();
    const out = lines('pool-out');
    const amount = parse($('i-pamount').value, a.decimals);
    const what = `${fmt(amount, a.decimals)} ${a.symbol}`;
    trip(0, { into: 'p-deposit', right: '', wait: true, words: `[>] sending ${what} into the pool` });
    await deposit(a, amount, out);
    trip(1, { wait: 'fold', words: `[x] in the pool   [>] the pool adds your note` });
    await folded(out);
    { const l = document.getElementById('p-deposit'); if (l) l.dataset.done = String((+l.dataset.done || 0) + 1); } // counted for the tab's report
    trip(1, { done: true, words: `[x] done: ${what} in the pool, yours to spend` });
  }
  async function bTransfer() {
    const a = selected();
    const out = lines('pool-out');
    const amount = parse($('i-pamount').value, a.decimals);
    const what = `${fmt(amount, a.decimals)} ${a.symbol}`;
    const who = await recipient($('i-pto').value);
    $('b-ppublic').hidden = who.kind !== 'public';
    if (who.kind === 'public') {
      PUBLIC.to = who.to;
      $('b-ppublic').textContent = `withdraw publicly to ${who.to}`;
      out(`not sent: ${who.why}. You may withdraw to it instead: on the way out the amount and that address are public.`);
      return;
    }
    await canSpend(a, amount, 'transfer');
    const brief = `${who.short.slice(0, 20)}…${who.short.slice(-8)}`;
    if (who.name) out(`${who.name} resolved to the short p00l address ${brief}`);
    // Informational, always: a digit next to a letter (al1ce.p00r) may be a look-alike of another name.
    if (who.name && lookalikeNote(who.name.split('.')[0], who.name)) out(`note: ${lookalikeNote(who.name.split('.')[0], who.name)}`);
    out(`to ${who.short}: key from ${who.source}; encrypted to it with hybrid post-quantum note encryption (ML-KEM-768 + X25519)`);
    trip(1, { into: 'p-transfer', right: 'them', wait: proving(), words: `[>] proving in this tab   [ ] sent   [ ] the pool adds the new notes` });
    await transfer(a, amount, who.to, out);
    trip(2, { wait: 'fold', words: `[x] proven   [x] sent   [>] the pool adds the new notes` });
    await folded(out);
    if (who.name) out(`sent ${what} to ${who.name} (the short p00l address ${brief})`);
    { const l = document.getElementById('p-transfer'); if (l) l.dataset.done = String((+l.dataset.done || 0) + 1); } // counted for the tab's report
    trip(2, { done: true, words: `[x] done: ${what} sent inside the pool; the amount and the recipient stay hidden` });
  }
  const PUBLIC = { to: null };
  /** The offer after "send to" named a 0x with no p00l address: a public withdrawal to it. */
  async function bPublic() {
    const a = selected();
    const out = lines('pool-out');
    if (!PUBLIC.to) throw new Error('no 0x address to withdraw to: fill "send to" and press "prove and send" first');
    const amount = parse($('i-pamount').value, a.decimals);
    const what = `${fmt(amount, a.decimals)} ${a.symbol}`;
    await canSpend(a, amount, 'withdrawal');
    trip(1, { into: 'p-withdraw', right: '', wait: proving(), words: `[>] proving in this tab   [ ] out to ${PUBLIC.to}   [ ] the pool adds your change` });
    await withdrawTo(a, amount, PUBLIC.to, out);
    trip(0, { wait: 'fold', words: `[x] proven   [x] out to ${PUBLIC.to}   [>] the pool adds your change` });
    await folded(out);
    { const l = document.getElementById('p-withdraw'); if (l) l.dataset.done = String((+l.dataset.done || 0) + 1); } // counted for the tab's report
    trip(0, { done: true, words: `[x] done: ${what} withdrawn publicly to ${PUBLIC.to}` });
    $('b-ppublic').hidden = true;
  }
  async function bRegister() {
    $('b-preg').disabled = true;
    const out = lines('preg-out');
    try {
      await registerKey(out);
      await shortCard();
    } finally {
      $('b-preg').disabled = !KR;
    }
  }
  async function bCopyShort(which) {
    const text = which === 'link' ? W.link : W.short;
    if (!text) throw new Error('the short address is not ready yet');
    await navigator.clipboard.writeText(text);
    lines('preg-out')(`copied your ${which === 'link' ? 'payment link' : 'short p00l address'}`);
  }
  async function bWithdraw() {
    const a = selected();
    const out = lines('pool-out');
    const amount = parse($('i-pamount').value, a.decimals);
    const what = `${fmt(amount, a.decimals)} ${a.symbol}`;
    await canSpend(a, amount, 'withdrawal');
    trip(1, { into: 'p-withdraw', right: '', wait: proving(), words: `[>] proving in this tab   [ ] out to your EVM address   [ ] the pool adds your change` });
    await withdraw(a, amount, out);
    trip(0, { wait: 'fold', words: `[x] proven   [x] out to your EVM address   [>] the pool adds your change` });
    await folded(out);
    { const l = document.getElementById('p-withdraw'); if (l) l.dataset.done = String((+l.dataset.done || 0) + 1); } // counted for the tab's report
    trip(0, { done: true, words: `[x] done: ${what} in your EVM address` });
  }
  /** The swap step's fields: the pair and the amount, checked before any quote or proving. */
  function swapArgs() {
    const a = selected();
    const b = byId($('i-pswapto').value);
    if (!deskOn) throw new Error('no swap desk in this build');
    if (!b || a.id === b.id) throw new Error(`pick two different assets: you pay ${a.symbol} and get ${b ? b.symbol : 'nothing'}`);
    return { a, b, amount: parse($('i-pamount').value, a.decimals) };
  }
  /** A stop in the swap step, said in words: a refusal (it comes at the quote, before anything
   * left the wallet) in the desk's words, its code after them; a stop after the payment (settle)
   * says itself what went where. The stop shows where the button is (the advanced page's line, or
   * the guided card). */
  function swapStop(e, out) {
    ctx.trip.halt('pool-trip');
    const msg = e.code ? `the swap desk said no: ${REFUSED[e.code] || `${e.message}. Try again in a minute, or tell the project.`}${REFUSED[e.code] ? ` (${e.code}${e.detail ? `: ${e.detail}` : ''})` : ''} Nothing was sent.` : String(e.message || e);
    out(msg);
    return Object.assign(new Error(msg), { code: e.code, paid: !!e.paid });
  }
  /** "get a quote": the desk's quote for the pair and the amount, shown and held; nothing paid. */
  async function bQuote() {
    const out = lines('pool-out');
    const { a, b, amount } = swapArgs();
    // Checked before any quote or proving, as a send is: the payment is a send to the house.
    await canSpend(a, amount, 'transfer');
    trip(0, { into: 'p-swap', right: 'house', wait: true, words: `[>] asking the desk for a quote: ${fmt(amount, a.decimals)} ${a.symbol} for ${b.symbol}` });
    try {
      const Q = await quoteFirst(a, b, amount, out);
      trip(0, { done: true, words: `[x] quoted: ${Q.q.in} ${a.symbol} for ${Q.q.out} ${b.symbol}: swap at this price while the quote holds` });
      return Q;
    } catch (e) {
      throw swapStop(e, out);
    }
  }
  /** "swap at this price": pays the quote shown (no second quote); refused once it expired. */
  async function bSwap() {
    const out = lines('pool-out');
    const { a, b, amount } = swapArgs();
    if (!held) throw new Error('no quote to pay: press "get a quote" first, then "swap at this price"');
    await canSpend(a, amount, 'transfer');
    trip(1, { into: 'p-swap', right: 'house', swap: true, wait: 'swap', words: `[>] your ${a.symbol} to the house   [>] the house's ${b.symbol} to you` });
    try {
      const s = await swap(a, b, amount, out, () => {
        trip(2, { swap: true, cross: true, wait: 'fold', words: `[x] both payments landed   [>] the pool adds your new note` });
      }, held);
      { const l = document.getElementById('p-swap'); if (l) l.dataset.done = String((+l.dataset.done || 0) + 1); } // counted for the tab's report
      trip(2, { swap: true, cross: true, done: true, words: `[x] done: ${s.q.in} ${a.symbol} for ${s.settle.late ? `${fmt(s.settle.amount, a.decimals)} ${a.symbol} back (late)` : `${s.q.out} ${b.symbol}`}, in your pool wallet` });
      return s;
    } catch (e) {
      throw swapStop(e, out);
    }
  }
  /** What a refusal means, in words. */
  const REFUSED = {
    stale_price: 'A price feed is older than its limit: the desk does not quote on an old price. Try again in a few minutes.',
    no_price: 'A price feed did not answer: no quote without a price. Try again in a minute.',
    bad_price: 'A price feed answered something impossible: no quote. Try again later, or tell the project.',
    sources_disagree: 'The desk\'s two price sources disagree by more than its spread: no quote. Try again in a few minutes.',
    too_small: 'Under 1 USD of value: a swap that small would be eaten by fees. Swap a larger amount.',
    too_large: 'Over 1,000 USD of value in one swap. Swap less (the max button stays under it once a quote has shown the price), or in several swaps.',
    day_limit: 'Over 2,000 USD of value today for your code. Swap less, or again tomorrow (UTC).',
    swaps_limit: 'Ten swaps today for your code already. Swap again tomorrow (UTC).',
    quote_rate: 'One quote every 5 seconds, 200 a day: wait a few seconds and press again.',
    visitor_out_limit: 'Over what the desk pays your code of that asset in a day. Ask for less of it, another asset, or again tomorrow (UTC).',
    desk_out_limit: 'The desk has paid out its day\'s share of that asset. Pick another asset, or again tomorrow (UTC).',
    house_short: 'The house cannot pay that much of the asset right now. Ask for less, or another asset.',
    not_accepted: 'The desk does not take that pair right now. Pick another pair.',
    bad_pay_to: 'The desk could not read your p00l address. Reload the page and open your p00l wallet again.',
    chain_unavailable: 'The desk could not read the chain just now. Press again in a minute.',
    desk_down: 'The house\'s swap desk does not answer right now. Press again in a minute; deposit, send and withdraw work without it.',
    rate_limited: 'Too many requests from this code just now: wait a minute and press again.',
    bad_code: 'The swap desk did not accept that code: use the invite code from your invitation.',
  };

  const sel = $('i-passet');
  sel.replaceChildren(...assets.map((a) => el('option', `${a.symbol} (${a.name})`, { value: String(a.id) })));
  sel.addEventListener('change', () => {
    if (W.state) showMax().catch(() => {});
  });
  $('i-pswapto').replaceChildren(...assets.map((a) => el('option', a.symbol, { value: String(a.id) })));
  // The obvious first swap: from the first asset (test zZEC) to the test dollar.
  $('i-pswapto').value = String((assets.find((a) => a.symbol === 'pUSD' && a.id !== Number(sel.value)) || assets.find((a) => a.id !== Number(sel.value)) || assets[0]).id);
  $('p-swap').hidden = !deskOn;
  // Every swap says where it runs and what it moves: the stage, and test assets with no value.
  $('pswap-stage').textContent = `${cfg.stage} · test assets with no value · the desk's quote, not a market price promise`;
  $('pool-net').textContent = `pool ${P.address} on chain ${cfg.chainId} · ${assets.length} assets · hash-based proofs (STARK) · deposits through the DepositRelay ${P.depositRelay} · sent by ${devRelay ? 'a dev stand-in for the house pool relayer (local test only)' : `the house pool relayer, for a fee in ${F.symbol} (a deposit's fee in the asset deposited)`} · a new note is spendable once its block is read`;
  $('pcode-box').hidden = devRelay;
  if (ONLY_OUT) {
    for (const id of ['p-coins', 'p-deposit', 'p-transfer']) $(id).hidden = true;
    $('pool-net').textContent = `previous p00l (withdraw only): ${$('pool-net').textContent}`;
  } else if (P.previousApp) {
    $('pool-net').textContent += ` · notes in the previous p00l ${P.previousAddress || ''} withdraw at ${P.previousApp}`;
  }

  return { start, sync, friend, render, faucet, deposit, transfer, withdraw, folded, blindCheck, chainRoot, onChain, relayFee, devRelay, fmt, parse, byId, W, ask, quote, quoteFirst, swap, heldQuote, dropQuote, secsLeft, deskOn, REFUSED, hooks, feeAsset: F, buttons: { bFaucet, bDeposit, bTransfer, bWithdraw, bQuote, bSwap, bPublic, bRegister, bCopyShort, bMax, bMerge, bFeeNote }, maxNow, canSpend, overNow, spendWhy, recipient, keyOf, registerKey, withdrawTo, KR, NAMES, check, report };
}
