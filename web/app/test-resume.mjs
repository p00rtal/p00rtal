// The bridge back's resume and the page's two guards (web/app/resume.js, transport.js), in Node.
// Stage: private testnet; no network, no chain.
//
//   node web/app/test-resume.mjs
//
// 1. Fill to payment: which of the wallet's spends may hold a fill's payment (payCandidates);
//    the memo, receiver and amount match itself is p00r-zweb's (lanep::recover_fill_payment,
//    its test a_restored_tab_recovers_its_fill_payment).
// 2. The resume decision table: paid / unpaid / past the pay-by height / claims closed / claimed
//    or sold / not reserved.
// 3. One at a time: a second press while the first runs gets the same run, nothing twice.
// 4. chain_unavailable: the same signed item again after 2, 4, 8, 16, 30 s, then the stop; any other
//    refusal stops at once; through httpTransport with a stand-in fetch.
// 5. The executor's own funds: its OutOfFunds note, given after a first "queued", reaches the page.
// 6. (2026-12-08 test A) The claim after the kit: the house gets KIT_WAIT_S with it even past its
//    head start; a claim posted means no fallback, said as "the house claimed for you"; a
//    BadStatus refusal is that, not an error.
// 7. (2026-12-08) An entry fill past its pay-by height says "lapsed", in the escrow's terms.
// 8. (2026-12-08 test B) No order with room: the line said at once, with a smaller amount that fits.
// 9. (2026-12-08) Over what one p00l spend moves now: the reason (greyed before the press) and the
//    one fix: "merge my notes" for the fee asset, the max now for another asset.
import assert from 'node:assert/strict';
import { payCandidates, resumeDecision, resumeWords, oneAtATime, withRetry, retryable, RETRY_DELAYS_S, PAY_LOOKBACK,
  entryFillState, claimStep, claimedWords, isBadStatus, BAD_STATUS, KIT_WAIT_S, noOrderLine } from './resume.js';
import { httpTransport, settle, outOfFunds, fundsLine } from './transport.js';
import { overMax } from './pools.js';

let n = 0;
const ok = (what) => console.log(`ok ${++n} - ${what}`);

// ---- 1. fill to payment
{
  const f = { status: 'Reserved', claimStatus: 'None', reserveTip: '8650', hPay: '8779', amount: '10000000' };
  const notes = [
    { height: 8000, value: 10000000, change: false, spent: 8662, spentTx: 'aa'.repeat(32), pending: false }, // the payment (the founder's)
    { height: 8662, value: 9190000, change: true, spent: null, spentTx: null, pending: false }, // its change
    { height: 7000, value: 5000, change: false, spent: 7100, spentTx: 'bb'.repeat(32), pending: false }, // long before the reserve
    { height: 8700, value: 5000, change: false, spent: 8790, spentTx: 'cc'.repeat(32), pending: false }, // after the pay-by height
    { height: 8600, value: 7000, change: false, spent: 8640, spentTx: 'dd'.repeat(32), pending: false }, // just before: the lookback
    { height: 8601, value: 7000, change: false, spent: 8662, spentTx: 'aa'.repeat(32), pending: false }, // a second input of the same tx
    { height: 8602, value: 7000, change: false, spent: 8700, spentTx: null, pending: false }, // an old scan: no id
  ];
  assert.deepEqual(payCandidates(notes, f), [{ tx: 'aa'.repeat(32), height: 8662 }, { tx: 'dd'.repeat(32), height: 8640 }]);
  assert.equal(8650 - 8640 <= PAY_LOOKBACK, true);
  assert.deepEqual(payCandidates([], f), []);
  assert.deepEqual(payCandidates(notes.filter((x) => x.spent === null), f), [], 'nothing spent: nothing to look at');
  ok('payCandidates: the distinct spending transactions from the reserve (less the lookback) to hPay, newest first');
}

// ---- 2. the decision table
{
  const f = { status: 'Reserved', claimStatus: 'None', hPay: '8779' };
  const table = [
    [{ paid: true, zTip: 8700 }, 'prove'],
    [{ paid: true, zTip: 8900 }, 'prove'], // paid in time, read late: still proven
    [{ paid: true, zTip: 8900, closed: true }, 'closed'],
    [{ paid: false, zTip: 8700 }, 'pay'],
    [{ paid: false, zTip: 8777 }, 'pay'],
    [{ paid: false, zTip: 8778 }, 'lapsed'], // the next block is the pay-by height: too late to pay
    [{ paid: false, zTip: 8900 }, 'lapsed'],
    [{ paid: false, zTip: 8700, closed: true }, 'lapsed'],
    [{ paid: true, zTip: 8700, sold: true }, 'claimed'],
  ];
  for (const [w, want] of table) assert.equal(resumeDecision(f, w), want, JSON.stringify(w));
  assert.equal(resumeDecision({ ...f, claimStatus: 'Pending' }, { paid: false, zTip: 1 }), 'claimed');
  assert.equal(resumeDecision({ ...f, status: 'Settled' }, { paid: true, zTip: 1 }), null);
  assert.equal(resumeDecision({ ...f, status: 'Released' }, { paid: false, zTip: 1 }), null);
  assert.equal(resumeDecision(null, { paid: false, zTip: 1 }), null);
  assert.equal(resumeWords('prove', f), '[x] reserved   [x] paid   [>] proven   [ ] received');
  assert.match(resumeWords('pay', f), /^\[x\] reserved {3}\[>\] paid: pay the LP by Zcash height 8779/);
  assert.match(resumeWords('lapsed', f), /not paid by Zcash height 8779: the reservation lapses/);
  ok('resumeDecision: paid → prove (closed → closed), unpaid → pay before hPay - 1, else lapsed; claimed or sold → claimed; not reserved → nothing');
}

// ---- 3. one at a time
{
  const once = oneAtATime();
  let runs = 0;
  let busy = 0;
  let release;
  const run = () => new Promise((r) => {
    runs++;
    release = r;
  });
  const a = once(run, () => busy++);
  const b = once(run, () => busy++);
  assert.equal(a, b, 'the second press gets the first run');
  await new Promise((r) => setImmediate(r));
  assert.equal(runs, 1);
  assert.equal(busy, 1);
  release('signed once');
  assert.equal(await b, 'signed once');
  const c = once(async () => {
    runs++;
    throw new Error('stopped');
  });
  await assert.rejects(c, /stopped/);
  await once(async () => runs++); // free again after a stop
  assert.equal(runs, 3);
  ok('oneAtATime: a double press signs once; the button works again after the run ends or stops');
}

// ---- 4. chain_unavailable: retried with backoff
{
  const unavailable = () => Object.assign(new Error('the executor refused the reserve: chain_unavailable'), { status: 503 });
  assert.equal(retryable(unavailable()), true);
  assert.equal(retryable(new Error('the executor refused it: chain_unavailable')), true, 'refused while queued');
  assert.equal(retryable(Object.assign(new Error('the executor refused the reserve: would_revert 0x749b5939'), { status: 400 })), false);
  const waits = [];
  const told = [];
  let calls = 0;
  const got = await withRetry(async () => {
    if (++calls < 3) throw unavailable();
    return 'id-1';
  }, { sleep: async (ms) => waits.push(ms), onRetry: (k, s) => told.push([k, s]) });
  assert.equal(got, 'id-1');
  assert.deepEqual(waits, [2000, 4000]);
  assert.deepEqual(told, [[1, 2], [2, 4]]);
  calls = 0;
  waits.length = 0;
  await assert.rejects(withRetry(async () => {
    calls++;
    throw unavailable();
  }, { sleep: async (ms) => waits.push(ms) }), (e) => /tried 6 times over 60 s/.test(e.message) && e.gaveUp === true && !retryable(e));
  assert.equal(calls, RETRY_DELAYS_S.length + 1);
  assert.deepEqual(waits, [2000, 4000, 8000, 16000, 30000]);
  calls = 0;
  await assert.rejects(withRetry(async () => {
    calls++;
    throw new Error('the executor refused the reserve: nonce_used');
  }, { sleep: async () => assert.fail('no wait for a refusal about the item') }), /nonce_used/);
  assert.equal(calls, 1);

  // Through the transport: the same body each time, then the id.
  const bodies = [];
  const answers = [[503, { error: 'chain_unavailable' }], [503, { error: 'chain_unavailable' }], [200, { id: 'reserve-1' }]];
  globalThis.fetch = async (url, init) => {
    bodies.push(init.body);
    const [status, j] = answers.shift();
    return { ok: status === 200, status, json: async () => j };
  };
  const slept = [];
  const t = httpTransport('/intent', null, { sleep: async (ms) => slept.push(ms) });
  const said = [];
  t.onRetry = (k, s) => said.push(`try ${k + 1} in ${s} s`);
  const item = { v: 1, kind: 'reserve', message: { nonce: '7' }, sig: '0xab' };
  assert.equal(await t.send(item), 'reserve-1');
  assert.equal(bodies.length, 3);
  assert.ok(bodies.every((b) => b === bodies[0]), 'the same signed item each time');
  assert.deepEqual(slept, [2000, 4000]);
  assert.deepEqual(said, ['try 2 in 2 s', 'try 3 in 4 s']);
  answers.push([400, { error: 'would_revert' }]);
  await assert.rejects(t.send(item), (e) => /would_revert/.test(e.message) && e.status === 400);
  ok('chain_unavailable (503): the same signed item again after 2, 4, 8, 16, 30 s, the page told each time; other refusals stop at once');
}

// ---- 5. the executor's own funds: an OutOfFunds note is seen and said plainly
{
  assert.ok(outOfFunds('would revert: eth_estimateGas OutOfFunds'));
  assert.ok(outOfFunds('EVM error: OutOfFunds'));
  assert.ok(outOfFunds('insufficient funds for gas * price + value'));
  assert.ok(!outOfFunds('would revert: NotOpen') && !outOfFunds('') && !outOfFunds(undefined));
  assert.match(fundsLine('reserve'), /^the house can't put down the deposit right now \(its test ETH is low\); try again later/);
  assert.match(fundsLine('claim'), /its test ETH is low/);
  // The live 2026-12-08 reserve: "queued", then the same state with the note. The note reaches the
  // page (before, only a new state was said, so the note was lost and the stop read "still queued").
  const answers = [{ state: 'queued' }, { state: 'queued', note: 'would revert: eth_estimateGas OutOfFunds' }];
  const t = { status: async () => (answers.length > 1 ? answers.shift() : answers[0]) };
  const seen = [];
  await assert.rejects(settle(t, 'reserve-1', (s) => seen.push(`${s.state}${s.note ? ` (${s.note})` : ''}`), 1500), /still queued after 1.5 s/);
  assert.deepEqual(seen, ['queued', 'queued (would revert: eth_estimateGas OutOfFunds)']);
  ok('OutOfFunds: a new note in the same state reaches the page (app.js viaExecutor then says the house cannot put down the deposit, not "still queued")');
}

// ---- 6. the claim after the kit (fill 189, 2026-12-08)
{
  const f = { status: 'Reserved', claimStatus: 'None' };
  // Resumed: the head start ended long before the kit left (opens 1000, chain at 5000).
  assert.equal(claimStep(f, { opens: '1000', chainNow: 5000, sinceKit: 0 }), 'wait', 'the kit just left: the house gets its round');
  assert.equal(claimStep(f, { opens: '1000', chainNow: 5000, sinceKit: KIT_WAIT_S - 1 }), 'wait');
  assert.equal(claimStep(f, { opens: '1000', chainNow: 5000, sinceKit: KIT_WAIT_S }), 'fallback');
  assert.equal(claimStep(f, { opens: 6000n, chainNow: 5000, sinceKit: 999 }), 'wait', 'the head start is still on');
  assert.equal(claimStep(f, { opens: 0n, chainNow: 5000, sinceKit: 999 }), 'wait', 'no final checkpoint above hProof yet');
  assert.equal(claimStep({ ...f, claimStatus: 'Pending' }, { opens: 1000n, chainNow: 5000, sinceKit: 999 }), 'claimed', 'the house claimed: never a fallback');
  assert.equal(claimStep({ ...f, claimStatus: 'Challenged' }, { opens: 1000n, chainNow: 5000, sinceKit: 999 }), 'claimed');
  assert.equal(claimStep({ ...f, status: 'Settled' }, { opens: 1000n, chainNow: 5000, sinceKit: 999 }), 'claimed');
  assert.equal(claimedWords(1200), 'the house claimed for you; it settles after the challenge window (~20 min)');
  assert.equal(claimedWords(30), 'the house claimed for you; it settles after the challenge window (~1 min)');
  // The executor's refusal of fill 189's claimWithSig: BadStatus() by its selector.
  assert.equal(BAD_STATUS, '0x5c975bda');
  assert.ok(isBadStatus(new Error('the executor refused the claim: would revert: eth_estimateGas execution reverted 0x5c975bda')));
  assert.ok(!isBadStatus(new Error('would revert: 0x749b5939')) && !isBadStatus(undefined));
  ok('claimStep: a kit handed after the head start waits KIT_WAIT_S for the house; a posted claim is "the house claimed for you", never a fallback; BadStatus is that');
}

// ---- 7. a lapsed entry fill (fill 182 at tip 9300+, 2026-12-08)
{
  const f = { status: 'Reserved', claimStatus: 'None', hPay: '8880' };
  const lapsed = 'lapsed: not paid by Zcash height 8880; the reservation is released when anyone calls expireFill, once claims on the fill close';
  assert.equal(entryFillState(f, { zTip: 9300 }), lapsed);
  assert.equal(entryFillState(f, { zTip: 8879 }), lapsed, 'the next block is the pay-by height: too late to pay (resumeDecision\'s rule)');
  assert.equal(entryFillState(f, { zTip: 8800 }), 'Reserved: pay by Zcash height 8880');
  assert.equal(entryFillState(f, { zTip: null }), 'Reserved: pay by Zcash height 8880', 'tip unknown: never "lapsed"');
  assert.equal(entryFillState(f, { zTip: 9300, paid: true }), 'Reserved: pay by Zcash height 8880', 'paid in time (found by this tab): proven next, not lapsed');
  assert.equal(entryFillState({ ...f, claimStatus: 'Pending' }, { zTip: 9300 }), null);
  assert.equal(entryFillState({ ...f, status: 'Released' }, { zTip: 9300 }), null);
  ok('entryFillState: past the pay-by height with no payment found, "lapsed … released when anyone calls expireFill"');
}

// ---- 8. no order with room for the amount (test B, 2026-12-08)
{
  const fmt = (z) => (Number(z) / 1e8).toString();
  const amount = 800000n;
  // What is left after fills (the order that offered 0.00907702 served fills 189 and 191); an
  // order whose minimum fill is above what it has left takes nothing.
  const offers = [{ available: '507702', minFill: '250000' }, { available: '300000', minFill: '100000' }, { available: '5000000', minFill: '5000001' }];
  assert.equal(noOrderLine(amount, offers, { refillMin: 3, fmt }), 'no provider has 0.008 test zZEC on offer right now; the house refills its offer every 3 min; try a smaller amount up to 0.00507702, or wait');
  assert.equal(noOrderLine(1000000n, [{ available: '907702', minFill: '250000' }], { refillMin: 3, fmt }), 'no provider has 0.01 test zZEC on offer right now; the house refills its offer every 3 min; try a smaller amount up to 0.00907702, or wait');
  assert.equal(noOrderLine(amount, [], { refillMin: 3, fmt }), 'no provider has 0.008 test zZEC on offer right now; the house refills its offer every 3 min; nothing smaller is on offer either, so wait');
  assert.equal(noOrderLine(amount, [{ available: '300000', minFill: '1' }], { fmt }), 'no provider has 0.008 test zZEC on offer right now; try a smaller amount up to 0.003, or wait', 'no keeper: no refill said');
  assert.match(noOrderLine(amount, [{ available: '5000000', minFill: '4000000' }], { fmt }), /take larger fills only, so wait$/);
  ok('noOrderLine: said at once; the refill period and the most any open order takes now');
}

// ---- 9. over what one p00l spend moves now (the founder's 35.1 pUSD, 2026-12-08)
{
  const fmt = (v, d) => (Number(v) / 10 ** d).toString();
  const F = { id: 1, symbol: 'tzZEC', decimals: 8 };
  const pUSD = { id: 2, symbol: 'pUSD', decimals: 6 };
  // pUSD in three notes; one send spends one of them (the fee from a tzZEC note).
  const m = { max: 35100000n, f: 20000n, xs: [35100000n, 30000000n, 4900000n], why: '', merge: 0n };
  assert.equal(overMax({ amount: 35100000n, m, a: pUSD, F, kind: 'transfer', fmt }), null, 'the max itself moves');
  const o = overMax({ amount: 50000000n, m, a: pUSD, F, kind: 'transfer', fmt });
  assert.equal(o.why, 'not started: max now: 35.1 pUSD: one send of pUSD spends one pUSD note (the other slot pays the fee in tzZEC); your largest holds 35.1 pUSD. Send the max now, then the rest note by note.');
  assert.equal(o.fix, 'max', 'another asset: its notes cannot be merged (one note a spend); the fix is the max now');
  assert.equal(o.max, 35100000n);
  assert.match(overMax({ amount: 80000000n, m, a: pUSD, F, kind: 'withdrawal', fmt }).why, /^not started: 80 pUSD is more than the 70 pUSD you hold in this p00l\. max now: 35\.1 pUSD: one withdrawal of pUSD/);
  // The fee asset in three notes, the third worth more than the fee: "merge my notes".
  const z = { max: 29980000n, f: 20000n, xs: [20000000n, 10000000n, 5000000n], why: '', merge: 29980000n };
  const oz = overMax({ amount: 32000000n, m: z, a: F, F, kind: 'transfer', fmt });
  assert.equal(oz.fix, 'merge');
  assert.match(oz.why, /"merge my notes" first \(it sends 0\.2998 tzZEC to yourself inside the p00l for one fee\)/);
  // Not known yet, or a reason already given (no note, no fee note): not this check's.
  assert.equal(overMax({ amount: 1n, m: null, a: pUSD, F, kind: 'transfer', fmt }), null);
  assert.equal(overMax({ amount: 50000000n, m: { ...m, why: 'deposit first' }, a: pUSD, F, kind: 'transfer', fmt }), null);
  ok('overMax: over the max now, the reason in canSpend\'s words and the one fix (merge for the fee asset, the max for another)');
}

console.log(`1..${n}`);
