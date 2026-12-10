// The bridge back's resume, and two guards the page's buttons share. Stage: private testnet.
// Pure functions, no page and no network, so web/app/test-resume.mjs runs them in Node.
//
// A tab keeps nothing between loads (no storage: build.py --check refuses it). A bridge back
// that was reserved, or reserved and paid, in a tab that was then reloaded (or restored from the
// words in another) is found again from the chain only:
// - the escrow's fills for this key (FillReserved with this beneficiary), read with the orders;
// - the tab's wallet scan: each spent note names the transaction that spent it (`spentTx`, the
//   compact block's txid). Those spent from the reserve on, up to the fill's pay-by height, are
//   the candidates (payCandidates); the wallet then fetches each one and tries its outgoing
//   viewing key on it, held to the fill's memo (the escrow's fillBinding), receiver and amount
//   (crates/p00r-zweb lanep::recover_fill_payment). A match is the payment, ready to prove.

/** Blocks below the fill's reserve height a payment may still be found at: the reserve reads
 *  the Zcash tip from the light client, which can be a little ahead of the tab's own scan. */
export const PAY_LOOKBACK = 20;

/** The transactions that may hold the payment of fill `f` (getFill decoded: reserveTip, hPay):
 *  the distinct `spentTx` of the wallet's notes spent from `reserveTip - PAY_LOOKBACK` up to
 *  `hPay`, the latest first (a payment is made just after the reserve; newer is likelier). */
export function payCandidates(notes, f) {
  const lo = Number(f.reserveTip) - PAY_LOOKBACK;
  const hi = Number(f.hPay);
  const seen = new Map();
  for (const n of notes || []) {
    if (n.spent === null || n.spent === undefined || !n.spentTx) continue;
    if (n.spent < lo || n.spent > hi) continue;
    if (!seen.has(n.spentTx)) seen.set(n.spentTx, n.spent);
  }
  return [...seen].map(([tx, height]) => ({ tx, height })).sort((a, b) => b.height - a.height);
}

/** What the bridge back does with an entry fill of this key, after a reload:
 *  - null: nothing (not reserved any more: settled or released; the activity list says which);
 *  - 'claimed': a claim is posted already; the page follows it (front or settle), no signing;
 *  - 'prove': paid from this key's wallet (the payment was found): prove it (Lane P) and claim;
 *  - 'pay': not paid, and the pay window is open: offer "pay the LP from this tab";
 *  - 'lapsed': not paid, and the pay-by height is reached (or claims closed): nothing to do; the
 *    reservation lapses;
 *  - 'closed': paid, but claims on the fill closed before one was posted: nothing can claim it.
 *  `zTip`: our chain's height the wallet has scanned to. A payment needs its expiry (the pay-by
 *  height) above the next block (p00r-zweb pay_fill), hence `zTip + 1 < hPay`. `sold`: the
 *  payout's holder is not this key (an early front bought it: the house proves from the opening
 *  it holds), counted as 'claimed'. `closed`: the escrow's claimsClosed(fillId). */
export function resumeDecision(f, { paid, zTip, sold = false, closed = false }) {
  if (!f || f.status !== 'Reserved') return null;
  if ((f.claimStatus && f.claimStatus !== 'None') || sold) return 'claimed';
  if (paid) return closed ? 'closed' : 'prove';
  return !closed && Number(zTip) + 1 < Number(f.hPay) ? 'pay' : 'lapsed';
}

/** The tracker's words for a resumed bridge back at `decision`. */
export function resumeWords(decision, f) {
  switch (decision) {
    case 'prove': return '[x] reserved   [x] paid   [>] proven   [ ] received';
    case 'pay': return `[x] reserved   [>] paid: pay the LP by Zcash height ${f.hPay}   [ ] proven   [ ] received`;
    case 'lapsed': return `[x] reserved   [ ] not paid by Zcash height ${f.hPay}: the reservation lapses`;
    case 'closed': return '[x] reserved   [x] paid   [ ] claims closed before a claim: the fill is released';
    case 'claimed': return '[x] reserved   [x] paid   [x] proven   [>] received';
    default: return '';
  }
}

/** An entry fill's state in words, for the activity list, while it is reserved with no claim
 *  (else null: the caller's words). Past its pay-by height with no payment found it has lapsed:
 *  a payment can no longer be made (its expiry must be above the next block, as resumeDecision),
 *  and the escrow releases the reservation by `expireFill`, which anyone may call once claims on
 *  the fill close (the founder's 2026-12-08 list said "Reserved: pay by Zcash height 8880" at
 *  tip 9300). `zTip`: our chain's height (the wallet's scan or the light-server bridge's tip),
 *  null when unknown; `paid`: this tab found the fill's payment. */
export function entryFillState(f, { zTip = null, paid = false } = {}) {
  if (!f || f.status !== 'Reserved' || (f.claimStatus && f.claimStatus !== 'None')) return null;
  if (zTip !== null && zTip !== undefined && !paid && Number(zTip) + 1 >= Number(f.hPay)) {
    return `lapsed: not paid by Zcash height ${f.hPay}; the reservation is released when anyone calls expireFill, once claims on the fill close`;
  }
  return `Reserved: pay by Zcash height ${f.hPay}`;
}

/** Seconds the tab leaves the house executor (the fill's sponsor) to claim with the kit it was
 *  just handed, even when the sponsor's head start has already ended. The head start runs from
 *  the first final checkpoint above the fill's hProof (the escrow's fallbackOpensAt), not from
 *  the kit: a resumed fill (the founder's fill 189, 2026-12-08) or a slow proof hands the kit
 *  after it ended, and the tab fell back at once, 0 s after the kit, while the house claimed it
 *  on its next round; the fallback then reverted BadStatus(). The executor claims on its next
 *  round (INTERVAL 5 s, plus a Base block and the Tor round trips); 180 s is the margin. */
export const KIT_WAIT_S = 180;

/** The claim step's next move after the kit is handed, from the fill as read now (getFill
 *  decoded), `opens` (the escrow's fallbackOpensAt, chain seconds; 0 before a final checkpoint
 *  above hProof), `chainNow` (the chain's time) and `sinceKit` (seconds since the kit left):
 *  - 'claimed': a claim is posted (or the fill is no longer reserved): never a fallback;
 *  - 'wait': the head start is on, or the house has had the kit under KIT_WAIT_S;
 *  - 'fallback': the head start ended and the house held the kit KIT_WAIT_S with no claim. */
export function claimStep(f, { opens, chainNow, sinceKit }) {
  if (!f || f.status !== 'Reserved' || (f.claimStatus && f.claimStatus !== 'None')) return 'claimed';
  const o = BigInt(opens || 0);
  if (o === 0n || BigInt(chainNow) < o || Number(sinceKit) < KIT_WAIT_S) return 'wait';
  return 'fallback';
}

/** What the tab says when the house claimed for the visitor (no fallback): `windowS`, the
 *  escrow's challengeWindow in seconds. */
export function claimedWords(windowS) {
  return `the house claimed for you; it settles after the challenge window (~${Math.max(1, Math.ceil(Number(windowS) / 60))} min)`;
}

/** BadStatus(): the escrow's refusal of a claim on a fill that is no longer claimable (a claim
 *  posted, or not reserved), as an executor's "would revert" carries it. */
export const BAD_STATUS = '0x5c975bda';
export const isBadStatus = (e) => String((e && e.message) || e || '').includes(BAD_STATUS);

/** The bridge back's line when no open order has room for `amount` (zat), said at once (never a
 *  silent wait): `offers`, the open orders the tab could reserve from ({available, minFill}),
 *  `refillMin` the house keeper's refill period in minutes (config entryKeep.refillMin; null when
 *  no keeper runs), `fmt` the amount formatter. The largest amount on offer is the largest
 *  `available` whose order takes it (minFill at most that). */
export function noOrderLine(amount, offers, { refillMin = null, fmt = String } = {}) {
  let most = 0n;
  for (const o of offers || []) {
    const a = BigInt(o.available);
    if (a > most && BigInt(o.minFill) <= a) most = a;
  }
  const refill = refillMin ? `; the house refills its offer every ${refillMin} min` : '';
  const smaller = most === 0n ? '; nothing smaller is on offer either, so wait'
    : most < BigInt(amount) ? `; try a smaller amount up to ${fmt(most)}, or wait` : '; the orders on offer take larger fills only, so wait';
  return `no provider has ${fmt(amount)} test zZEC on offer right now${refill}${smaller}`;
}

/** One run at a time (as names.js and pools.js do): a second press while one is in flight gets
 *  the same promise back, and `onBusy` is told, so nothing is signed twice. */
export function oneAtATime() {
  let cur = null;
  return (run, onBusy = () => {}) => {
    if (cur) {
      onBusy();
      return cur;
    }
    cur = Promise.resolve().then(run).finally(() => {
      cur = null;
    });
    return cur;
  };
}

/** Backoff for an executor that could not reach the chain (a 503 chain_unavailable: a transient
 *  RPC failure on the house's side, often over Tor): the same signed item again after 2, 4, 8,
 *  16 and 30 s (60 s in all, as the CLI's escrow.rs SEND_RETRY_UNITS), then the stop. */
export const RETRY_DELAYS_S = [2, 4, 8, 16, 30];
export const RETRY_LINE = 'the house\'s connection to the chain dropped; trying again';

/** Whether an executor refusal is worth sending the same item again: chain_unavailable (or a
 *  503 with no reason), never a refusal about the item itself. */
export function retryable(e) {
  if (e && e.gaveUp) return false; // retried already (an inner withRetry): not again around it
  const msg = String((e && e.message) || e || '');
  return (e && e.status === 503) || /\bchain_unavailable\b/.test(msg);
}

/** Runs `fn` (one send of the same signed item); on a retryable failure waits RETRY_DELAYS_S[i]
 *  and runs it again, telling `onRetry(attempt, seconds, error)` first. Throws the last error
 *  with the retries said in it. */
export async function withRetry(fn, { delays = RETRY_DELAYS_S, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), onRetry = () => {} } = {}) {
  for (let i = 0; ; i++) {
    try {
      return await fn(i);
    } catch (e) {
      if (!retryable(e)) throw e;
      if (i >= delays.length) {
        const err = new Error(`${e.message}; tried ${delays.length + 1} times over ${delays.reduce((a, b) => a + b, 0)} s: the house cannot reach the chain just now, try again in a few minutes`);
        err.status = e.status;
        err.gaveUp = true;
        throw err;
      }
      onRetry(i + 1, delays[i], e);
      await sleep(delays[i] * 1000);
    }
  }
}
