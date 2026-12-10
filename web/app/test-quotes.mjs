// Open fronting in the tab (web/app/transport.js pickQuote, quotes), in Node. Stage: private
// testnet; no network, no chain. The CLI's escrow.rs pick_quote and the worker's fronters.rs best
// make the same choice.
//
//   node web/app/test-quotes.mjs
//
// 1. The cheapest live quote for the tier wins; minOut = payout x (1 - bps / 10^4).
// 2. Skipped: another chain or escrow, the zero address, too small (maxZat), about to expire,
//    deeper than Cap A (500 bps), no quote for the tier.
// 3. A tie goes to the lower address.
// 4. quotes(): the executor's list; [] on a 404 (an executor from before open fronting), on a
//    network failure and on a body without a list.

import assert from 'node:assert/strict';
import { pickQuote, httpTransport, CAP_A_BPS } from './transport.js';

const q = (fronter, tiers, maxZat, expires, chain = '84532', escrow = '0x00000000000000000000000000000000000000E5') => ({
  v: 1, kind: 'quote', message: { chain, escrow, fronter, tiers, maxZat, expires: String(expires) }, sig: '0x',
});
const A = '0x00000000000000000000000000000000000000a1';
const B = '0x00000000000000000000000000000000000000B2';
const C = '0x00000000000000000000000000000000000000c3';
const D = '0x00000000000000000000000000000000000000d4';
const E = '0x00000000000000000000000000000000000000e5';
const ZERO = '0x0000000000000000000000000000000000000000';
const now = 1000;
const opts = (tier, payout) => ({ chainId: 84532, escrow: '0x00000000000000000000000000000000000000e5', tier, payout, now });

const qs = [
  q(A, { 0: 111, final: 39 }, '10000000', now + 600),
  q(B, { 0: 60, final: 20 }, '10000000', now + 600),
  q(C, { final: 5 }, '100', now + 600),          // too small for most payouts
  q(D, { final: 4 }, '10000000', now + 30),      // dies within the lead
  q(E, { final: 600 }, '10000000', now + 600),   // deeper than Cap A
  q(ZERO, { final: 1 }, '10000000', now + 600),  // the zero address is never a fronter
  q(A, { final: 1 }, '10000000', now + 600, '1'), // another chain
  q(A, { final: 1 }, '10000000', now + 600, '84532', '0x00000000000000000000000000000000000000ff'), // another escrow
];

// 1
assert.deepEqual(pickQuote(qs, opts('0', 1000000n)), { fronter: B, bps: 60, minOut: 994000n });
assert.deepEqual(pickQuote(qs, opts('final', 1000000n)), { fronter: B, bps: 20, minOut: 998000n });
assert.deepEqual(pickQuote(qs, opts('final', 50n)), { fronter: C, bps: 5, minOut: 49n });
// 2
assert.equal(pickQuote(qs, opts('3', 1000000n)), null, 'no quote for the tier: the offer goes as before');
assert.equal(pickQuote([], opts('0', 1000000n)), null);
assert.equal(pickQuote(undefined, opts('0', 1000000n)), null);
assert.equal(CAP_A_BPS, 500);
// 3
const tie = [q(B, { final: 9 }, '10000000', now + 600), q(A, { final: 9 }, '10000000', now + 600)];
assert.equal(pickQuote(tie, opts('final', 1000n)).fronter, A);

// 4
const reply = (status, body) => async () => ({ ok: status >= 200 && status < 300, status, json: async () => body });
const t = httpTransport('/intent');
globalThis.fetch = reply(200, { quotes: qs.slice(0, 2), now });
assert.equal((await t.quotes()).length, 2);
globalThis.fetch = reply(404, { error: 'not_found' });
assert.deepEqual(await t.quotes(), []);
globalThis.fetch = async () => { throw new Error('offline'); };
assert.deepEqual(await t.quotes(), []);
globalThis.fetch = reply(200, { nope: true });
assert.deepEqual(await t.quotes(), []);
let asked = '';
globalThis.fetch = async (u) => { asked = u; return { ok: true, status: 200, json: async () => ({ quotes: [] }) }; };
await t.quotes();
assert.equal(asked, '/intent/v1/intent/quotes');

console.log('test-quotes: ok (pick, skips, tie, quotes())');
