// audit-fable, area FRONT: adversarial checks of the tab's quote pick (web/app/transport.js pickQuote).
// Stage: private testnet. No network, no chain.   node web/app/audit_fable_front_pick.mjs
// Each block prints what it observed; the script exits 0 and ends with a count of the
// demonstrated issues (it documents current behaviour, it is not a regression gate).
import { pickQuote, CAP_A_BPS, QUOTE_LEAD_S } from './transport.js';

const ESC = '0x00000000000000000000000000000000000000e5';
const HOUSE = '0x00000000000000000000000000000000000000a1';
const SYBIL = '0x00000000000000000000000000000000000000b2';
const now = 1_800_000_000;
const q = (fronter, tiers, extra = {}) => ({ v: 1, kind: 'quote', message: { chain: '84532', escrow: ESC, fronter, tiers, maxZat: '10000000', expires: String(now + 600), ...extra }, sig: '0x' });
const opts = (tier, payout = 1_000_000n) => ({ chainId: 84532, escrow: ESC, tier, payout, now });
let shown = 0;
const show = (id, what, got) => { shown++; console.log(`[${id}] ${what}\n      observed: ${typeof got === 'string' ? got : JSON.stringify(got, (_, v) => (typeof v === 'bigint' ? `${v}n` : v))}`); };

// F-FRONT-01: a quote costs nothing and commits to nothing; the lowest number takes the offer,
// and the offer then names that fronter alone (escrow: NotFronter for anyone else).
{
  const house = q(HOUSE, { final: 39 });
  const sybil = q(SYBIL, { final: 0 }, { maxZat: '18446744073709551615' });
  const pick = pickQuote([house, sybil], opts('final'));
  show('F-FRONT-01', 'house quotes final=39, a never-fronting address quotes final=0: who gets the offer', pick);
  if (pick.fronter !== SYBIL) throw new Error('expected the 0-bps quote to win');
  const before = { fronter: '0x0000000000000000000000000000000000000000', minOut: (1_000_000n * 90n) / 100n };
  show('F-FRONT-01', 'before open fronting the posted-claim offer was open to anyone (fronter 0)', before);
}

// F-FRONT-03: the tab takes a quote without any signature check (sig "0x"), so the list is the
// executor's (or whoever answers for it) word, not the fronters'.
{
  const forged = q(SYBIL, { 0: CAP_A_BPS, final: CAP_A_BPS }); // sig: '0x'
  show('F-FRONT-03', 'a quote with an empty signature, at Cap A, as the only one served', pickQuote([forged], opts('0')));
  // looser parsing than the worker (fronters.rs from_json refuses each of these)
  const odd = [
    ['tier value null', q(SYBIL, { final: null })],
    ['tier value ""', q(SYBIL, { final: '' })],
    ['tier value []', q(SYBIL, { final: [] })],
    ['tier value true', q(SYBIL, { final: true })],
    ['tier value "0x10"', q(SYBIL, { final: '0x10' })],
    ['tier value "1e2"', q(SYBIL, { final: '1e2' })],
    ['tiers is an array, tier "0"', q(SYBIL, [7])],
    ['chain " 84532.0 "', q(SYBIL, { final: 5 }, { chain: ' 84532.0 ' })],
  ];
  for (const [what, quote] of odd) {
    const tier = Array.isArray(quote.message.tiers) ? '0' : 'final';
    show('F-FRONT-03', `${what}: the worker refuses it, the tab`, pickQuote([quote], opts(tier)) || 'skips it');
  }
  for (const bad of ['1.5', 'abc', {}]) {
    let got;
    try { got = pickQuote([q(HOUSE, { final: 39 }), q(SYBIL, { final: 5 }, { maxZat: bad })], opts('final')); } catch (e) { got = `throws ${e.name}: ${e.message}`; }
    show('F-FRONT-03', `maxZat ${JSON.stringify(bad)} in one quote of the list (the good one is lost with it)`, got);
  }
}

// F-FRONT-04: a quote that lives exactly FRONT_QUOTE_TTL = 60 s is never usable (the pick wants
// QUOTE_LEAD_S = 60 more seconds), and one of 61..89 s is usable only part of each publish period.
{
  const at = (ttl, age) => pickQuote([q(HOUSE, { final: 39 }, { expires: String(now - age + ttl) })], opts('final'));
  const usable = (ttl) => { let n = 0; const period = Math.floor(ttl / 3); for (let age = 0; age < period; age++) if (at(ttl, age)) n++; return `${n} of every ${period} s`; };
  show('F-FRONT-04', `lead ${QUOTE_LEAD_S} s; seconds of each publish period (TTL/3) in which the freshest quote can be picked`, { 60: usable(60), 75: usable(75), 89: usable(89), 90: usable(90), 300: usable(300) });
  show('F-FRONT-04', 'TTL 60, one second after signing', at(60, 1) || 'no quote: the offer goes out at 90 % (the fronter then pays the Cap A floor, 500 bps)');
}

console.log(`audit_fable_front_pick: ${shown} observations printed`);
