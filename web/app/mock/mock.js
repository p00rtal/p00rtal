// The clearnet mirror's mock walk-through (web/app/build.py --clearnet-mock). Stage of the live app:
// private testnet; this file touches no chain at all.
//
// The live app runs only over Tor, at the onion address. A mirror (eth.limo, wei.domains) is a
// gateway we do not run: it sees the visitor's IP, ends TLS and could change files. So the mirror's
// app is this mock: the guided card and the advanced views against a fake chain kept in this tab's
// memory. It makes no request of any kind (the page's CSP has connect-src 'none'; web/app/mock-check.py
// loads it in headless Firefox and fails on any request outside the built files), loads no WASM,
// stores nothing, and takes no words: it makes throwaway ones from a list no wallet uses.
//
// Deterministic: the fake chain moves by the modelled durations of each step (virtual time), never
// by the wall clock, so the same steps always give the same blocks and hashes; the speed setting
// only changes how long the page waits between them. The durations are the ones measured on the
// private testnet: an internal record,
// RECORD-84532-first-round-trip-2026-12-07.md and RECORD-swapdesk-live-2026-12-08.md.

const $ = (id) => document.getElementById(id);
const q = new URLSearchParams(location.search);

function el(tag, text, attrs = {}, kids = []) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = text;
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'on') for (const [ev, f] of Object.entries(v)) e.addEventListener(ev, f);
    else if (v === true) e.setAttribute(k, '');
    else if (v !== false && v !== null && v !== undefined) e.setAttribute(k, v);
  }
  for (const c of kids) if (c) e.append(c);
  return e;
}

// ------------------------------------------------------------------ the mock's numbers

// Throwaway words: none of them is in the BIP-39 English list, so they can never be a real wallet's seed.
const WORDS = ('teapot pancake puddle wobble pickle waffle kazoo banjo doodle gizmo sprocket tadpole yodel bumble crumpet '
  + 'dumpling fiddle gumdrop hiccup igloo lollipop marmot nugget parsnip quokka raisin scone trombone ukulele velcro '
  + 'wigwam yoyo zeppelin biscuit cobweb dandelion eggnog flapjack goblin hammock inkpot jellybean kettle limerick '
  + 'mitten nutmeg pretzel quibble rhubarb spatula thimble vortex whisker yonder zucchini otter walrus pebble jigsaw zigzag').split(' ');

const ASSETS = ['tzZEC', 'pUSD', 'pBTC', 'pETH'];
const DEC = { ETH: 8, ZEC: 8, tzZEC: 8, pUSD: 6, pBTC: 8, pETH: 8 };
// USD a unit: tzZEC from the first desk swap (749.84, 2026-12-08); pBTC from the record's quote
// (500 pUSD -> 0.01060226 pBTC at the 1.50 % spread); pETH from tools/econ/prices-2026-11-23.json.
const PRICE = { tzZEC: 749.84, pUSD: 1, pBTC: 46452.2, pETH: 1740.17 };
const SPREAD = 0.015;
const SWAP_MAX_USD = 1000;
const RELAY_FEE = 52142; // 0.00052142 tzZEC a p00l action, at the desk's prices (2026-12-08)
const BACK_FEE = 73211; // 0.002 reserved, 0.00126789 paid out on 2026-12-07: the house's costs per trip
const ZEC_FEE = 10000; // 0.0001 test ZEC, the Zcash network fee
const FAUCET = { ETH: 10000, tzZEC: 10000000, pUSD: 100000000, pBTC: 200000, pETH: 5000000 }; // mock amounts
const EVM0 = 68863400; // Base Sepolia's height on 2026-12-08; 200 ms blocks
const ZC0 = 2400; // our Zcash test chain's height on 2026-12-07; about 75 s a block

const SPEEDS = [['as measured', 1], ['10 times faster', 10], ['60 times faster', 60]];
let SPEED = q.get('speed') === 'max' ? 0 : 10;

// ------------------------------------------------------------------ the fake chain, in memory

const ST = {
  t: 0, n: 0, wordSets: 0, txs: [],
  words: null, birthday: null, ask: null, picked: {}, saved: false, refused: false,
  evm: null, zaddr: null, paddr: null,
  bal: { ETH: 0, tzZEC: 0, pUSD: 0, pBTC: 0, pETH: 0 }, zec: 0,
  pool: { tzZEC: 0, pUSD: 0, pBTC: 0, pETH: 0 },
  coins: false, out: null, back: null, acts: [], logs: {},
  dir: 'out', ptab: 'deposit', gated: false, view: 'guided', warn: '', warnAt: 'bridge',
  f: { out: '0.01', back: '0.002', passet: 'tzZEC', pamt: '0.05', pto: 0, pswapto: 'pUSD' },
};
let BUSY = null;

function mix(n) { // xorshift32 from a counter: the mock's hashes, the same every time
  let s = (Math.imul(n + 1, 2654435761) ^ 0x9e3779b9) >>> 0;
  return () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s; };
}
function fake(n, chars) {
  const r = mix(n);
  let h = '';
  while (h.length < chars) h += r().toString(16).padStart(8, '0');
  return h.slice(0, chars);
}
// "fa4e" ("fake") opens every mock hash and EVM address; the Zcash and p00l addresses carry "mock",
// whose "o" no bech32 string may hold, so none of them can be a real one.
const fakeHash = () => '0xfa4e' + fake(++ST.n, 60);
const evmH = () => EVM0 + Math.floor(ST.t / 0.2);
const zcH = () => ZC0 + Math.floor(ST.t / 75);

function tx(chain, kind, what, extra = {}) {
  const t = { hash: chain === 'zcash' ? fakeHash().slice(2) : fakeHash(), chain, kind, what,
    block: chain === 'zcash' ? zcH() : evmH(), t: ST.t, ...extra };
  ST.txs.push(t);
  return t;
}

const fmt = (u, a) => (u / 10 ** DEC[a]).toFixed(DEC[a]);
function parseAmt(text, a) {
  const m = /^\s*(\d{1,9})(?:\.(\d*))?\s*$/.exec(text || '');
  if (!m || (m[2] || '').length > DEC[a]) throw new Error(`"${text}" is not an amount: digits, and at most ${DEC[a]} after the point`);
  return Number(m[1]) * 10 ** DEC[a] + Number((m[2] || '').padEnd(DEC[a], '0') || 0);
}
const short = (h) => `${h.slice(0, 10)}…${h.slice(-6)}`;
const mins = (s) => (s >= 90 ? `${Math.round(s / 60)} min` : `${Math.round(s * 10) / 10} s`);
function log(step, line) { (ST.logs[step] ||= []).push(`t+${mins(ST.t)}  ${line}`); }

// ------------------------------------------------------------------ steps run on virtual time

function pause(s) {
  const ms = SPEED ? (s * 1000) / SPEED : 0;
  return new Promise((res) => {
    const done = () => { if (BUSY) BUSY.skip = null; clearTimeout(timer); res(); };
    const timer = setTimeout(done, SPEED ? ms : 5);
    if (BUSY && ms > 3000) BUSY.skip = done;
  });
}

async function run(step, phases, after) {
  if (BUSY) return;
  BUSY = { step, say: '', skip: null };
  ST.warn = '';
  ST.warnAt = PTABS.includes(step) ? 'pool' : 'bridge';
  try {
    for (const p of phases) {
      BUSY.say = p.say;
      BUSY.measured = p.s;
      render();
      await pause(p.s);
      ST.t += p.s;
      const said = p.do ? p.do() : null;
      log(step, said || p.say);
    }
    if (after) after();
  } finally {
    BUSY = null;
    render();
  }
}

// ------------------------------------------------------------------ the actions

function makeWords() {
  const r = mix(1000 + ST.wordSets++);
  ST.words = Array.from({ length: 24 }, () => WORDS[r() % WORDS.length]);
  ST.birthday = zcH();
  const r2 = mix(2000 + ST.wordSets);
  ST.ask = [2 + (r2() % 10), 13 + (r2() % 10)];
  ST.picked = {};
  ST.saved = false;
  ST.evm = '0xfa4e' + fake(3000 + ST.wordSets, 36);
  ST.zaddr = 'utest1mock' + fake(4000 + ST.wordSets, 50);
  ST.paddr = 'p00rpool1mock' + fake(5000 + ST.wordSets, 40);
  log('words', `24 mock words made in this tab; birthday height ${ST.birthday}`);
  render();
}

function pick(i, w) {
  ST.picked[i] = w;
  if (ST.ask.every((k) => ST.picked[k] === ST.words[k - 1])) {
    ST.saved = true;
    log('words', 'words checked: the two asked were right');
  }
  render();
}

function faucet() {
  const pay = (a) => () => { ST.bal[a] += FAUCET[a]; tx('base', 'faucet payout', `${fmt(FAUCET[a], a)} ${a === 'ETH' ? 'test ETH' : a} to ${short(ST.evm)}`); return `paid ${fmt(FAUCET[a], a)} ${a}`; };
  run('coins', [
    { s: 1.5, say: 'checking the mock invite code (the mock needs none; never paste a real code into a mirror)' },
    { s: 60, say: 'working the faucet\'s proof of work in this tab: about a minute on a PC, 103 s on a phone (2026-12-07)', do: () => 'proof of work done: 2,240 tries (the phone\'s count)' },
    { s: 1.6, say: 'the faucet pays test ETH', do: pay('ETH') },
    { s: 0.6, say: 'the faucet pays test zZEC', do: pay('tzZEC') },
    { s: 0.6, say: 'the faucet pays pUSD', do: pay('pUSD') },
    { s: 0.6, say: 'the faucet pays pBTC', do: pay('pBTC') },
    { s: 0.6, say: 'the faucet pays pETH', do: pay('pETH') },
    { s: 0.8, say: 'the ZEC claim\'s proof of work (16 tries, 0.8 s)' },
    { s: 7, say: 'the faucet sends 0.1 shielded test ZEC', do: () => { tx('zcash', 'faucet payment', `0.1 test ZEC to ${short(ST.zaddr)}, shielded`); return 'sent 0.1 test ZEC'; } },
    { s: 104, say: 'waiting for this tab\'s wallet to find it on our Zcash test chain (104 s on 2026-12-07)', do: () => { ST.zec += 10000000; return 'found 0.1 shielded test ZEC'; } },
  ], () => { ST.coins = true; act('test coins', 'done', 'test ETH, test zZEC, pUSD, pBTC, pETH; 0.1 shielded test ZEC'); });
}

function setWarn(msg, where) { ST.warn = msg; ST.warnAt = where; render(); }
function act(what, chip, sub) { ST.acts.unshift({ what, chip, sub, t: ST.t }); }

function checkNoBusy() { if (BUSY) throw new Error('one step at a time: wait for the one running'); }

function bridgeOut() {
  try {
    checkNoBusy();
    const amt = parseAmt(ST.f.out, 'tzZEC');
    if (amt < 25000 || amt > 1000000) throw new Error('an exit is from 0.00025 to 0.01 test zZEC');
    if (amt > ST.bal.tzZEC) throw new Error('not enough mock test zZEC: get mock test coins first');
    ST.out = { amt, s: 'signing' };
    run('out', [
      { s: 1, say: 'signing the permit and the exit order in this tab', do: () => { ST.out.digest = fakeHash(); return `signed: permit and exit order, digest ${short(ST.out.digest)}; 256 one-time receivers made, root ${short(fakeHash())}`; } },
      { s: 17, say: 'the house executor sends the permit, then the exit order (17 s apart on 2026-12-07); the house pays the gas', do: () => {
        tx('base', 'permit', 'zZEC permit for the escrow');
        tx('base', 'exit order', `exit of ${fmt(amt, 'tzZEC')} test zZEC: amount public, receivers sealed`);
        ST.bal.tzZEC -= amt; ST.out.s = 'locked'; return 'locked: the exit order is on chain'; } },
      { s: 8, say: 'a house LP reserves the order', do: () => { tx('base', 'reserve', 'an LP reserves the exit'); return 'reserved by the house LP'; } },
      { s: 12, say: 'the LP pays shielded test ZEC to one of your one-time receivers (20 s after the open, 2026-12-07)', do: () => { tx('zcash', 'exit payment', `${fmt(amt, 'ZEC')} test ZEC to a one-time receiver, shielded`); ST.out.s = 'paid'; return 'paid on our Zcash test chain'; } },
      { s: 83, say: 'waiting for the payment to be mined and found by this tab\'s wallet', do: () => { ST.zec += amt; ST.out.s = 'received'; return `received ${fmt(amt, 'ZEC')} shielded test ZEC`; } },
    ], () => act(`bridge out ${fmt(amt, 'tzZEC')} test zZEC`, 'received', `${fmt(amt, 'ZEC')} shielded test ZEC in this tab's mock wallet`));
  } catch (e) { setWarn(e.message, 'bridge'); }
}

function bridgeBack() {
  try {
    checkNoBusy();
    const amt = parseAmt(ST.f.back, 'ZEC');
    if (amt < 100000 || amt > 1000000) throw new Error('bridge back is from 0.001 to 0.01 test ZEC');
    if (amt + ZEC_FEE > ST.zec) throw new Error('not enough mock shielded test ZEC: bridge out first');
    const payout = amt - BACK_FEE;
    ST.back = { amt, payout, s: 'reserving' };
    run('back', [
      { s: 1, say: 'signing the reserve in this tab' },
      { s: 120, say: 'finding a provider\'s open order (usually a few minutes)', do: () => { tx('base', 'reserve', `a reserve of ${fmt(amt, 'tzZEC')} test zZEC against a provider's order, sponsored by the house`); ST.back.s = 'reserved'; return 'reserved'; } },
      { s: 19.8, say: 'proving and signing the shielded payment in this tab (19.8 s, 9,166 bytes)' },
      { s: 83, say: 'paying the provider; mined on our Zcash test chain (83 s after sending)', do: () => { ST.zec -= amt + ZEC_FEE; tx('zcash', 'payment', `${fmt(amt, 'ZEC')} test ZEC to the provider, shielded; fee 0.0001`); ST.back.s = 'paid'; return 'paid'; } },
      { s: 3300, say: 'waiting for a final checkpoint 24 blocks above your payment (about 55 min on 2026-12-07)', do: () => { tx('base', 'checkpoint', `our Zcash chain's checkpoint at ${zcH()}, final`); ST.back.s = 'checkpoint'; return 'a final checkpoint covers the payment'; } },
      { s: 30, say: 'the tab hands its claim kit; the house executor claims', do: () => { tx('base', 'claim', 'the fill is claimed with the payment\'s proof'); ST.back.s = 'claimed'; return 'claimed; the tab could close now'; } },
      { s: 1200, say: 'the 20-minute claim window', do: () => { tx('base', 'settle', `${fmt(payout, 'tzZEC')} test zZEC released to ${short(ST.evm)}`); ST.bal.tzZEC += payout; ST.back.s = 'settled'; return `settled: ${fmt(payout, 'tzZEC')} test zZEC back`; } },
    ], () => act(`bridge back ${fmt(amt, 'ZEC')} test ZEC`, 'settled', `${fmt(payout, 'tzZEC')} test zZEC back; 1 h 17 min door to door, as on 2026-12-07`));
  } catch (e) { setWarn(e.message, 'bridge'); }
}

const RECIPIENTS = ['p00rpool1mockfriend0a7c3e9b', 'p00rpool1mockdesk0f12d5a6c'];

function poolAction(kind) {
  try {
    checkNoBusy();
    const a = ST.f.passet;
    const amt = parseAmt(ST.f.pamt, a);
    if (amt <= 0) throw new Error('an amount above zero');
    if (kind === 'deposit') {
      if (amt > ST.bal[a]) throw new Error(`not enough mock ${a} on the EVM side`);
      return run('deposit', [
        { s: 1, say: 'signing the permit and the deposit in this tab' },
        { s: 4, say: 'the house sends them (a deposit is public: asset and amount)', do: () => { ST.bal[a] -= amt; ST.pool[a] += amt; tx('base', 'p00l deposit', `${fmt(amt, a)} ${a} into the p00l: public by design`); return `deposited ${fmt(amt, a)} ${a}`; } },
      ], () => act(`p00l deposit ${fmt(amt, a)} ${a}`, 'done', 'asset and amount public, as every deposit'));
    }
    const fee = RELAY_FEE + (a === 'tzZEC' ? amt : 0);
    if (ST.pool.tzZEC < fee || (a !== 'tzZEC' && ST.pool[a] < amt)) throw new Error('not enough in the mock p00l (each action\'s relayer fee is 0.00052142 test zZEC from a zZEC note): deposit first');
    const prove = { s: 0.65, say: 'proving in this tab: a hash-based STARK proof (0.61 to 0.66 s on a PC, 0.60 to 0.93 s on a phone)', do: () => 'proved (mock: nothing was proven)' };
    const parts = (what) => [
      { s: 7, say: 'the relayer sends part 1 (144,772 bytes of calldata, 8,509,421 gas, paid by the house)', do: () => { tx('base', `${what}, part 1`, 'two notes spent, two made; no amount, no recipient, only the fee asset'); return 'part 1 in a block'; } },
      { s: 2, say: 'part 2 (4,369,284 gas), 2 s after part 1', do: () => { tx('base', `${what}, part 2`, 'the proof\'s second half'); return 'part 2 in a block'; } },
    ];
    if (kind === 'send') {
      const to = RECIPIENTS[ST.f.pto];
      return run('send', [prove, ...parts('p00l transfer'), { s: 0.1, say: 'done', do: () => { ST.pool[a] -= amt; ST.pool.tzZEC -= RELAY_FEE; return `sent ${fmt(amt, a)} ${a} to ${to}`; } }],
        () => act(`p00l send ${fmt(amt, a)} ${a}`, 'done', `to ${to}; 9 to 17.6 s request to receipt on the testnet`));
    }
    if (kind === 'withdraw') {
      return run('withdraw', [prove, ...parts('p00l withdrawal'), { s: 0.1, say: 'done', do: () => { ST.pool[a] -= amt; ST.pool.tzZEC -= RELAY_FEE; ST.bal[a] += amt; tx('base', 'p00l payout', `${fmt(amt, a)} ${a} to ${short(ST.evm)}: on the way out, amount and address are public`); return `withdrew ${fmt(amt, a)} ${a}`; } }],
        () => act(`p00l withdraw ${fmt(amt, a)} ${a}`, 'done', 'the amount and your EVM address are public on the way out'));
    }
    if (kind === 'swap') {
      const b = ST.f.pswapto;
      const qo = quote(a, b, amt);
      if (qo.err) throw new Error(qo.err);
      return run('swap', [
        { s: 0.68, say: 'proving the payment to the desk in this tab (0.68 s on 2026-12-08)', do: () => 'proved (mock)' },
        ...parts('swap payment'),
        { s: 2.8, say: 'receipt: 12.5 s from request (2026-12-08)', do: () => { ST.pool[a] -= amt; ST.pool.tzZEC -= RELAY_FEE; return 'paid the desk'; } },
        { s: 12, say: 'the desk pays the quote into your p00l, in two parts (about 12 s after the payment\'s block)', do: () => { tx('base', 'desk payout, part 1', 'a private transfer from the desk'); tx('base', 'desk payout, part 2', 'a private transfer from the desk'); return 'the desk paid'; } },
        { s: 4, say: 'this tab reads the new notes', do: () => { ST.pool[b] += qo.out; return `got ${fmt(qo.out, b)} ${b}, exactly the quote`; } },
      ], () => act(`swap ${fmt(amt, a)} ${a} for ${fmt(qo.out, b)} ${b}`, 'done', `spread 1.50 %; ${a} at ${PRICE[a]} USD (mock prices)`));
    }
  } catch (e) { setWarn(e.message, 'pool'); }
}

function quote(a, b, amt) {
  if (a === b) return { err: 'pick two different assets' };
  const usd = (amt / 10 ** DEC[a]) * PRICE[a];
  if (usd > SWAP_MAX_USD) return { err: 'the desk refuses it: too_large (1,000 USD a swap)' };
  return { out: Math.round((usd * (1 - SPREAD) / PRICE[b]) * 10 ** DEC[b]), usd };
}

// ------------------------------------------------------------------ never take real words

const REFUSE = 'Never type real words into a mirror. This mock takes no words and makes throwaway ones; it has no field for them.';
// Amount fields only; anything that looks like words is cleared, never kept or read further.
function guard(input, key, onChange) {
  input.addEventListener('paste', (e) => {
    const t = (e.clipboardData && e.clipboardData.getData('text')) || '';
    if (/[a-z]{3,}/i.test(t)) { e.preventDefault(); setWarn(REFUSE, key === 'pamt' ? 'pool' : 'bridge'); }
  });
  input.addEventListener('input', () => {
    if (/[a-z]{3,}/i.test(input.value)) { input.value = ''; ST.f[key] = ''; setWarn(REFUSE, key === 'pamt' ? 'pool' : 'bridge'); return; }
    ST.f[key] = input.value;
    if (onChange) onChange();
  });
}
function amountInput(id, key, label, onChange) {
  const i = el('input', null, { id, inputmode: 'decimal', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', 'aria-label': label });
  i.value = ST.f[key];
  guard(i, key, onChange);
  if (BUSY) i.disabled = true;
  return i;
}

// ------------------------------------------------------------------ rendering

const mockTag = () => el('span', 'MOCK', { class: 'mock-tag' });
const btn = (text, on, attrs = {}) => el('button', text, { type: 'button', ...attrs, disabled: !!(BUSY || attrs.disabled), on: { click: on } });

function busyBox(step) {
  if (!BUSY || BUSY.step !== step) return null;
  return el('div', null, { class: 'g-status', role: 'status' }, [
    el('p', `${BUSY.say} · ${mins(BUSY.measured)} as measured`, { class: 'wait' }),
    BUSY.skip ? el('button', 'skip this wait', { type: 'button', class: 'quiet', id: 'b-skip', on: { click: () => BUSY && BUSY.skip && BUSY.skip() } }) : null,
  ]);
}
const warnBox = (where) => (ST.warn && ST.warnAt === where ? el('p', ST.warn, { class: 'err', role: 'alert', id: 'warn' }) : null);

function wordsBlock() {
  return el('div', null, {}, [
    el('p', 'Your 24 mock words. They are throwaway: no wallet uses these words, so they can never hold anything. In the live app, these are your one backup and you write them on paper.', { class: 'note' }),
    el('ol', null, { class: 'words words-mock', id: 'words' }, ST.words.map((w) => el('li', w))),
    el('p', `birthday height ${ST.birthday} (mock)`, { class: 'mono note' }),
  ]);
}
function checkBlock() {
  return el('div', null, { id: 'check' }, ST.ask.map((k) => {
    const opts = [...new Set([ST.words[k - 1], WORDS[(k * 7) % WORDS.length], WORDS[(k * 11 + 3) % WORDS.length], WORDS[(k * 13 + 5) % WORDS.length]])].sort();
    return el('div', null, {}, [
      el('p', `Tap word ${k}:`, { class: 'lead' }),
      el('div', null, { class: 'pick' }, opts.map((w) => btn(w + (ST.picked[k] === w ? (w === ST.words[k - 1] ? ' (right)' : ' (not this one)') : ''), () => pick(k, w), { 'data-pick': `${k}:${w}` }))),
    ]);
  }));
}
function refuseBlock() {
  return ST.refused ? el('p', `Restore is not on the mirror. ${REFUSE} In the live app, over Tor, you type only words that demo made.`, { class: 'refuse', id: 'refused', role: 'alert' }) : null;
}

function renderGuided() {
  const b = [];
  let main = null;
  if (!ST.words) {
    b.push(el('p', 'First, keys. In the live app: your own browser wallet, or 24 words made in the tab. Here: throwaway mock words.', { class: 'g-why' }));
    main = el('div', null, { class: 'g-act' }, [
      btn('make my mock words', makeWords, { class: 'primary', id: 'g-keys' }),
      btn('restore my words', () => { ST.refused = true; render(); }, { id: 'g-restore' }),
    ]);
    b.push(main, refuseBlock());
  } else if (!ST.saved) {
    b.push(wordsBlock(), checkBlock(), refuseBlock());
  } else {
    const legs = [];
    b.push(el('div', null, { class: 'seg', role: 'group', 'aria-label': 'direction' }, [
      btn('out', () => { ST.dir = 'out'; render(); }, { 'aria-pressed': String(ST.dir === 'out'), id: 'g-dir-out' }),
      btn('back', () => { ST.dir = 'back'; render(); }, { 'aria-pressed': String(ST.dir === 'back'), id: 'g-dir-back' }),
    ]));
    const out = ST.dir === 'out';
    const key = out ? 'out' : 'back';
    let recv = '?';
    try { const a = parseAmt(ST.f[key], 'tzZEC'); recv = out ? fmt(a, 'ZEC') : fmt(Math.max(0, a - BACK_FEE), 'tzZEC'); } catch { /* shown on press */ }
    const recvOut = el('output', recv, { class: 'leg-amt', id: 'g-to-amt' });
    const onAmt = () => { try { const a = parseAmt(ST.f[key], 'tzZEC'); recvOut.textContent = out ? fmt(a, 'ZEC') : fmt(Math.max(0, a - BACK_FEE), 'tzZEC'); } catch { recvOut.textContent = '?'; } };
    legs.push(el('div', null, { class: 'leg' }, [
      el('div', null, { class: 'leg-top' }, [el('span', 'you send'), el('span', out ? 'Base Sepolia (mock)' : 'our Zcash test chain (mock)', { class: 'chain' })]),
      el('div', null, { class: 'leg-row' }, [el('span', null, { class: 'leg-amt' }, [amountInput('g-amt', key, 'amount you send', onAmt)]),
        el('span', null, { class: 'asset' }, [el('img', null, { src: `../brand/coin-${out ? 'zzec' : 'zec'}.svg`, alt: '', width: 24, height: 24 }), el('span', out ? 'test zZEC' : 'shielded test ZEC')])]),
      el('p', `in this tab: ${out ? fmt(ST.bal.tzZEC, 'tzZEC') + ' test zZEC' : fmt(ST.zec, 'ZEC') + ' shielded test ZEC'} (mock)`, { class: 'leg-sub' }),
    ]));
    legs.push(el('div', '↓', { class: 'g-arrow', 'aria-hidden': 'true' }));
    legs.push(el('div', null, { class: 'leg' }, [
      el('div', null, { class: 'leg-top' }, [el('span', 'you receive'), el('span', out ? 'our Zcash test chain (mock)' : 'Base Sepolia (mock)', { class: 'chain' })]),
      el('div', null, { class: 'leg-row' }, [recvOut, el('span', null, { class: 'asset' }, [el('img', null, { src: `../brand/coin-${out ? 'zec' : 'zzec'}.svg`, alt: '', width: 24, height: 24 }), el('span', out ? 'shielded test ZEC' : 'test zZEC')])]),
    ]));
    b.push(...legs);
    b.push(el('p', out ? 'exit: 0.00025 to 0.01 test zZEC; the house sends it and pays the gas' : `bridge back: 0.001 to 0.01; the house's costs are about 0.00073211 a trip (37 % of 0.002 on 2026-12-07), plus a 0.0001 network fee`, { class: 'g-fee' }));
    let primary;
    if (!ST.coins) primary = btn('get mock test coins', faucet, { class: 'primary', id: 'g-coins' });
    else if (out) primary = btn('bridge to shielded ZEC', bridgeOut, { class: 'primary', id: 'g-out' });
    else primary = btn('bridge back', bridgeBack, { class: 'primary', id: 'g-back' });
    b.push(el('div', null, { class: 'g-act' }, [primary,
      ST.back && ST.back.s === 'settled' ? btn('see it in the explorer', () => go('explorer'), { id: 'g-see' }) : null]));
    if (!ST.coins) b.push(el('p', 'The live faucet takes your invite code; the mock needs none. Never paste a real code into a mirror.', { class: 'g-why' }));
  }
  b.push(warnBox('bridge'), BUSY && ['coins', 'out', 'back'].includes(BUSY.step) ? busyBox(BUSY.step) : null);
  $('g-body').replaceChildren(...b.filter(Boolean));

  const outT = [['keys', ST.saved], ['coins', ST.coins], ['locked', ST.out && ST.out.s !== 'signing'], ['paid', ST.out && ['paid', 'received'].includes(ST.out.s)], ['received', ST.out && ST.out.s === 'received']];
  const backOrder = ['reserved', 'paid', 'checkpoint', 'claimed', 'settled'];
  const at = ST.back ? backOrder.indexOf(ST.back.s) : -1;
  const backT = backOrder.map((w, i) => [w, at >= i]);
  const track = ST.dir === 'out' || !ST.saved ? outT : backT;
  let now = false;
  $('g-track').replaceChildren(...track.map(([w, done]) => {
    let s = done ? 'done' : 'todo';
    if (!done && !now) { s = 'now'; now = true; }
    return el('li', null, { 'data-s': s }, [el('span', null, { class: 'dot' }), el('span', w, { class: 'tn' })]);
  }));

  renderPoolCard();
  $('g-acts').replaceChildren(...(ST.acts.length ? ST.acts.map((a) => el('li', null, {}, [
    el('span', null, { class: 'act-what' }, [el('span', a.what), el('span', a.chip, { class: 'chip' })]),
    el('span', `${a.sub} · t+${mins(a.t)} on the mock clock`, { class: 'act-sub' }),
  ])) : [el('li', 'Nothing yet.', { class: 'empty' })]));
}

function poolFields(prefix) {
  const kids = [];
  const sel = el('select', null, { id: `${prefix}-asset`, 'aria-label': 'asset', disabled: !!BUSY, on: { change: (e) => { ST.f.passet = e.target.value; render(); } } },
    ASSETS.map((a) => el('option', a, { value: a, selected: ST.f.passet === a })));
  const quoteLine = el('p', '', { class: 'leg-sub', id: `${prefix}-quote`, role: 'status' });
  const upd = () => {
    if (ST.ptab !== 'swap') return;
    try { const qo = quote(ST.f.passet, ST.f.pswapto, parseAmt(ST.f.pamt, ST.f.passet)); quoteLine.textContent = qo.err || `the desk quotes ${fmt(qo.out, ST.f.pswapto)} ${ST.f.pswapto} (spread 1.50 %, mock prices)`; } catch (e) { quoteLine.textContent = e.message; }
  };
  kids.push(el('div', null, { class: 'leg' }, [
    el('div', null, { class: 'leg-top' }, [el('span', { deposit: 'you deposit', send: 'you send', withdraw: 'you withdraw', swap: 'you pay' }[ST.ptab]), el('span', 'Base Sepolia p00l (mock)', { class: 'chain' })]),
    el('div', null, { class: 'leg-row' }, [el('span', null, { class: 'leg-amt' }, [amountInput(`${prefix}-amt`, 'pamt', 'amount', upd)]), el('span', null, { class: 'asset' }, [sel])]),
    el('p', `in the p00l: ${fmt(ST.pool[ST.f.passet], ST.f.passet)} · on the EVM side: ${fmt(ST.bal[ST.f.passet], ST.f.passet)} (mock)`, { class: 'leg-sub' }),
  ]));
  if (ST.ptab === 'send') {
    kids.push(el('label', 'send to (a mock p00l address; the live app takes a p00rpool1 address)', { class: 'k', for: `${prefix}-to` }));
    kids.push(el('select', null, { id: `${prefix}-to`, disabled: !!BUSY, on: { change: (e) => { ST.f.pto = Number(e.target.value); } } },
      RECIPIENTS.map((r, i) => el('option', r, { value: i, selected: ST.f.pto === i }))));
  }
  if (ST.ptab === 'swap') {
    kids.push(el('label', 'you get, from the house\'s swap desk', { class: 'k', for: `${prefix}-swapto` }));
    kids.push(el('select', null, { id: `${prefix}-swapto`, disabled: !!BUSY, on: { change: (e) => { ST.f.pswapto = e.target.value; upd(); } } },
      ASSETS.map((a) => el('option', a, { value: a, selected: ST.f.pswapto === a }))));
    kids.push(quoteLine);
    upd();
  }
  return kids;
}

const PTABS = ['deposit', 'send', 'withdraw', 'swap'];
const PWHY = {
  deposit: 'A deposit is public by design: the asset and the amount. You sign a permit and the deposit; the house sends them.',
  send: 'A private transfer: the chain sees two old notes spent and two new ones, not the amount or the recipient.',
  withdraw: 'Proven in the tab like a transfer. On the way out, the amount and your EVM address are public.',
  swap: 'The house\'s swap desk: you pay it privately inside the p00l and it pays the quote back into your p00l. At most 1,000 USD a swap.',
};
function renderPoolCard() {
  $('g-ptabs').replaceChildren(...PTABS.map((t) => btn(t, () => { ST.ptab = t; ST.warn = ''; render(); }, { 'aria-pressed': String(ST.ptab === t), id: `g-pt-${t}` })));
  const kids = [el('p', PWHY[ST.ptab], { class: 'g-plede' }), ...poolFields('g-p')];
  kids.push(el('div', null, { class: 'g-act' }, [ST.coins
    ? btn({ deposit: 'deposit into the p00l', send: 'prove and send', withdraw: 'prove and withdraw', swap: 'prove and swap' }[ST.ptab], () => poolAction(ST.ptab), { class: 'primary', id: 'g-pgo' })
    : btn('get mock test coins first', () => {}, { disabled: true, id: 'g-pgo' })]));
  if (ST.coins) kids.push(el('p', `your short p00l address (mock): ${ST.paddr}`, { class: 'leg-sub' }));
  if (BUSY && PTABS.includes(BUSY.step)) kids.push(busyBox(BUSY.step));
  kids.push(warnBox('pool'));
  $('g-pbody').replaceChildren(...kids.filter(Boolean));
}

function stepLi(id, title, state, body, logKey) {
  const lines = ST.logs[logKey || id] || [];
  return el('li', null, { id: `a-${id}` }, [
    el('span', { done: 'done', now: 'now', wait: 'waiting', todo: 'not yet', next: 'open it' }[state], { class: 'st', 'data-s': state }),
    el('span', title, { class: 'step-title' }), ' ', mockTag(),
    ...body,
    lines.length ? el('pre', lines.join('\n'), { class: 'log' }) : null,
  ]);
}

function renderTrip() {
  const st = (done, ready, step) => (BUSY && BUSY.step === step ? 'wait' : done ? 'done' : ready ? 'now' : 'todo');
  const out = ST.out && ST.out.s === 'received', back = ST.back && ST.back.s === 'settled';
  const items = [
    stepLi('words', '1. your 24 words', st(!!ST.words, true, 'words'), [
      el('p', 'The live app makes them in the tab from the browser\'s random numbers, with the SDK built for the browser. The mock picks throwaway words from a list no wallet uses.'),
      btn(ST.words ? 'make other mock words' : 'make my mock words', makeWords, { class: ST.words ? '' : 'primary', id: 'a-make' }),
      btn('I have my words from this demo', () => { ST.refused = true; render(); }, { id: 'a-restore' }),
      refuseBlock(),
      ST.words ? wordsBlock() : null,
      el('p', ST.words ? `EVM address (mock): ${ST.evm}\nshielded address (mock): ${ST.zaddr}` : '', { class: 'out' }),
    ]),
    stepLi('save', '2. save your keys', st(ST.saved, !!ST.words, 'save'), ST.words && !ST.saved ? [checkBlock()] : [el('p', ST.saved ? 'checked.' : 'Make your mock words first.', { class: 'why' })]),
    stepLi('coins', '3. test coins', st(ST.coins, ST.saved, 'coins'), [
      el('p', 'The live faucet takes your invite code and a short proof of work, then pays test ETH, test zZEC, pUSD, pBTC and pETH on Base Sepolia, and shielded test ZEC on our Zcash test chain. The mock takes no code: never paste a real one into a mirror.'),
      btn('get mock test coins', faucet, { class: ST.saved && !ST.coins ? 'primary' : '', id: 'a-coins', disabled: !ST.saved || ST.coins }),
      busyBox('coins'),
      el('p', ST.coins ? `EVM side: ${['ETH', ...ASSETS].map((a) => `${fmt(ST.bal[a], a)} ${a}`).join(' · ')}\nshielded: ${fmt(ST.zec, 'ZEC')} test ZEC` : '', { class: 'out' }),
    ]),
    stepLi('out', '4. bridge out', st(out, ST.coins, 'out'), [
      el('p', null, {}, [el('label', 'amount, test zZEC (0.00025 to 0.01)', { class: 'k', for: 'a-out-amt' }), el('br'), amountInput('a-out-amt', 'out', 'amount to bridge out')]),
      btn('sign and bridge out', bridgeOut, { class: ST.coins && !out ? 'primary' : '', id: 'a-out', disabled: !ST.coins }), busyBox('out'),
    ]),
    stepLi('back', '5. bridge back', st(back, out, 'back'), [
      el('p', null, {}, [el('label', 'amount, test ZEC (0.001 to 0.01)', { class: 'k', for: 'a-back-amt' }), el('br'), amountInput('a-back-amt', 'back', 'amount to bridge back')]),
      el('p', 'The payout and the fee share are shown before signing; on 2026-12-07, 0.002 reserved paid out 0.00126789 (37 % fees, as the house\'s costs are about fixed per trip).', { class: 'why' }),
      btn('reserve and pay', bridgeBack, { class: out && !back ? 'primary' : '', id: 'a-back', disabled: !out }), busyBox('back'),
    ]),
  ];
  if (warnBox('bridge')) items.push(el('li', null, {}, [warnBox('bridge')]));
  $('trip-steps').replaceChildren(...items);
}

function renderPools() {
  const items = PTABS.map((t, i) => {
    const on = ST.ptab === t;
    return stepLi(t, `${i + 1}. ${t}`, BUSY && BUSY.step === t ? 'wait' : on ? 'now' : 'next', [
      el('p', PWHY[t]),
      on ? el('div', null, {}, [...poolFields('a-p'), btn({ deposit: 'deposit', send: 'prove and send', withdraw: 'prove and withdraw', swap: 'prove and swap' }[t], () => poolAction(t), { class: 'primary', id: `a-p-${t}`, disabled: !ST.coins }),
        ST.coins ? null : el('p', 'Get mock test coins first, in the round trip.', { class: 'why' })])
        : btn(`open ${t}`, () => { ST.ptab = t; ST.warn = ''; render(); }, { id: `a-open-${t}` }),
      busyBox(t),
    ]);
  });
  items.push(el('li', null, {}, [el('table', null, {}, [
    el('caption', 'balances (mock)'),
    el('tr', null, {}, [el('th', 'asset'), el('th', 'EVM side', { class: 'n' }), el('th', 'p00l', { class: 'n' })]),
    ...ASSETS.map((a) => el('tr', null, {}, [el('td', a), el('td', fmt(ST.bal[a], a), { class: 'n' }), el('td', fmt(ST.pool[a], a), { class: 'n' })])),
  ])]));
  if (warnBox('pool')) items.push(el('li', null, {}, [warnBox('pool')]));
  $('pool-steps').replaceChildren(...items);
}

function renderExplorer() {
  const rows = [...ST.txs].reverse();
  $('ex-body').replaceChildren(
    el('p', `mock heights: Base Sepolia ${evmH().toLocaleString('en')} · our Zcash test chain ${zcH()} · ${ST.txs.length} mock transactions`, { class: 'mono note', id: 'ex-head' }),
    rows.length ? el('table', null, { class: 'stack', id: 'ex-table' }, [
      el('tr', null, {}, ['chain', 'block', 'what', 'public', 'hash'].map((h) => el('th', h))),
      ...rows.map((r) => el('tr', null, {}, [
        el('td', r.chain === 'zcash' ? 'Zcash test (mock)' : 'Base Sepolia (mock)', { 'data-h': 'chain' }),
        el('td', r.block.toLocaleString('en'), { class: 'n', 'data-h': 'block' }),
        el('td', r.kind, { 'data-h': 'what' }),
        el('td', r.what, { 'data-h': 'public' }),
        el('td', short(r.hash), { class: 'mono', 'data-h': 'hash', title: r.hash }),
      ])),
    ]) : el('p', 'No mock transactions yet: walk through the round trip or the p00ls first.', { class: 'note' }),
    el('p', 'The live explorer also takes a viewing key and scans our Zcash chain with it in the tab. The mock takes no keys.', { class: 'note' }),
  );
}

function render() {
  const views = ['gate', 'guided', 'trip', 'pools', 'explorer'];
  const v = ST.gated ? ST.view : 'gate';
  for (const x of views) $(`v-${x}`).hidden = x !== v;
  $('nav-views').hidden = !ST.gated;
  for (const a of document.querySelectorAll('#nav-views a')) {
    if (a.dataset.v === v) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  }
  document.body.classList.toggle('g', v === 'guided' || v === 'gate');
  $('main').classList.toggle('wide', v === 'explorer');
  if (v === 'guided') renderGuided();
  if (v === 'trip') renderTrip();
  if (v === 'pools') renderPools();
  if (v === 'explorer') renderExplorer();
  $('speed-seg').replaceChildren(...SPEEDS.map(([w, s]) => el('button', w, { type: 'button', 'aria-pressed': String(SPEED === s), on: { click: () => { SPEED = s; render(); } } })));
}

function go(view) { location.hash = view; }
function route() {
  const h = location.hash.slice(1);
  ST.view = { advanced: 'trip', trip: 'trip', pools: 'pools', explorer: 'explorer' }[h] || 'guided';
  render();
}

// ------------------------------------------------------------------ the banner, the gate, the theme

function boot() {
  const onion = $('gate-onion').textContent.trim();
  if (location.hostname.endsWith('.onion')) {
    $('tb-where').textContent = `This copy is the mirror's mock, even on an onion. The live app is at ${onion}/app/ in Tor Browser.`;
  }
  if (navigator.clipboard) {
    for (const id of ['tb-copy', 'gate-copy']) {
      $(id).hidden = false;
      $(id).addEventListener('click', async () => {
        try { await navigator.clipboard.writeText(onion); $('gate-copied').textContent = ' copied'; } catch { $('gate-copied').textContent = ' select it and copy it by hand'; }
      });
    }
  }
  $('gate-go').addEventListener('click', () => { ST.gated = true; route(); $('mock-line').scrollIntoView({ block: 'start' }); });
  let dark = matchMedia('(prefers-color-scheme: dark)').matches;
  $('b-theme').addEventListener('click', () => {
    dark = !dark;
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    $('b-theme').textContent = dark ? 'day' : 'night';
  });
  $('b-theme').textContent = dark ? 'day' : 'night';
  addEventListener('hashchange', route);
  route();
}

boot();
