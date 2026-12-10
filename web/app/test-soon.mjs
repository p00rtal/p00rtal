// The `soon` state (web/app/soon.js): what is not live yet is greyed and not pressable, from one list in
// config.json. Stage: private testnet; no network, no chain, no browser (a small stand-in DOM below).
//
//   node web/app/test-soon.mjs
//
// 1. soonList: config.json's `soon` when it is an array (unknown ids dropped); without it, the default
//    of the evidence table (RECORD-app-feature-states-2026-12-09); none in a "local testing" build.
// 2. soonMark greys a listed feature (data-soon, aria-disabled, tabindex -1 on it and its controls, the
//    why as a title, a label and one line under a card), leaves a working one alone, is idempotent, and
//    marks a button the page draws later (a names row's "release").
// 3. soonGuard: a click, a tap and Enter on a soon feature never reach the page's handler; on a working
//    one they do; Tab still moves focus; a soon option is disabled natively.
// 4. `"soon": []` turns everything on: the same presses reach the handlers.
// 5. Every selector in soon.js names an element of index.html (or a button names.js draws), so a
//    renamed id cannot leave a feature pressable without a test failing.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FEATURES, SOON_DEFAULT, soonList, soonMark, soonGuard, soonBlocked } from './soon.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));

// ---- a stand-in DOM: elements, attributes, a selector subset (tag, #id, .class, [a], [a="v"], the
// descendant combinator, :scope >), closest, and events with a capture phase at the document.
class Node {
  constructor(doc, tag, attrs = {}, text = '') {
    this.ownerDocument = doc;
    this.tagName = tag.toUpperCase();
    this.attrs = { ...attrs };
    this.children = [];
    this.parent = null;
    this.text = text;
    this.listeners = {};
    this.disabled = false;
  }
  get id() { return this.attrs.id || ''; }
  get className() { return this.attrs.class || ''; }
  set className(v) { this.attrs.class = v; }
  get textContent() { return this.text + this.children.map((c) => c.textContent).join(''); }
  set textContent(v) { this.text = v; this.children = []; }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  append(...cs) { for (const c of cs) { c.parent = this; this.children.push(c); } }
  addEventListener(t, f) { (this.listeners[t] ||= []).push(f); }
  blur() { if (this.ownerDocument.activeElement === this) this.ownerDocument.activeElement = null; }
  *walk() { for (const c of this.children) { yield c; yield* c.walk(); } }
  matches(sel) { return sel.split(',').some((s) => matchChain(this, s.trim().split(/\s+/))); }
  querySelectorAll(sel) {
    const out = [];
    for (const one of sel.split(',').map((s) => s.trim())) {
      if (one.startsWith(':scope >')) {
        for (const c of this.children) if (c.matches(one.slice(8).trim()) && !out.includes(c)) out.push(c);
        continue;
      }
      for (const e of this.walk()) if (matchChain(e, one.split(/\s+/), this) && !out.includes(e)) out.push(e);
    }
    return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  closest(sel) {
    for (let e = this; e && e.tagName; e = e.parent) if (e.matches(sel)) return e;
    return null;
  }
}
function matchOne(e, s) {
  const m = s.match(/^([a-z0-9]*)((?:[#.][\w-]+)*)((?:\[[^\]]+\])*)$/i);
  if (!m) throw new Error(`selector ${s}: not in the stand-in's subset`);
  if (m[1] && e.tagName !== m[1].toUpperCase()) return false;
  for (const p of m[2].match(/[#.][\w-]+/g) || []) {
    if (p[0] === '#' && e.id !== p.slice(1)) return false;
    if (p[0] === '.' && !e.className.split(/\s+/).includes(p.slice(1))) return false;
  }
  for (const a of m[3].match(/\[[^\]]+\]/g) || []) {
    const [, k, v] = a.match(/^\[([\w-]+)(?:="([^"]*)")?\]$/);
    if (e.getAttribute(k) === null || (v !== undefined && e.getAttribute(k) !== v)) return false;
  }
  return true;
}
function matchChain(e, parts, scope = null) {
  if (!matchOne(e, parts[parts.length - 1])) return false;
  let rest = parts.slice(0, -1);
  for (let a = e.parent; rest.length && a && a !== scope; a = a.parent) if (matchOne(a, rest[rest.length - 1])) rest = rest.slice(0, -1);
  return rest.length === 0;
}
class Doc extends Node {
  constructor() {
    super(null, '#document');
    this.ownerDocument = this;
    this.tagName = undefined;
    this.activeElement = null;
  }
  createElement(t) { return new Node(this, t); }
  /** Capture at the document first (soonGuard's listeners), then the target's own handlers. */
  dispatch(target, type, extra = {}) {
    let stopped = false;
    let prevented = false;
    const ev = { type, target, ...extra, preventDefault() { prevented = true; }, stopImmediatePropagation() { stopped = true; } };
    for (const f of this.listeners[type] || []) { f(ev); if (stopped) return { reached: false, prevented }; }
    for (const f of target.listeners[type] || []) f(ev);
    return { reached: true, prevented };
  }
  focus(target) {
    this.activeElement = target;
    for (const f of this.listeners.focusin || []) f({ type: 'focusin', target });
  }
}
const h = (doc, tag, attrs, ...kids) => {
  const e = new Node(doc, tag, attrs, typeof kids[0] === 'string' ? kids.shift() : '');
  e.append(...kids);
  return e;
};

/** The page's parts this test needs, as index.html and names.js have them. */
function page() {
  const d = new Doc();
  const body = h(d, 'body', {},
    h(d, 'nav', {}, h(d, 'span', { id: 'nav-names' }, h(d, 'a', { href: '#names' }, 'names')), h(d, 'span', { id: 'nav-chains' }, h(d, 'a', { href: '#chains' }, 'chains'))),
    h(d, 'div', { id: 'g-card', class: 'card' }, h(d, 'h2', { id: 'h-card' }, 'bridge'),
      h(d, 'button', { id: 'g-out', type: 'button' }, 'bridge to shielded ZEC'), h(d, 'button', { id: 'g-back', type: 'button' }, 'bridge back')),
    h(d, 'div', { id: 'g-pcard', class: 'card' }, h(d, 'h2', {}, 'p00ls'), h(d, 'button', { id: 'g-pgo', type: 'button' }, 'sign the deposit')),
    h(d, 'div', { id: 'g-mcard', class: 'card' }, h(d, 'div', { class: 'card-head' }, h(d, 'h2', { id: 'h-mcard' }, 'between chains')),
      h(d, 'div', { id: 'g-mform' }, h(d, 'select', { id: 'i-mfrom' }), h(d, 'input', { id: 'i-mamount' })),
      h(d, 'div', { id: 'g-mact' }, h(d, 'button', { id: 'g-mgo', type: 'button' }, 'read the chains'))),
    h(d, 'section', { id: 'v-chains' }, h(d, 'button', { id: 'b-mfind', type: 'button' }, 'find my journeys')),
    h(d, 'table', { id: 'names-mine' }, h(d, 'tr', {}, h(d, 'td', {}, 'alice.p00r'), h(d, 'td', {},
      h(d, 'button', { type: 'button', 'data-op': 'renew', 'data-label': 'alice' }, 'renew'),
      h(d, 'button', { type: 'button', 'data-op': 'transfer', 'data-label': 'alice' }, 'transfer'),
      h(d, 'button', { type: 'button', 'data-op': 'release', 'data-label': 'alice' }, 'release')))),
    h(d, 'select', { id: 'i-nefield' }, h(d, 'option', { value: 'p00l' }, 'the p00l address it points at'), h(d, 'option', { value: 'resolver' }, "the resolver's URL")),
    h(d, 'ol', { class: 'steps' }, h(d, 'li', { id: 'n-claim' }, h(d, 'button', { id: 'b-nclaim', type: 'button' }, 'sign and claim')),
      h(d, 'li', { id: 'n-sunrise' }, h(d, 'span', { class: 'step-title' }, 'claim the name of your .eth (sunrise)'),
        h(d, 'input', { id: 'i-slabel' }), h(d, 'button', { id: 'b-sprep', type: 'button' }, "prepare the holder's signature"))),
    h(d, 'li', { id: 's-cancel' }, h(d, 'span', { class: 'step-title' }, 'if an exit is not filled: cancel and withdraw'), h(d, 'button', { id: 'b-cancel', type: 'button' }, 'cancel my exit')),
    h(d, 'button', { id: 'b-zweb', type: 'button' }, 'build and prove a practice payment'));
  d.append(body);
  d.body = body;
  const $ = (id) => [...d.walk()].find((e) => e.id === id);
  const op = (o) => [...d.walk()].find((e) => e.getAttribute('data-op') === o);
  // The page's own handlers: each press counted by its element.
  const hits = {};
  for (const e of d.walk()) if (e.tagName === 'BUTTON' || e.tagName === 'A') for (const t of ['click', 'keydown', 'pointerdown']) e.addEventListener(t, () => { const k = e.id || e.getAttribute('data-op') || e.getAttribute('href'); hits[k] = (hits[k] || 0) + 1; });
  return { d, $, op, hits };
}

let n = 0;
function check(name, f) {
  f();
  n++;
  console.log(`PASS | ${name}`);
}

check('soonList: the default without a `soon` key; none in a local testing build; the config\'s list, unknown ids dropped', () => {
  assert.deepEqual(soonList({ stage: 'private testnet' }), [...SOON_DEFAULT]);
  assert.deepEqual(soonList({}), [...SOON_DEFAULT]);
  assert.deepEqual(soonList({ stage: 'local testing' }), []);
  assert.deepEqual(soonList({ stage: 'private testnet', soon: [] }), []);
  assert.deepEqual(soonList({ stage: 'local testing', soon: ['mc'] }), ['mc']);
  assert.deepEqual(soonList({ soon: ['mc', 'mc', 'aave', 7, 'bridge.cancel'] }), ['mc', 'bridge.cancel']);
  for (const id of SOON_DEFAULT) assert.ok(id in FEATURES, id);
  assert.ok(!SOON_DEFAULT.includes('bridge.cancel'), 'the way back for an unfilled exit stays pressable by default');
  for (const [id, f] of Object.entries(FEATURES)) {
    assert.ok(['in development', 'announced'].includes(f.state), id);
    assert.ok(f.why.length > 20 && !/\b(mixer|mixing|privacy pools?|best|only way)\b/i.test(f.why), `${id}: the why's wording`);
  }
});

check('soonMark greys each listed feature (data-soon, aria-disabled, tabindex -1 on it and its controls, a title with the why) and leaves working ones alone', () => {
  const { d, $, op } = page();
  const marked = soonMark(d, soonList({ stage: 'private testnet' }));
  assert.equal(marked, 7); // g-mcard, the chains link, b-mfind, release, n-sunrise, the resolver option, b-zweb (no #zcpay in this stand-in)
  for (const e of [$('g-mcard'), $('b-mfind'), op('release'), $('n-sunrise'), $('b-zweb')]) {
    assert.equal(e.getAttribute('data-soon'), 'in development', e.id);
    assert.equal(e.getAttribute('aria-disabled'), 'true', e.id);
    assert.equal(e.getAttribute('tabindex'), '-1', e.id);
    assert.match(e.getAttribute('title'), /^in development: /);
  }
  for (const id of ['g-mgo', 'i-mfrom', 'i-mamount', 'b-sprep', 'i-slabel']) {
    assert.equal($(id).getAttribute('tabindex'), '-1', `${id}: not in the tab order`);
    assert.equal($(id).getAttribute('aria-disabled'), 'true', id);
  }
  for (const e of [$('g-out'), $('g-back'), $('g-pgo'), $('b-nclaim'), $('b-cancel'), op('renew'), op('transfer')]) {
    assert.equal(e.getAttribute('data-soon'), null, e.id || e.getAttribute('data-op'));
    assert.equal(e.getAttribute('aria-disabled'), null);
    assert.equal(e.getAttribute('tabindex'), null);
  }
  // A card and a step: the label beside the heading and the why on a line under it.
  assert.equal($('h-mcard').querySelector('.soon-tag').textContent, 'in development');
  assert.equal($('g-mcard').querySelector(':scope > .soon-why').textContent, FEATURES.mc.why);
  assert.equal($('n-sunrise').querySelector('.soon-tag').textContent, 'in development');
  // Idempotent: a second pass marks nothing and adds no second label or line.
  assert.equal(soonMark(d, soonList({})), 0);
  assert.equal($('g-mcard').querySelectorAll('.soon-tag').length, 1);
  assert.equal($('g-mcard').querySelectorAll('.soon-why').length, 1);
});

check('a soon feature is not pressable (click, tap, Enter never reach its handler); a working one is; Tab still moves focus', () => {
  const { d, $, op, hits } = page();
  soonGuard(d);
  soonMark(d, soonList({ stage: 'private testnet' }));
  for (const [e, k] of [[$('g-mgo'), 'g-mgo'], [op('release'), 'release'], [$('b-sprep'), 'b-sprep'], [$('b-zweb'), 'b-zweb'], [$('b-mfind'), 'b-mfind']]) {
    const r = d.dispatch(e, 'click');
    assert.deepEqual(r, { reached: false, prevented: true }, k);
    assert.equal(d.dispatch(e, 'pointerdown').reached, false, k);
    assert.equal(d.dispatch(e, 'keydown', { key: 'Enter' }).reached, false, k);
    assert.equal(hits[k], undefined, `${k}: its handler never ran`);
    assert.ok(soonBlocked(e));
  }
  // The chains link: the press is stopped before it changes the view.
  const link = d.querySelector('#nav-chains a');
  assert.deepEqual(d.dispatch(link, 'click'), { reached: false, prevented: true });
  // Working: bridge out and back, the p00ls card, claim, renew, transfer, cancel.
  for (const [e, k] of [[$('g-out'), 'g-out'], [$('g-back'), 'g-back'], [$('g-pgo'), 'g-pgo'], [$('b-nclaim'), 'b-nclaim'], [op('renew'), 'renew'], [op('transfer'), 'transfer'], [$('b-cancel'), 'b-cancel'], [d.querySelector('#nav-names a'), '#names']]) {
    assert.deepEqual(d.dispatch(e, 'click'), { reached: true, prevented: false }, k);
    assert.equal(hits[k], 1, k);
    assert.ok(!soonBlocked(e));
  }
  assert.equal(d.dispatch($('g-mgo'), 'keydown', { key: 'Tab' }).reached, true, 'Tab is left to the browser');
  // Focus that lands on one anyway (a click on a field, a script) is moved off it.
  d.focus($('i-mamount'));
  assert.equal(d.activeElement, null);
  d.focus($('b-nclaim'));
  assert.equal(d.activeElement, $('b-nclaim'));
  // The resolver option: disabled natively, its label says why.
  const opt = d.querySelector('#i-nefield option[value="resolver"]');
  assert.equal(opt.disabled, true);
  assert.equal(opt.textContent, "the resolver's URL (in development)");
  assert.equal(d.querySelector('#i-nefield option[value="p00l"]').disabled, false);
});

check('a button the page draws later (a new names row\'s release) is marked on the next pass; its siblings stay pressable', () => {
  const { d, hits } = page();
  soonGuard(d);
  const ids = soonList({});
  soonMark(d, ids);
  const row = h(d, 'td', {}, h(d, 'button', { type: 'button', 'data-op': 'renew', 'data-label': 'bob' }, 'renew'), h(d, 'button', { type: 'button', 'data-op': 'release', 'data-label': 'bob' }, 'release'));
  d.querySelector('#names-mine').append(row);
  const [renew, release] = row.children;
  for (const b of row.children) b.addEventListener('click', () => { hits[`bob-${b.getAttribute('data-op')}`] = 1; });
  assert.equal(soonMark(d, ids), 1);
  assert.equal(d.dispatch(release, 'click').reached, false);
  assert.equal(d.dispatch(renew, 'click').reached, true);
  assert.deepEqual([hits['bob-release'], hits['bob-renew']], [undefined, 1]);
  // A draw that re-enables the button (button.disabled = false) does not make it pressable.
  release.disabled = false;
  assert.equal(d.dispatch(release, 'click').reached, false);
});

check('`"soon": []` in config.json turns every feature on: nothing marked, every press reaches its handler', () => {
  const { d, $, op, hits } = page();
  soonGuard(d);
  assert.equal(soonMark(d, soonList({ stage: 'private testnet', soon: [] })), 0);
  for (const [e, k] of [[$('g-mgo'), 'g-mgo'], [op('release'), 'release'], [$('b-sprep'), 'b-sprep'], [$('b-zweb'), 'b-zweb']]) {
    assert.equal(d.dispatch(e, 'click').reached, true, k);
    assert.equal(hits[k], 1, k);
  }
  assert.equal(d.querySelector('#i-nefield option[value="resolver"]').disabled, false);
  // One feature back in the list: only it greys.
  assert.equal(soonMark(d, soonList({ soon: ['bridge.cancel'] })), 1);
  assert.equal(d.dispatch($('b-cancel'), 'click').reached, false);
  assert.equal(d.dispatch($('g-out'), 'click').reached, true);
});

check('every selector in soon.js names an element of index.html, or a button names.js draws', () => {
  const html = readFileSync(path.join(HERE, 'index.html'), 'utf8');
  const namesJs = readFileSync(path.join(HERE, 'names.js'), 'utf8');
  for (const [id, f] of Object.entries(FEATURES)) {
    for (const s of f.sel) {
      const m = s.match(/^#([\w-]+)(?:\s+(\w+)(?:\[value="([^"]+)"\])?)?$/);
      if (m) {
        assert.ok(html.includes(`id="${m[1]}"`), `${id}: ${s}: no #${m[1]} in index.html`);
        if (m[3]) assert.match(html, new RegExp(`id="${m[1]}"[^\\n]*<option value="${m[3]}"`), `${id}: ${s}`);
        else if (m[2]) assert.match(html, new RegExp(`id="${m[1]}"[^\\n]*<${m[2]}[ >]`), `${id}: ${s}`);
        continue;
      }
      const op = s.match(/^button\[data-op="(\w+)"\]$/);
      assert.ok(op, `${id}: ${s}: a selector this check does not know`);
      assert.ok(namesJs.includes(`'data-op': '${op[1]}'`), `${id}: names.js draws no ${op[1]} button`);
    }
  }
});

console.log(`${n} checks passed`);
