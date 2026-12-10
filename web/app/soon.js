// What is not live yet, shown in grey and not pressable (the founder's request of 2026-12-09, before the
// invite codes go out at the private testnet). Stage: private testnet.
//
// One list decides it: config.json's `soon`, an array of the feature ids below. The box turns a feature on
// by leaving its id out of that list, with no code change: `"soon": []` shows everything as pressable.
// Without a `soon` key the page uses SOON_DEFAULT, the evidence table of
// an internal record; a "local testing" build (the local gates, where
// every feature is under test) uses an empty list.
//
// A feature in the list: each of its elements gets data-soon="<label>", aria-disabled="true",
// tabindex="-1" on itself and its controls, and a title with the one line why; a card or a step also
// gets the label beside its heading and the why as a line under it (BRAND v0.3: disabled is --muted
// text, no underline, and a line says why). soonGuard stops a press, a tap, a key and a focus on
// anything inside [data-soon] before the page's own handlers see it, so a draw that re-enables a
// button cannot make it pressable. Options of a select are disabled natively.

/** The features that can be shown as not live. `sel`: CSS selectors of what to grey (elements the page
 *  draws later, such as a row's button, are marked when they appear). */
export const FEATURES = Object.freeze({
  mc: {
    state: 'in development',
    why: 'Moving between chains runs as an operator pilot on the test networks; this card is built and tested locally, not yet on this site.',
    sel: ['#g-mcard', '#nav-chains a', '#b-mfind'],
  },
  'names.release': {
    state: 'in development',
    why: 'Releasing a name is built and tested locally; no release has run on the test network yet.',
    sel: ['button[data-op="release"]'],
  },
  'names.sunrise': {
    state: 'in development',
    why: 'The sunrise claim (a name kept for its .eth holder) is built and tested locally against a stand-in ENS registry; none has run on the test network yet.',
    sel: ['#n-sunrise'],
  },
  'names.site': {
    state: 'in development',
    why: 'A name\'s resolver URL can be written, but nothing serves a site from a name yet.',
    sel: ['#i-nefield option[value="resolver"]'],
  },
  'bridge.practice': {
    state: 'in development',
    why: 'A practice payment from the early wallet tests; the bridge back pays the provider for you.',
    sel: ['#b-zweb', '#zcpay'],
  },
  'bridge.cancel': {
    state: 'in development',
    why: 'Cancelling an unfilled exit and withdrawing its credit has not run on the test network yet.',
    sel: ['#s-cancel'],
  },
});

/** The list when config.json has no `soon` (the evidence table of 2026-12-09). bridge.cancel stays out:
 *  it is the way back for an exit no provider fills, so it stays pressable until the box says otherwise. */
export const SOON_DEFAULT = Object.freeze(['mc', 'names.release', 'names.sunrise', 'names.site', 'bridge.practice']);

export const LABELS = Object.freeze(['in development', 'announced']);

/** The ids greyed in this build: config.json's `soon` when it is an array (unknown ids dropped), else
 *  none for a "local testing" build, else SOON_DEFAULT. */
export function soonList(cfg) {
  if (cfg && Array.isArray(cfg.soon)) return [...new Set(cfg.soon.filter((id) => typeof id === 'string' && id in FEATURES))];
  if (cfg && cfg.stage === 'local testing') return [];
  return [...SOON_DEFAULT];
}

const CONTROLS = 'button,a[href],input,select,textarea,summary,[tabindex]';
const BLOCKS = ['DIV', 'SECTION', 'LI', 'FORM', 'FIELDSET'];

/** Greys every element of the listed features under `root` (a document or an element). Idempotent: an
 *  element already marked is left as it is, so it can run after every draw. Returns how many it marked. */
export function soonMark(root, ids) {
  let n = 0;
  for (const id of ids) {
    const f = FEATURES[id];
    if (!f) continue;
    const label = LABELS.includes(f.state) ? f.state : 'in development';
    for (const s of f.sel) {
      for (const e of root.querySelectorAll(s)) {
        if (e.getAttribute('data-soon') !== null) continue;
        e.setAttribute('data-soon', label);
        e.setAttribute('data-soon-id', id);
        e.setAttribute('aria-disabled', 'true');
        e.setAttribute('title', `${label}: ${f.why}`);
        n++;
        if (e.tagName === 'OPTION') {
          e.disabled = true;
          e.textContent = `${e.textContent} (${label})`;
          continue;
        }
        e.setAttribute('tabindex', '-1');
        for (const c of e.querySelectorAll(CONTROLS)) {
          c.setAttribute('tabindex', '-1');
          c.setAttribute('aria-disabled', 'true');
        }
        if (BLOCKS.includes(e.tagName)) {
          const doc = e.ownerDocument;
          const head = e.querySelector('h2,h3,.step-title');
          if (head && !head.querySelector('.soon-tag')) head.append(Object.assign(doc.createElement('span'), { className: 'soon-tag', textContent: label }));
          if (!e.querySelector(':scope > .soon-why')) e.append(Object.assign(doc.createElement('p'), { className: 'soon-why', textContent: f.why }));
        }
      }
    }
  }
  return n;
}

/** Whether an element is inside a feature shown as not live. */
export function soonBlocked(t) {
  return !!(t && typeof t.closest === 'function' && t.closest('[data-soon]'));
}

const STOPPED = ['click', 'pointerdown', 'mousedown', 'touchstart', 'keydown', 'change', 'input', 'submit'];

/** Stops every press, key and change inside [data-soon] at the document, in the capture phase (before the
 *  page's handlers), and moves focus off one. Returns the handler, for the tests. */
export function soonGuard(doc) {
  const stop = (ev) => {
    if (!soonBlocked(ev.target)) return;
    // The tab key moves focus as usual; nothing else reaches the page's handlers.
    if (ev.type === 'keydown' && ev.key === 'Tab') return;
    ev.preventDefault();
    ev.stopImmediatePropagation();
  };
  for (const t of STOPPED) doc.addEventListener(t, stop, true);
  doc.addEventListener('focusin', (ev) => {
    if (soonBlocked(ev.target) && typeof ev.target.blur === 'function') ev.target.blur();
  }, true);
  return stop;
}
