// A visit to the web app in a real browser, step by step from a scenario file: headless Chromium
// driven over the DevTools protocol (Node's own WebSocket; no npm package, nothing downloaded), as
// web/app/test-layout.mjs does. Stage: any; the scenarios in scenarios/ are written for the
// private testnet's site, reached through Tor.
//
//   node tools/browser/drive.mjs SCENARIO.json [--device desktop|phone] [--night] [--url URL]
//                                [--headed] [--from N]
//
// Env:
//   SOCKS      the SOCKS5 proxy every request goes through, HOST:PORT (default 127.0.0.1:19050, our
//              Tor); `none` for no proxy (local runs only). Loopback addresses never go through it.
//   OUT        the output directory (default $CLAUDE_JOB_DIR/tmp/browser-<ts>, else /tmp/browser-<ts>)
//   URL        the site, for a scenario's `${URL}` (--url overrides it)
//   CHROMIUM   the browser binary (default chromium)
//   any env var a scenario names: a secret is typed from `{"env": "NAME"}` and never written anywhere
//
// The browser: a temporary profile (deleted at exit), every host name but 127.0.0.1 mapped to
// nowhere so no DNS lookup leaves the PC (the proxy resolves names), QUIC, WebRTC and the browser's
// own background requests off. --device phone is 390 x 844 CSS px at DPR 3, mobile, touch, with a
// generic Android Chrome user agent; desktop is 1280 x 800 with a generic Linux Chrome one (no
// "Headless" in either). --night asks for the dark page (prefers-color-scheme: dark).
//
// The scenario: {"name", "vars": {...}, "steps": [...]}, each step {"do": ACTION, ...}:
//   goto      {url}                       `${VAR}` from vars, then the env (URL from --url too)
//   reload    {}                          a "leave the page?" dialog is accepted
//   click     {css | text, timeout, optional, ifVisible, snap}
//                                         waits (timeout s, default 30) until visible and enabled,
//                                         scrolls it to the middle, then a real mouse click (a tap
//                                         on the phone) at its centre; fails if something covers it.
//                                         `text`: a visible button, link or summary whose text is it
//                                         (exactly, else containing it). `ifVisible`: skip unless it
//                                         is visible and enabled now. `snap`: a CSS selector whose
//                                         text is kept, for a later wait's `changed`.
//   type      {css, value, clear, save}   value: "text" | {"env": NAME, "optional": bool} (a secret:
//                                         typed, never logged) | {"name": {"prefix", "hex",
//                                         "endings"}} (prefix + N random hex + "." + the first of
//                                         `endings` this site's config.json lists, else its first);
//                                         `save`: keep what was typed as ${VAR} (never for env values)
//   select    {css, option}               the option whose text or value matches (regex, case-blind)
//   waitText  {css, re, flags, timeout, failOn, optional, changed}
//                                         until the element's visible text matches (default body;
//                                         `${VAR}`s in re are filled as in goto);
//                                         `failOn`: a selector that, shown with text, stops the wait
//                                         at once (the card's "stopped" line; text it already held
//                                         before the last acting step is ignored until it changes,
//                                         so a stale stop is not this step's); `optional`: a timeout
//                                         is logged, not a failure; `changed`: also differs from the
//                                         text the last click's `snap` kept
//   waitFor   {css, state, timeout, failOn, optional}
//                                         state: visible (default), hidden, exists, enabled
//   waitEnabled {css, timeout, ...}       waitFor with state enabled
//   readText  {css, save}                 logs the element's visible text (masked)
//   screenshot {name, full}               OUT/NN-name.png, the secrets blurred first
//   copyReport {}                         presses "copy a report of this tab", saves the report shown
//   saveWords {}                          the save step: "I wrote them down", the two words asked typed
//                                         back, "check", inside the page (the words never leave it)
//   sleep     {s}
//   record    {every, blur, redact, keep} start a screen recording: OUT/rec/f-<ms>.jpg every `every` s
//                                         (default 0.25), ms counted from the run's start. In every
//                                         frame, before it is taken: the secrets blurred (as in
//                                         screenshot) and `blur`'s selectors too; text that looks
//                                         like an address, a key, a code, a transaction id, a name
//                                         (x.p00r), a USD figure, a percentage or bps covered by a
//                                         highlight, and all the text under `redact`'s selectors
//                                         (but not under `keep`'s). Nothing unredacted is written.
//   recordStop {}                         stop it (the run's end stops it too)
//   mark      {name}                      OUT/rec/marks.tsv gets "<ms>\t<name>": cut points for a clip
//   scroll    {css, re}                   scrolls so the first line of css's text matching re sits a
//                                         third down the window
//   visitor   {name}                      switch to visitor NAME (the run starts as "A"); the first
//                                         use opens it as a new tab in its own browser context, so
//                                         two visitors share no storage. ${VAR}s are shared
// Every step logs a timestamped line (stdout and OUT/drive.log). A step that fails writes
// OUT/fail-NN.png and OUT/fail-NN.txt (the error, the active card's visible text, then the whole
// page's), and the run stops with exit 1. The page's console and errors go to OUT/console.log.
//
// Secrets: the words, the viewing key, the shielded address and every code field are blurred in
// each screenshot and hidden from each text dump; every dump, log and report is masked again for
// u…test/uview… strings, p00r- codes, the env values typed, and any run of 12 or more bare
// lowercase words.
import { spawn } from 'node:child_process';
import { connect } from 'node:net';
import { mkdtempSync, mkdirSync, writeFileSync, appendFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';

// ---- arguments
const argv = process.argv.slice(2);
const flag = (k) => argv.includes(k);
const arg = (k, d) => {
  const i = argv.indexOf(k);
  return i >= 0 ? argv[i + 1] : d;
};
const scenarioPath = argv.find((a, i) => !a.startsWith('--') && !(i > 0 && ['--device', '--url', '--from'].includes(argv[i - 1])));
if (!scenarioPath) {
  console.error('usage: node tools/browser/drive.mjs SCENARIO.json [--device desktop|phone] [--night] [--url URL] [--headed] [--from N]');
  process.exit(2);
}
const DEVICE = arg('--device', 'desktop');
if (!['desktop', 'phone'].includes(DEVICE)) throw new Error(`--device ${DEVICE}: desktop or phone`);
const NIGHT = flag('--night');
const HEADED = flag('--headed');
const FROM = Number(arg('--from', '1'));
const scenario = JSON.parse(readFileSync(scenarioPath, 'utf8'));
const VARS = { ...(scenario.vars || {}) };
for (const k of Object.keys(VARS)) if (process.env[k]) VARS[k] = process.env[k];
if (process.env.URL) VARS.URL = process.env.URL;
if (arg('--url')) VARS.URL = arg('--url');

const ts = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
const OUT = process.env.OUT || path.join(process.env.CLAUDE_JOB_DIR ? path.join(process.env.CLAUDE_JOB_DIR, 'tmp') : '/tmp', `browser-${ts}`);
mkdirSync(OUT, { recursive: true });
const SOCKS = process.env.SOCKS === undefined ? '127.0.0.1:19050' : process.env.SOCKS;

// ---- masking
const SECRETS = new Set(); // env values typed in this run
const MASKS = [
  [/\bu(?:view)?(?:test|regtest)?1[02-9ac-hj-np-z]{20,}/gi, '[masked u-key/address]'],
  [/\bzxview[a-z]*1[02-9ac-hj-np-z]{20,}/gi, '[masked viewing key]'],
  [/\bp[0o]{2}r-[0-9a-f]{32}\b/gi, 'p00r-[masked code]'],
  [/#r=[^\s"']+/g, '#r=[masked]'],
  [/\bp00rpool1[0-9a-z]{8,}/gi, '[masked p00l address]'],
];
function mask(text) {
  let t = String(text ?? '');
  for (const s of SECRETS) if (s.length >= 4) t = t.split(s).join('[secret]');
  for (const [re, w] of MASKS) t = t.replace(re, w);
  // A seed phrase however it is laid out: 12 or more bare lowercase words in a row.
  t = t.replace(/(?:\b[a-z]{3,8}\b[ \t\n]+){11,}\b[a-z]{3,8}\b/g, (m) => (m.trim().split(/\s+/).length >= 12 ? '[masked: a run of bare words]' : m));
  return t;
}

// ---- the log
const T0 = Date.now();
const LOG = path.join(OUT, 'drive.log');
function log(line) {
  const l = `${new Date().toISOString()} +${((Date.now() - T0) / 1000).toFixed(1)}s ${mask(line)}`;
  console.log(l);
  appendFileSync(LOG, `${l}\n`);
}
const CONSOLE = path.join(OUT, 'console.log');
const conlog = (l) => appendFileSync(CONSOLE, `${new Date().toISOString()} ${mask(l)}\n`);

// ---- the proxy, checked before the browser starts
const isLoop = (u) => {
  try {
    const h = new URL(u).hostname;
    return h === '127.0.0.1' || h === 'localhost' || h === '[::1]';
  } catch {
    return false;
  }
};
const fill = (s) => String(s).replace(/\$\{(\w+)\}/g, (_, k) => {
  const v = VARS[k] ?? process.env[k];
  if (v === undefined) throw new Error(`\${${k}} is not set (scenario vars or env)`);
  return v;
});
const remote = (scenario.steps || []).some((s) => s.do === 'goto' && !isLoop((() => {
  try {
    return fill(s.url);
  } catch {
    return '';
  }
})()));
let proxyArgs = [];
if (SOCKS !== 'none') {
  const [h, p] = [SOCKS.slice(0, SOCKS.lastIndexOf(':')), Number(SOCKS.slice(SOCKS.lastIndexOf(':') + 1))];
  const up = await new Promise((r) => {
    const s = connect({ host: h, port: p }, () => {
      s.destroy();
      r(true);
    });
    s.on('error', () => r(false));
    s.setTimeout(3000, () => {
      s.destroy();
      r(false);
    });
  });
  if (!up && remote) {
    log(`the SOCKS proxy ${SOCKS} does not answer: start Tor (or set SOCKS) first`);
    process.exit(2);
  }
  if (!up) log(`note: the SOCKS proxy ${SOCKS} does not answer; this scenario only visits loopback, which never uses it`);
  proxyArgs = [`--proxy-server=socks5://${SOCKS}`];
} else if (remote) {
  log('SOCKS=none with a non-loopback address: refused, a visit outside this PC goes through the proxy');
  process.exit(2);
}

// ---- the browser
const PROFILE = mkdtempSync(path.join(tmpdir(), 'p00r-chromium-'));
const browser = spawn(process.env.CHROMIUM || 'chromium', [
  ...(HEADED ? [] : ['--headless=new']), '--remote-debugging-port=0', `--user-data-dir=${PROFILE}`,
  ...proxyArgs, '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1',
  '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--hide-scrollbars', '--mute-audio',
  '--disable-background-networking', '--disable-component-update', '--disable-sync', '--disable-extensions',
  '--disable-default-apps', '--disable-domain-reliability', '--disable-client-side-phishing-detection',
  '--disable-breakpad', '--disable-crash-reporter', '--no-pings', '--disable-quic', '--password-store=basic',
  '--use-mock-keychain', '--disable-component-extensions-with-background-pages', '--safebrowsing-disable-auto-update',
  '--force-webrtc-ip-handling-policy=disable_non_proxied_udp', '--webrtc-ip-handling-policy=disable_non_proxied_udp',
  '--disable-features=Translate,OptimizationHints,OptimizationGuideModelDownloading,OptimizationHintsFetching,MediaRouter,'
    + 'DialMediaRouteProvider,AutofillServerCommunication,CertificateTransparencyComponentUpdater,NetworkTimeServiceQuerying,'
    + 'InterestFeedContentSuggestions,SafeBrowsing,PrivacySandboxSettings4,LensOverlay,SpareRendererForSitePerProcess,'
    + 'NetworkPrediction,Prerender2,BackForwardCache,UseDnsHttpsSvcb,AsyncDns',
  'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'], detached: true });
// The profile goes once every browser process is gone (its helpers write to it until they exit).
const exited = new Promise((r) => browser.on('exit', r));
const killAll = () => {
  try {
    process.kill(-browser.pid, 'SIGKILL');
  } catch {}
};
let cleaned = false;
async function shutdown() {
  if (cleaned) return;
  try {
    await Promise.race([cdp('Browser.close'), sleep(3000)]);
  } catch {}
  await Promise.race([exited, sleep(5000)]);
  killAll();
  await sleep(500);
  rmSync(PROFILE, { recursive: true, force: true });
  cleaned = true;
}
process.on('exit', () => {
  if (cleaned) return;
  killAll();
  rmSync(PROFILE, { recursive: true, force: true });
});
for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, async () => {
    log(`stopped by ${sig}`);
    await shutdown();
    process.exit(130);
  });
}
const wsUrl = await new Promise((resolve, reject) => {
  let err = '';
  const t = setTimeout(() => reject(new Error(`chromium did not start: ${err.slice(-400)}`)), 30000);
  browser.stderr.on('data', (d) => {
    err += d;
    const m = /DevTools listening on (ws:\/\/\S+)/.exec(err);
    if (m) {
      clearTimeout(t);
      resolve(m[1]);
    }
  });
});
const ws = new WebSocket(wsUrl);
await new Promise((r, j) => {
  ws.onopen = r;
  ws.onerror = j;
});
let nextId = 0;
const waiting = new Map();
const listeners = new Set();
ws.onmessage = (ev) => {
  const m = JSON.parse(ev.data);
  if (m.id && waiting.has(m.id)) {
    const { resolve, reject } = waiting.get(m.id);
    waiting.delete(m.id);
    if (m.error) reject(new Error(`${m.error.message} ${m.error.data || ''}`));
    else resolve(m.result);
  } else for (const l of listeners) l(m);
};
const cdp = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
  const id = ++nextId;
  waiting.set(id, { resolve, reject });
  ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const version = await cdp('Browser.getVersion');
const major = (/\/(\d+)\./.exec(version.product) || [, '140'])[1];
const PHONE = DEVICE === 'phone';
const UA = PHONE
  ? `Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${major}.0.0.0 Mobile Safari/537.36`
  : `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${major}.0.0.0 Safari/537.36`;
const brands = [{ brand: 'Chromium', version: major }, { brand: 'Not.A/Brand', version: '99' }];
const UAMETA = PHONE
  ? { brands, platform: 'Android', platformVersion: '10.0.0', architecture: '', model: 'K', mobile: true }
  : { brands, platform: 'Linux', platformVersion: '', architecture: 'x86', model: '', mobile: false };
await cdp('Browser.grantPermissions', { permissions: ['clipboardReadWrite', 'clipboardSanitizedWrite'] }).catch(() => {});

// Each visitor is a tab in its own browser context (its own storage, cookies and cache: a second
// person on another device, as far as the site can tell), set up the same way. The run starts as
// visitor "A"; the step `visitor {name}` opens or switches to another.
const [W, H] = PHONE ? [390, 844] : [1280, 800];
const SESSIONS = new Map(); // visitor name -> CDP session id
const LIVE = new Set();
let sessionId = null;
let visitorName = 'A';
const s = (m, p) => cdp(m, p, sessionId);
async function openVisitor(name, isolated) {
  const ctx = isolated ? await cdp('Target.createBrowserContext', { disposeOnDetach: true }) : null;
  const { targetId } = await cdp('Target.createTarget', { url: 'about:blank', ...(ctx ? { browserContextId: ctx.browserContextId } : {}) });
  const { sessionId: id } = await cdp('Target.attachToTarget', { targetId, flatten: true });
  const t = (m, p) => cdp(m, p, id);
  await t('Page.enable');
  await t('Runtime.enable');
  await t('Log.enable').catch(() => {});
  await t('Emulation.setDeviceMetricsOverride', { width: W, height: H, deviceScaleFactor: PHONE ? 3 : 1, mobile: PHONE, screenWidth: W, screenHeight: H });
  if (PHONE) await t('Emulation.setTouchEmulationEnabled', { enabled: true, maxTouchPoints: 5 });
  await t('Emulation.setUserAgentOverride', { userAgent: UA, acceptLanguage: 'en-US,en', platform: PHONE ? 'Linux armv8l' : 'Linux x86_64', userAgentMetadata: UAMETA });
  await t('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: NIGHT ? 'dark' : 'light' }] });
  // WebRTC off in every page before its own scripts run (the flags above keep it off the network too).
  await t('Page.addScriptToEvaluateOnNewDocument', { source: 'for (const k of ["RTCPeerConnection", "webkitRTCPeerConnection", "RTCDataChannel"]) { try { delete window[k]; } catch {} }' });
  // A tab in the background keeps its timers (the p00l wallet's minute read) as a visitor's would.
  await t('Emulation.setFocusEmulationEnabled', { enabled: true }).catch(() => {});
  SESSIONS.set(name, id);
  LIVE.add(id);
  return id;
}
sessionId = await openVisitor('A', false);
listeners.add((m) => {
  if (!LIVE.has(m.sessionId)) return;
  const who = [...SESSIONS].find(([, id]) => id === m.sessionId)[0];
  if (m.method === 'Page.javascriptDialogOpening') {
    conlog(`[${who}] dialog (${m.params.type}) accepted: ${m.params.message}`);
    cdp('Page.handleJavaScriptDialog', { accept: true }, m.sessionId).catch(() => {});
  } else if (m.method === 'Runtime.consoleAPICalled') {
    conlog(`[${who}] console.${m.params.type}: ${m.params.args.map((a) => (a.value !== undefined ? String(a.value) : a.description || a.type)).join(' ')}`);
  } else if (m.method === 'Runtime.exceptionThrown') {
    const d = m.params.exceptionDetails;
    conlog(`[${who}] exception: ${d.exception ? d.exception.description : d.text}`);
  } else if (m.method === 'Log.entryAdded') {
    conlog(`[${who}] log ${m.params.entry.level} ${m.params.entry.source}: ${m.params.entry.text} ${m.params.entry.url || ''}`);
  }
});

async function ev(expr, arg) {
  const r = await s('Runtime.evaluate', { expression: `(async (ARG) => { ${PAGE} ${expr} })(${JSON.stringify(arg ?? null)})`, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception ? String(r.exceptionDetails.exception.description || r.exceptionDetails.exception.value).split('\n')[0] : r.exceptionDetails.text);
  return r.result.value;
}

// ---- page-side helpers (evaluated with each call; they hold no secret)
// SECRET: what is blurred in screenshots and left out of text dumps.
const PAGE = String.raw`
const SECRET = ['#words', '#vk-box', '#vk-text', '#vk-qr', '#vk-here', '#zc-addr', '#i-restore', '#i-w1', '#i-w2', '#i-code', '#i-pcode', '#i-ncode', '#coins-code', '#restore', '#save-check'];
const vis = (e) => !!e && e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden';
const enabled = (e) => vis(e) && !e.disabled && !e.closest('fieldset[disabled]') && e.getAttribute('aria-disabled') !== 'true';
const byText = (t) => {
  const all = [...document.querySelectorAll('button, a[href], summary, [role=button], label, input[type=submit]')].filter(vis);
  const txt = (e) => (e.textContent || e.value || '').replace(/\s+/g, ' ').trim();
  return all.find((e) => txt(e) === t) || all.find((e) => txt(e).toLowerCase().includes(t.toLowerCase()));
};
const pick = (q) => (q.css ? document.querySelector(q.css) : byText(q.text));
const hideSecrets = (how) => {
  const kept = [];
  for (const sel of SECRET) for (const e of document.querySelectorAll(sel)) {
    kept.push([e, e.style.getPropertyValue(how[0]), e.style.getPropertyPriority(how[0])]);
    e.style.setProperty(how[0], how[1], 'important');
  }
  return () => { for (const [e, v, p] of kept) { if (v) e.style.setProperty(how[0], v, p); else e.style.removeProperty(how[0]); } };
};
const textOf = (e) => { const back = hideSecrets(['visibility', 'hidden']); try { return e ? e.innerText : ''; } finally { back(); } };
`;

// ---- values
async function valueOf(v, save) {
  if (typeof v === 'string') return { text: fill(v), shown: JSON.stringify(fill(v)) };
  if (v && v.env) {
    const t = process.env[v.env];
    if (t === undefined || t === '') {
      if (v.optional) return null;
      throw new Error(`env ${v.env} is not set`);
    }
    if (save) throw new Error('an env value is never saved as a variable');
    SECRETS.add(t);
    SECRETS.add(t.trim().split(/\s+/).join(' '));
    return { text: t, shown: `(from env ${v.env})` };
  }
  if (v && v.name) {
    const { prefix = 'test', hex = 6, endings = ['p00r'] } = v.name;
    const have = await ev(`const r = await fetch(new URL('config.json', location.href), { cache: 'no-store' }); const c = await r.json(); return (c.names && c.names.endings) || [];`);
    const end = endings.find((e) => have.includes(e)) || have[0] || endings[0];
    const t = `${prefix}${randomBytes(Math.ceil(hex / 2)).toString('hex').slice(0, hex)}.${end}`;
    return { text: t, shown: `${JSON.stringify(t)} (endings here: ${have.join(', ') || 'none listed'})` };
  }
  throw new Error(`a value is a string, {env}, or {name}: ${JSON.stringify(v)}`);
}

// ---- waits
const SNAP = new Map();
// A `failOn` line already there before the last step that acts (click, type, select, goto, …) is
// not that step's stop: a stale "Stopped: …" from an earlier press must not fail a later wait (the
// live run of 2026-12-08, step 45). Each acting step snapshots every failOn selector of the
// scenario first; a wait fails on its selector's text only when it differs from that snapshot. A
// selector seen empty (or changed) after it starts counting again from nothing.
const FAILBASE = new Map();
const failText = (sel) => ev('const e = document.querySelector(ARG); return e && vis(e) ? textOf(e).trim() : "";', sel);
async function failOnCheck(sel) {
  if (!sel) return;
  const t = await failText(sel);
  const base = FAILBASE.get(sel);
  if (base && t !== base) FAILBASE.delete(sel);
  if (t && t !== base) throw new Error(`${sel} says: ${t.slice(0, 600)}`);
}
async function failSnapshot(sels) {
  FAILBASE.clear();
  for (const sel of sels) {
    const t = await failText(sel).catch(() => '');
    if (t) {
      FAILBASE.set(sel, t);
      log(`   ${sel} already says (not this step's stop, ignored until it changes): ${t.replace(/\s+/g, ' ').slice(0, 160)}`);
    }
  }
}
async function waitUntil(step, test, what) {
  const ms = (step.timeout ?? 60) * 1000;
  const t0 = Date.now();
  let lastNote = Date.now();
  for (;;) {
    await failOnCheck(step.failOn);
    const r = await test();
    if (r.ok) return r;
    if (Date.now() - t0 > ms) {
      if (step.optional) {
        log(`   ${what}: not within ${step.timeout ?? 60} s (optional, going on)${r.now ? `; now: ${r.now.slice(0, 200)}` : ''}`);
        return null;
      }
      throw new Error(`timed out after ${step.timeout ?? 60} s waiting for ${what}${r.now !== undefined ? `; it says: ${String(r.now).slice(0, 400)}` : ''}`);
    }
    if (Date.now() - lastNote > 60000) {
      lastNote = Date.now();
      log(`   still waiting for ${what} (${Math.round((Date.now() - t0) / 1000)} s)${r.now ? `: ${String(r.now).replace(/\s+/g, ' ').slice(0, 200)}` : ''}`);
    }
    await sleep(step.poll ? step.poll * 1000 : 500);
  }
}

// ---- screenshots and dumps
let shotN = 0;
async function shot(name, full = false) {
  const file = path.join(OUT, `${String(++shotN).padStart(2, '0')}-${name.replace(/[^\w.-]/g, '_')}.png`);
  await ev('window.__p00rUnblur = hideSecrets(["filter", "blur(14px)"]);');
  try {
    let p = { format: 'png' };
    if (full) {
      const m = await s('Page.getLayoutMetrics');
      p = { format: 'png', captureBeyondViewport: true, clip: { x: 0, y: 0, width: W, height: Math.min(m.cssContentSize.height, 12000), scale: 1 } };
    }
    const r = await s('Page.captureScreenshot', p);
    writeFileSync(file, Buffer.from(r.data, 'base64'));
  } finally {
    await ev('if (window.__p00rUnblur) window.__p00rUnblur(); window.__p00rUnblur = null;').catch(() => {});
  }
  return file;
}
async function dumpFailure(n, step, err) {
  const base = path.join(OUT, `fail-${String(n).padStart(2, '0')}`);
  let png = '';
  try {
    png = await shot(`fail-step${n}`, false);
  } catch (e) {
    png = `(no screenshot: ${e.message})`;
  }
  let texts = { card: '', cards: '', page: '', where: '' };
  try {
    texts = await ev(`
      let t = null;
      try { t = ARG && (ARG.css || ARG.text) ? pick(ARG) : null; } catch {}
      const card = t && t.closest('.card, section');
      const cards = [...document.querySelectorAll('.card, main > section')].filter(vis).map((c) => '--- #' + (c.id || c.className) + '\\n' + textOf(c).trim());
      return { where: location.href.replace(/#r=.*/, '#r=…'), card: card ? '--- #' + (card.id || card.className) + '\\n' + textOf(card).trim() : '', cards: cards.join('\\n\\n'), page: textOf(document.body) };`, step);
  } catch (e) {
    texts.page = `(the page could not be read: ${e.message})`;
  }
  writeFileSync(`${base}.txt`, mask([
    `step ${n}: ${JSON.stringify(step, (k, v) => (k === 'value' && v && v.env ? `{env ${v.env}}` : v))}`,
    `error: ${err.message}`, `device: ${DEVICE}${NIGHT ? ', night' : ''} · at ${texts.where}`, '',
    '===== the active card (the step\'s element\'s card)', texts.card || '(none found)', '',
    '===== every card in sight', texts.cards, '', '===== the whole page, visible text', texts.page,
  ].join('\n')));
  return [png, `${base}.txt`];
}

// ---- the screen recording (step `record`): frames with the secrets blurred and the private text
// covered before each is taken; a frame that cannot be redacted is not taken.
const REC_PAGE = String.raw`
if (!window.__p00rRecSheet) { // a constructed sheet: the app's CSP refuses inline <style>
  const sh = new CSSStyleSheet();
  sh.replaceSync('::highlight(p00rx){color:transparent;background-color:rgba(140,140,140,.6);text-shadow:0 0 10px rgba(140,140,140,1)}');
  document.adoptedStyleSheets = [...document.adoptedStyleSheets, sh];
  window.__p00rRecSheet = sh;
}
for (const sel of SECRET.concat(ARG.blur)) for (const e of document.querySelectorAll(sel)) e.style.setProperty('filter', 'blur(14px)', 'important');
const RX = [/0x[0-9a-f]{4,}(?:…[0-9a-f]{2,})?/gi, /0x(?:\s+[0-9a-f]{1,4}){2,}/gi, /\b(?:[0-9a-f]{4}\s+){3,}[0-9a-f]{1,4}\b/gi, /\b[0-9a-f]{6,}…[0-9a-f]{2,}\b/gi, /\b[0-9a-f]{32,}\b/gi,
  /\b(?:u|uview|utest|uregtest|uviewtest|zxview[a-z]*|ztestsapling|zs|p00rpool|t[m1])1?[0-9a-z]{0,6}1[0-9a-z…]{6,}/gi,
  /\bp[0o]{2}r-[0-9a-f…]{4,}/gi, /\b[a-z0-9][a-z0-9-]*\.(?:p00r|pobre)\b/gi,
  /\d[\d,.]*\s?USD\b/g, /\d+(?:\.\d+)?\s?%/g, /\d+\s?bps\b/g];
const under = (n, sels) => sels.some((q) => n.parentElement && n.parentElement.closest(q));
const ranges = [];
const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
for (let n = w.nextNode(); n; n = w.nextNode()) {
  const v = n.nodeValue;
  if (!v || !v.trim() || under(n, ['script', 'style'])) continue;
  if (ARG.redact.length && under(n, ARG.redact) && !under(n, ARG.keep)) {
    const r = new Range(); r.selectNodeContents(n); ranges.push(r); continue;
  }
  for (const re of RX) { re.lastIndex = 0; for (let m; (m = re.exec(v));) { const r = new Range(); r.setStart(n, m.index); r.setEnd(n, m.index + m[0].length); ranges.push(r); } }
}
CSS.highlights.set('p00rx', new Highlight(...ranges));
return ranges.length;
`;
const REC = { on: false, loop: null, dir: path.join(OUT, 'rec'), every: 250, blur: [], redact: [], keep: [], n: 0, skipped: 0 };
async function recLoop() {
  while (REC.on) {
    const t0 = Date.now();
    try {
      await ev(REC_PAGE, { blur: REC.blur, redact: REC.redact, keep: REC.keep });
      const r = await s('Page.captureScreenshot', { format: 'jpeg', quality: 88 });
      const ms = Math.round((t0 + Date.now()) / 2 - T0);
      writeFileSync(path.join(REC.dir, `f-${String(ms).padStart(8, '0')}.jpg`), Buffer.from(r.data, 'base64'));
      REC.n++;
    } catch {
      REC.skipped++; // a page between documents: no frame rather than an unredacted one
    }
    await sleep(Math.max(20, REC.every - (Date.now() - t0)));
  }
}
async function recStop() {
  if (!REC.on) return '';
  REC.on = false;
  await REC.loop;
  return `${REC.n} frames in ${REC.dir} (${REC.skipped} not taken)`;
}

// ---- clicking like a visitor
async function click(step) {
  const what = step.css || `text "${step.text}"`;
  const q = { css: step.css, text: step.text };
  if (step.ifVisible) {
    const ok = await ev('const e = pick(ARG); return !!e && enabled(e);', q);
    if (!ok) return 'not shown, skipped';
  }
  await waitUntil({ timeout: step.timeout ?? 30, failOn: step.failOn }, async () => ({ ok: await ev('const e = pick(ARG); return !!e && enabled(e);', q) }), `${what} to be clickable`);
  if (step.snap) SNAP.set(step.snap, await ev('const e = document.querySelector(ARG); return e ? textOf(e) : "";', step.snap));
  for (let attempt = 0; attempt < 3; attempt++) {
    const at = await ev(`const e = pick(ARG); e.scrollIntoView({ block: 'center', inline: 'center' }); await new Promise((r) => setTimeout(r, 150));
      const r = e.getBoundingClientRect(); const x = r.left + r.width / 2, y = r.top + r.height / 2;
      const hit = document.elementFromPoint(x, y);
      return { x, y, ok: !!hit && (hit === e || e.contains(hit) || (e.tagName === 'LABEL' && e.control === hit)), hit: hit ? hit.tagName.toLowerCase() + (hit.id ? '#' + hit.id : '') + (hit.className && typeof hit.className === 'string' ? '.' + hit.className.trim().split(/\\s+/).join('.') : '') : 'nothing' };`, q);
    if (!at.ok) {
      if (attempt < 2) {
        await sleep(400);
        continue;
      }
      throw new Error(`${what} is covered at its centre by ${at.hit}`);
    }
    if (PHONE) {
      await s('Input.dispatchTouchEvent', { type: 'touchStart', touchPoints: [{ x: at.x, y: at.y }] });
      await sleep(40);
      await s('Input.dispatchTouchEvent', { type: 'touchEnd', touchPoints: [] });
    } else {
      await s('Input.dispatchMouseEvent', { type: 'mouseMoved', x: at.x, y: at.y });
      await s('Input.dispatchMouseEvent', { type: 'mousePressed', x: at.x, y: at.y, button: 'left', clickCount: 1 });
      await s('Input.dispatchMouseEvent', { type: 'mouseReleased', x: at.x, y: at.y, button: 'left', clickCount: 1 });
    }
    await sleep(step.after ? step.after * 1000 : 300);
    return '';
  }
  return '';
}

// ---- the steps
// A new document, loaded: the old one was marked before it was left.
const FRESH = 'return document.readyState === "complete" && !window.__p00rOld;';
const ACTIONS = {
  async goto(st) {
    const url = fill(st.url || '${URL}');
    if (!isLoop(url) && SOCKS === 'none') throw new Error('no proxy for a non-loopback address');
    await ev('window.__p00rOld = 1;').catch(() => {});
    const nav = await s('Page.navigate', { url });
    if (nav.errorText) throw new Error(`the page did not load: ${nav.errorText}`);
    await waitUntil({ timeout: st.timeout ?? 120 }, async () => ({ ok: await ev(FRESH).catch(() => false) }), 'the page to load');
    return url.replace(/#r=.*/, '#r=…');
  },
  async reload(st) {
    await ev('window.__p00rOld = 1;');
    await s('Page.reload', { ignoreCache: false });
    await waitUntil({ timeout: st.timeout ?? 120 }, async () => ({ ok: await ev(FRESH).catch(() => false) }), 'the page to load again');
  },
  click,
  async type(st) {
    const v = await valueOf(st.value, st.save);
    if (v === null) return 'no value (optional env unset), skipped';
    await waitUntil({ timeout: st.timeout ?? 30 }, async () => ({ ok: await ev('const e = document.querySelector(ARG); return !!e && enabled(e);', st.css) }), `${st.css} to take typing`);
    await ev(`const e = document.querySelector(ARG.css); e.scrollIntoView({ block: 'center' }); e.focus(); if (ARG.clear) { e.select && e.select(); e.value = ''; e.dispatchEvent(new Event('input', { bubbles: true })); }`, { css: st.css, clear: st.clear !== false });
    await s('Input.insertText', { text: v.text });
    await ev('const e = document.querySelector(ARG); e.dispatchEvent(new Event("change", { bubbles: true }));', st.css);
    if (st.save) VARS[st.save] = v.text;
    return v.shown;
  },
  async select(st) {
    await waitUntil({ timeout: st.timeout ?? 30 }, async () => ({ ok: await ev(`const e = document.querySelector(ARG.css); const re = new RegExp(ARG.option, 'i');
      return !!e && enabled(e) && [...e.options].some((o) => re.test(o.textContent) || re.test(o.value));`, st) }), `${st.css} to offer /${st.option}/`);
    return ev(`const e = document.querySelector(ARG.css); const re = new RegExp(ARG.option, 'i');
      const o = [...e.options].find((o) => re.test(o.textContent)) || [...e.options].find((o) => re.test(o.value));
      e.value = o.value; e.dispatchEvent(new Event('input', { bubbles: true })); e.dispatchEvent(new Event('change', { bubbles: true })); return 'picked ' + JSON.stringify(o.textContent.trim());`, st);
  },
  async waitText(st) {
    const css = st.css || 'body';
    const old = st.changed ? SNAP.get(css) : undefined;
    const re = fill(st.re); // ${VAR}s from vars, a saved value or the env (a saved name, say)
    const r = await waitUntil(st, async () => {
      const t = await ev('const e = document.querySelector(ARG); return e ? textOf(e) : null;', css);
      const ok = t !== null && new RegExp(re, st.flags || '').test(t) && (old === undefined || t !== old);
      return { ok, now: t === null ? `(no ${css})` : t };
    }, `${css} to say /${re}/`);
    return r ? `matched: ${String(r.now.match(new RegExp(re, st.flags || ''))[0]).slice(0, 160)}` : '';
  },
  async waitFor(st) {
    const state = st.state || 'visible';
    const r = await waitUntil(st, async () => ({ ok: await ev(`const e = document.querySelector(ARG.css);
      return ARG.state === 'exists' ? !!e : ARG.state === 'hidden' ? !e || !vis(e) : ARG.state === 'enabled' ? !!e && enabled(e) : !!e && vis(e);`, { css: st.css, state }) }), `${st.css} ${state}`);
    return r ? state : '';
  },
  waitEnabled(st) {
    return ACTIONS.waitFor({ ...st, state: 'enabled' });
  },
  async readText(st) {
    const t = await ev('const e = document.querySelector(ARG); return e ? textOf(e) : null;', st.css);
    if (t === null) throw new Error(`no ${st.css}`);
    if (st.save) VARS[st.save] = t.trim();
    appendFileSync(path.join(OUT, 'texts.log'), `${new Date().toISOString()} ${st.css}\n${mask(t)}\n\n`);
    return JSON.stringify(t.replace(/\s+/g, ' ').trim().slice(0, 300));
  },
  async screenshot(st) {
    return path.basename(await shot(st.name || 'shot', !!st.full));
  },
  async copyReport(st) {
    await click({ css: '#b-report', timeout: st.timeout ?? 30 });
    await waitUntil({ timeout: 15 }, async () => ({ ok: await ev('const e = document.getElementById("report-text"); return !!e && !e.hidden && !!e.textContent.trim();') }), 'the report text');
    const t = await ev('return document.getElementById("report-text").textContent;');
    const said = await ev('const e = document.getElementById("report-out"); return e ? e.textContent : "";');
    const file = path.join(OUT, `report-${String(shotN + 1).padStart(2, '0')}.txt`);
    writeFileSync(file, `${mask(t)}\n`);
    return `${path.basename(file)} (${t.split('\n').length} lines; the page said: ${said})`;
  },
  async saveWords(st) {
    // Inside the page: the words are read and two typed back there; nothing comes back but "ok".
    await waitUntil({ timeout: st.timeout ?? 60 }, async () => ({ ok: await ev('const w = document.getElementById("words"); return !!w && w.children.length === 24 && vis(w);') }), 'the 24 words');
    await click({ css: '#b-written' });
    await ev(`const words = [...document.getElementById('words').children].map((li) => li.textContent.trim());
      const n = (id) => Number(/\\d+/.exec(document.getElementById(id).textContent)[0]) - 1;
      for (const [i, l] of [['i-w1', 'l-w1'], ['i-w2', 'l-w2']]) { const e = document.getElementById(i); e.value = words[n(l)]; e.dispatchEvent(new Event('input', { bubbles: true })); }
      words.fill(''); return 'ok';`);
    await click({ css: '#b-check' });
    await waitUntil({ timeout: 15, failOn: '#check-out' }, async () => ({ ok: await ev('const e = document.getElementById("save-done"); return !!e && !e.hidden;') }), 'the keys saved');
    return 'two words typed back inside the page; saved';
  },
  async record(st) {
    await recStop();
    mkdirSync(REC.dir, { recursive: true });
    Object.assign(REC, { on: true, every: (st.every ?? 0.25) * 1000, blur: st.blur || [], redact: st.redact || [], keep: st.keep || [] });
    REC.loop = recLoop();
    return `every ${REC.every} ms into ${REC.dir}`;
  },
  recordStop: recStop,
  async mark(st) {
    mkdirSync(REC.dir, { recursive: true });
    appendFileSync(path.join(REC.dir, 'marks.tsv'), `${Date.now() - T0}\t${st.name}\n`);
    return st.name;
  },
  async scroll(st) {
    const re = fill(st.re || '.');
    const ok = await ev(`const root = document.querySelector(ARG.css); if (!root) return false;
      const re = new RegExp(ARG.re); const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
      for (let n = w.nextNode(); n; n = w.nextNode()) { const m = re.exec(n.nodeValue); if (!m) continue;
        const r = new Range(); r.setStart(n, m.index); r.setEnd(n, m.index + m[0].length);
        window.scrollBy({ top: r.getBoundingClientRect().top - innerHeight / 3, behavior: 'instant' }); return true; }
      return false;`, { css: st.css || 'body', re });
    if (!ok) throw new Error(`no text /${re}/ in ${st.css || 'body'}`);
    return 'scrolled';
  },
  async sleep(st) {
    await sleep((st.s ?? 1) * 1000);
    return `${st.s ?? 1} s`;
  },
  async visitor(st) {
    const name = String(st.name || 'A');
    const fresh = !SESSIONS.has(name);
    if (fresh) await openVisitor(name, true);
    sessionId = SESSIONS.get(name);
    visitorName = name;
    await s('Page.bringToFront').catch(() => {});
    return fresh ? `a new visitor ${name} (its own browser context: no storage shared with the others)` : `back to visitor ${name}`;
  },
};

// ---- the run
const steps = scenario.steps || [];
// The steps that only wait or read act on nothing: the failOn snapshot is taken before the others.
const PASSIVE = new Set(['waitText', 'waitFor', 'waitEnabled', 'readText', 'screenshot', 'sleep', 'record', 'recordStop', 'mark', 'scroll']);
const FAILSELS = [...new Set([...steps.map((x) => x.failOn).filter(Boolean), '#check-out'])];
log(`scenario ${scenario.name || path.basename(scenarioPath)} · ${steps.length} steps · device ${DEVICE} (${W}x${H}${PHONE ? ', DPR 3, touch' : ''})${NIGHT ? ' · night' : ''} · ${version.product} · proxy ${SOCKS === 'none' ? 'none' : `socks5://${SOCKS}`} · out ${OUT}`);
log(`user agent: ${UA}`);
let code = 0;
try {
  for (let i = 0; i < steps.length; i++) {
    const st = steps[i];
    const n = i + 1;
    if (n < FROM) continue;
    const fn = ACTIONS[st.do];
    const label = `[${n}/${steps.length}]${SESSIONS.size > 1 || st.do === 'visitor' ? ` (${visitorName})` : ''} ${st.do} ${st.css || (st.text ? `"${st.text}"` : '') || st.url || st.name || st.re || ''}${st.note ? ` · ${st.note}` : ''}`;
    if (!fn) throw new Error(`step ${n}: unknown action ${st.do}`);
    const t0 = Date.now();
    log(`${label} ...`);
    try {
      if (!PASSIVE.has(st.do) && st.do !== 'goto' && st.do !== 'reload') await failSnapshot(FAILSELS);
      else if (st.do === 'goto' || st.do === 'reload') FAILBASE.clear();
      const r = await fn(st);
      log(`${label} ok (${((Date.now() - t0) / 1000).toFixed(1)} s)${r ? ` · ${r}` : ''}`);
    } catch (e) {
      if (st.optional && st.do !== 'waitText' && st.do !== 'waitFor') {
        log(`${label} skipped (optional): ${e.message}`);
        continue;
      }
      const [png, txt] = await dumpFailure(n, st, e);
      log(`${label} FAILED after ${((Date.now() - t0) / 1000).toFixed(1)} s: ${e.message}`);
      log(`   saved ${path.basename(png)} and ${path.basename(txt)} in ${OUT}`);
      code = 1;
      break;
    }
  }
} catch (e) {
  log(`stopped: ${e.message}`);
  code = 1;
} finally {
  const rec = await recStop().catch((e) => `recording stopped with an error: ${e.message}`);
  if (rec) log(`recording: ${rec}`);
  log(code ? 'FAIL' : 'PASS');
  await shutdown();
  ws.close();
}
process.exit(code);
