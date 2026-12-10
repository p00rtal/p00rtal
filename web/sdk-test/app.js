// The SDK test page (roadmap C4). Stage: local testing. Every digest, typed-data document,
// envelope, calldata and decoded log comes from the SDK's WASM build; this file only moves
// bytes: JSON-RPC by `fetch` to our own origin (`/rpc`, forwarded to a local anvil), and the
// wallet's EIP-1193 `request`. No library, no storage, no third-party request.
//
// Query: ?auto=tab|wallet runs the flow alone; &report=1 posts each result to /result (the
// headless gate); &testwallet=anvil announces an anvil dev account as an EIP-6963 wallet.
import init, * as sdk from './pkg/p00r_sdk_wasm.js';

const q = new URLSearchParams(location.search);
const $ = (id) => document.getElementById(id);
const ZERO = '0x0000000000000000000000000000000000000000';

// ------------------------------------------------------------------ transport

let rpcId = 0;
async function rpc(method, params = []) {
  const r = await fetch('/rpc', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method, params }) });
  const j = await r.json();
  if (j.error) throw new Error(`${method}: ${j.error.message}${j.error.data ? ' ' + JSON.stringify(j.error.data) : ''}`);
  return j.result;
}

const ethCall = (to, data, from) => rpc('eth_call', [{ to, data, ...(from ? { from } : {}) }, 'latest']);
const read = async (to, name, args = {}) => ethCall(to, sdk.calldata(name, args));

async function now() {
  return Number((await rpc('eth_getBlockByNumber', ['latest', false])).timestamp);
}

/** A house transaction from an unlocked anvil dev account: dry run first (to name a revert), then sent and mined. */
async function house(from, to, data, value = 0n, what = 'tx') {
  const tx = { from, to, data, value: '0x' + BigInt(value).toString(16) };
  await rpc('eth_call', [tx, 'latest']).catch((e) => {
    throw new Error(`${what}: reverts (${e.message})`);
  });
  const hash = await rpc('eth_sendTransaction', [tx]);
  let rc = null;
  for (let i = 0; i < 50 && !rc; i++) {
    rc = await rpc('eth_getTransactionReceipt', [hash]);
    if (!rc) await new Promise((r) => setTimeout(r, 100));
  }
  if (!rc || rc.status !== '0x1') throw new Error(`${what}: transaction failed`);
  return rc;
}

/** The SDK's reading of a receipt's escrow and token logs. */
function events(rc) {
  const mine = [cfg.escrow, cfg.zzec].map((a) => a.toLowerCase());
  return rc.logs.filter((l) => mine.includes(l.address.toLowerCase())).map((l) => sdk.decodeLog(l.topics, l.data)).filter(Boolean);
}

// ------------------------------------------------------------------ results

const results = [];
async function report(r) {
  results.push(r);
  if (q.get('report') === '1') await fetch('/result', { method: 'POST', body: JSON.stringify(r) }).catch(() => {});
}
async function row(section, check, ok, how) {
  await report({ section, check, ok, how });
  return ok;
}
function show(el, lines) {
  $(el).textContent = lines.join('\n');
}

// ------------------------------------------------------------------ the visitor's signer

let cfg;
let signer = null; // { kind, address, signEnvelope(primary, req), signTypedData(primary, req) }

/** The visitor's own browser wallet: it holds the key; the page sends it the SDK's typed data. */
function walletSigner(provider, address, name) {
  const signTyped = async (primary, req) => {
    const sig = await provider.request({ method: 'eth_signTypedData_v4', params: [address, sdk.typedData(primary, req)] });
    // Checked against the SDK's own digest before anything is sent.
    if (sdk.recover(sdk.typedDataDigest(primary, req), sig).toLowerCase() !== address.toLowerCase()) throw new Error('the wallet signed something else');
    return sig;
  };
  return {
    kind: `wallet (${name})`,
    address,
    signTypedData: signTyped,
    signEnvelope: async (primary, req) => sdk.envelopeFromSignature(primary, req, address, await signTyped(primary, req)),
  };
}

/** A key made in this tab: 32 bytes of crypto.getRandomValues into WASM memory; never stored or exported. */
function tabSigner() {
  const entropy = crypto.getRandomValues(new Uint8Array(32));
  const key = sdk.TabKey.fromEntropy(entropy); // zeroes `entropy`
  return {
    kind: 'key in this tab (memory only)',
    address: key.address(),
    signTypedData: async (primary, req) => key.signTypedData(primary, req),
    signEnvelope: async (primary, req) => key.signEnvelope(primary, req),
  };
}

/** EIP-6963: every injected wallet announces itself; window.ethereum only when none does. */
function discoverWallets() {
  const found = new Map();
  window.addEventListener('eip6963:announceProvider', (e) => {
    const d = e.detail;
    if (d && d.info && d.provider && !found.has(d.info.uuid)) {
      found.set(d.info.uuid, d);
      renderWallets(found);
    }
  });
  window.dispatchEvent(new Event('eip6963:requestProvider'));
  return found;
}

function renderWallets(found) {
  const box = $('wallets');
  box.replaceChildren();
  const list = [...found.values()];
  if (list.length === 0 && window.ethereum) list.push({ info: { name: 'injected wallet (window.ethereum)', uuid: 'legacy' }, provider: window.ethereum });
  for (const w of list) {
    const b = document.createElement('button');
    b.type = 'button';
    b.textContent = `Connect ${w.info.name}`;
    b.addEventListener('click', () => connectWallet(w).catch(fail));
    box.append(b);
  }
  if (list.length === 0) box.textContent = 'No browser wallet found: use a key in this tab.';
}

async function connectWallet(w) {
  const [address] = await w.provider.request({ method: 'eth_requestAccounts' });
  const chain = Number(await w.provider.request({ method: 'eth_chainId' }));
  if (chain !== cfg.chainId) {
    // Wallets refuse typed data whose chainId is not the active chain's.
    await w.provider.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: '0x' + cfg.chainId.toString(16) }] });
  }
  // Wallets often answer in lowercase; the SDK writes EIP-55, so the page compares that form.
  setSigner(walletSigner(w.provider, sdk.checksumAddress(address), w.info.name));
}

function setSigner(s) {
  signer = s;
  $('who').textContent = `Signer: ${s.kind}, ${s.address}`;
  $('entry').disabled = false;
  $('exit').disabled = false;
}

// ------------------------------------------------------------------ chain helpers

/** A free nonce in the visitor's bitmap, skipping the ones this page has signed. */
async function freeNonce(owner, used) {
  for (let w = 0; w < 4; w++) {
    const word = sdk.decodeWord(await read(cfg.escrow, 'nonceBitmap', { owner, word: String(w) }));
    const n = sdk.pickNonce(String(w), word, used);
    if (n !== undefined) return n;
  }
  throw new Error('no free nonce');
}

/** Twice the latest base fee: an EIP-1559 sender's budget (the CLI gate's rule). */
async function gasPrice() {
  return String(2n * BigInt((await rpc('eth_getBlockByNumber', ['latest', false])).baseFeePerGas));
}

const small = async (to, name, bits, args) => sdk.decodeSmall(await read(to, name, args), bits);

function intentFields(quote, nonce, deadline) {
  return { maxFee: quote.maxFee, executor: cfg.house.executor, nonce, deadline: String(deadline), openAfter: '0', integrator: ZERO, integratorBps: 0, ethZatRung: quote.rung };
}

function salt() {
  return '0x' + [...crypto.getRandomValues(new Uint8Array(32))].map((b) => b.toString(16).padStart(2, '0')).join('');
}

const usedNonces = [];

// ------------------------------------------------------------------ 2. entry

async function entry() {
  const me = signer.address;
  const out = [];
  const t = await now();
  const H = cfg.house;
  // House: the LP holds zZEC and opens an entry order (its own agent); the sponsor holds zZEC for the bonds.
  await house(H.faucet, cfg.zzec, sdk.calldata('transfer', { to: H.lp, value: '20000000' }), 0n, 'faucet to LP');
  await house(H.lp, cfg.zzec, sdk.calldata('approve', { spender: cfg.escrow, value: '20000000' }), 0n, 'LP approve');
  const order = { direction: 1, locker: H.lp, taker: ZERO, amount: '10000000', minFill: '1000000', recvRoot: sdk.laneTRoot('tmC4HouseLpStandInReceiverAddr00', salt()), expiry: String(t + 3600), nonce: String(t), agent: H.lp };
  const rcOpen = await house(H.lp, cfg.escrow, sdk.calldata('open', { order }), 0n, 'LP open');
  const orderId = sdk.orderId(cfg.chainId, cfg.escrow, order);
  out.push(`LP entry order ${orderId}`);
  await row('entry', 'house LP opens an entry order (OrderOpened decoded)', events(rcOpen).some((e) => e.event === 'OrderOpened' && e.orderId === orderId), rcOpen.transactionHash);
  await house(H.faucet, cfg.zzec, sdk.calldata('transfer', { to: H.executor, value: '20000000' }), 0n, 'faucet to sponsor');
  await house(H.executor, cfg.zzec, sdk.calldata('approve', { spender: cfg.escrow, value: '20000000' }), 0n, 'sponsor approve');

  // The visitor: a reserve of 3,000,000 tzat for itself; maxFee capped at the payout.
  const amount = 3000000n;
  const protocolFee = BigInt(await small(cfg.escrow, 'protocolFeeBps', 16));
  const payout = amount - (amount * protocolFee) / 10000n;
  const share = await small(cfg.escrow, 'premiumShareBps', 16);
  const quote = sdk.feeQuote(sdk.feeGas().reserveAll, await gasPrice(), share, String(payout));
  if (quote.maxFee === null) throw new Error('no executor would take this reserve at today\'s gas price');
  const nonce = await freeNonce(me, usedNonces);
  usedNonces.push(nonce);
  const req = { domain: { chainId: cfg.chainId, verifyingContract: cfg.escrow }, message: { orderId, amount: String(amount), beneficiary: me, premiumBps: 0, ...intentFields(quote, nonce, t + 600) } };
  const envelope = await signer.signEnvelope('ReserveIntent', req);
  const checked = sdk.verifyEnvelope(envelope, cfg.chainId, cfg.escrow, await now());
  out.push(`signed by ${signer.kind}: digest ${checked.digest}`, `envelope ${envelope}`);
  await row('entry', `ReserveIntent signed (${signer.kind}); the SDK verifies the envelope`, checked.signer === me && checked.kind === 'reserve', checked.digest);

  // The house sponsor submits reserveWithSig with the fill bond.
  const fee = (BigInt(quote.want) < BigInt(quote.maxFee) ? quote.want : quote.maxFee).toString();
  const hPay = (await small(cfg.lightClient, 'tipHeight', 32)) + (await small(cfg.escrow, 'minPayLead', 32));
  const bond = BigInt(sdk.decodeWord(await read(cfg.escrow, 'fillBond')));
  const rc = await house(H.executor, cfg.escrow, sdk.submitCalldata(envelope, fee, hPay), bond, 'reserveWithSig');
  const ev = events(rc);
  const executed = ev.some((e) => e.event === 'IntentExecuted' && e.signer === me && e.nonce === nonce);
  const fill = ev.find((e) => e.event === 'FillReserved' && e.beneficiary === me && e.filler === H.executor && e.orderId === orderId);
  out.push(`reserveWithSig ${rc.transactionHash}`, ...ev.map((e) => JSON.stringify(e)));
  await row('entry', 'the escrow accepts reserveWithSig (IntentExecuted signer = visitor, FillReserved beneficiary = visitor)', executed && !!fill, `${rc.transactionHash}; fee ${fee} of maxFee ${quote.maxFee}`);
  if (fill) {
    const f = sdk.decodeFill(await read(cfg.escrow, 'getFill', { fillId: fill.fillId }));
    out.push(`getFill(${fill.fillId}): ${f.status}, amount ${f.amount}, hPay ${f.hPay}`);
    await row('entry', 'the visitor tracks the fill (getFill decoded)', f.status === 'Reserved' && f.beneficiary === me && f.amount === String(amount), `fill ${fill.fillId}`);
  }
  show('entry-out', out);
}

// ------------------------------------------------------------------ 3. exit

async function exit() {
  const me = signer.address;
  const out = [];
  const H = cfg.house;
  await house(H.faucet, cfg.zzec, sdk.calldata('transfer', { to: me, value: '30000000' }), 0n, 'faucet to visitor');
  const balance = BigInt(sdk.decodeWord(await read(cfg.zzec, 'balanceOf', { owner: me })));
  const t = await now();
  const amount = 10000000n;
  const order = { direction: 0, locker: me, taker: ZERO, amount: String(amount), minFill: '2500000', recvRoot: sdk.laneTRoot('tmC4VisitorStandInReceiverAddr0', salt()), expiry: String(t + 3600), nonce: String(t), agent: ZERO };
  const share = await small(cfg.escrow, 'premiumShareBps', 16);
  const quote = sdk.feeQuote(sdk.feeGas().open, await gasPrice(), share, String(balance - amount));
  if (quote.maxFee === null) throw new Error('no executor would take this order at today\'s gas price');
  const nonce = await freeNonce(me, usedNonces);
  usedNonces.push(nonce);
  const deadline = t + 600;
  // The permit: the escrow may take the order's zZEC and the fee. The visitor needs no ETH.
  const permitNonce = sdk.decodeWord(await read(cfg.zzec, 'permitNonce', { owner: me }));
  const permit = { owner: me, spender: cfg.escrow, value: String(amount + BigInt(quote.maxFee)), nonce: permitNonce, deadline: String(deadline) };
  const psig = await signer.signTypedData('Permit', { domain: { chainId: cfg.chainId, verifyingContract: cfg.zzec, name: cfg.tokenName }, message: permit });
  const req = { domain: { chainId: cfg.chainId, verifyingContract: cfg.escrow }, message: { order, premium: { startBps: 0, endBps: 0, duration: 0 }, ...intentFields(quote, nonce, deadline) } };
  const envelope = await signer.signEnvelope('OpenIntent', req);
  const checked = sdk.verifyEnvelope(envelope, cfg.chainId, cfg.escrow, await now());
  out.push(`signed by ${signer.kind}: permit ${psig}`, `open digest ${checked.digest}`, `envelope ${envelope}`);
  await row('exit', `Permit and OpenIntent signed (${signer.kind}); the SDK verifies the envelope`, checked.signer === me && checked.kind === 'open', checked.digest);

  const rcp = await house(H.executor, cfg.zzec, sdk.calldata('permit', { ...permit, sig: psig }), 0n, 'permit');
  const approved = events(rcp).some((e) => e.event === 'Approval' && e.owner === me && e.value === permit.value);
  await row('exit', 'the token accepts the permit (Approval decoded)', approved, rcp.transactionHash);
  const fee = (BigInt(quote.want) < BigInt(quote.maxFee) ? quote.want : quote.maxFee).toString();
  const rc = await house(H.executor, cfg.escrow, sdk.submitCalldata(envelope, fee, undefined), 0n, 'openWithSig');
  const ev = events(rc);
  const orderId = sdk.orderId(cfg.chainId, cfg.escrow, order);
  const executed = ev.some((e) => e.event === 'IntentExecuted' && e.signer === me && e.nonce === nonce);
  const opened = ev.some((e) => e.event === 'OrderOpened' && e.orderId === orderId && e.order.locker === me);
  out.push(`openWithSig ${rc.transactionHash}`, ...ev.map((e) => JSON.stringify(e)));
  await row('exit', 'the escrow accepts openWithSig (IntentExecuted signer = visitor, OrderOpened id = SDK orderId)', executed && opened, `${rc.transactionHash}; fee ${fee} of maxFee ${quote.maxFee}`);
  const os = sdk.decodeOrder(await read(cfg.escrow, 'getOrder', { orderId }), await now());
  out.push(`getOrder: ${os.phase}, available ${os.available}`);
  await row('exit', 'the visitor tracks the order (getOrder decoded)', os.phase === 'Open' && os.available === String(amount), orderId);
  show('exit-out', out);
}

// ------------------------------------------------------------------ start

function fail(e) {
  $('status').textContent = `Stopped: ${e.message}`;
  $('status').className = 'out bad';
  return report({ error: String(e.message || e) });
}

async function run(step) {
  try {
    await step();
    const bad = results.filter((r) => r.ok === false).length;
    $('status').textContent = `${results.length - bad} of ${results.length} checks pass`;
    $('status').className = bad ? 'out bad' : 'out ok';
  } catch (e) {
    await fail(e);
  }
}

async function main() {
  await init();
  cfg = await (await fetch('config.json')).json();
  // Every address in the EIP-55 form the SDK writes, so the page can compare with ===.
  for (const k of ['escrow', 'zzec', 'lightClient']) cfg[k] = sdk.checksumAddress(cfg[k]);
  for (const k of Object.keys(cfg.house)) cfg.house[k] = sdk.checksumAddress(cfg.house[k]);
  if (q.get('testwallet') === 'anvil') {
    const { announceAnvilWallet } = await import('./anvil-wallet.js');
    announceAnvilWallet(rpc, cfg.house.wallet);
  }
  const found = discoverWallets();
  renderWallets(found);
  $('tabkey').addEventListener('click', () => setSigner(tabSigner()));
  $('entry').addEventListener('click', () => run(entry));
  $('exit').addEventListener('click', () => run(exit));
  const auto = q.get('auto');
  if (!auto) return;
  await report({ section: 'page', check: 'WASM loaded', ok: true, how: `p00r-sdk ${sdk.sdkVersion()}, ${navigator.userAgent}` });
  // Control: the page's policy is live. A request to another origin (another loopback port) is
  // refused by connect-src 'self' before it leaves the browser.
  let violated = false;
  document.addEventListener('securitypolicyviolation', (e) => { violated ||= e.violatedDirective.startsWith('connect-src'); });
  const refused = await fetch('http://127.0.0.1:9/').then(() => false, () => true);
  await new Promise((r) => setTimeout(r, 50));
  await row('page', 'CSP: a request to another origin is refused (connect-src \'self\')', refused && violated, `refused ${refused}, violation event ${violated}`);
  if (auto === 'tab') setSigner(tabSigner());
  else {
    await new Promise((r) => setTimeout(r, 300));
    const w = [...found.values()][0];
    if (!w) return fail(new Error('no EIP-6963 wallet announced'));
    await connectWallet(w);
    await row('connect', `EIP-6963 wallet "${w.info.name}" connected`, true, signer.address);
  }
  await run(entry);
  await run(exit);
  await report({ done: true, signer: signer.kind });
}

main().catch(fail);
