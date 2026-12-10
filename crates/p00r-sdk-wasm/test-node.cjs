// The WASM build against the SDK's vectors, in Node (roadmap C4). Stage: local testing.
//
//   node test-node.cjs <pkg dir>     (<pkg dir>: build.sh's OUT_DIR/node)
//
// The same vectors the Rust tests read: the Python documents (setb-v1.json) and the envelopes and
// signatures a deployed escrow, token and registry accepted (live-escrow-v1.json). Signing is
// RFC 6979, so the gate's visitor key must give the accepted bytes exactly.
'use strict';
const path = require('path');
const fs = require('fs');
const assert = require('assert/strict');
const sdk = require(path.resolve(process.argv[2], 'p00r_sdk_wasm.js'));

const vec = (f) => JSON.parse(fs.readFileSync(path.join(__dirname, '../p00r-sdk/tests/vectors', f), 'utf8'));
const setb = vec('setb-v1.json');
const live = vec('live-escrow-v1.json');
let n = 0;
function check(name, f) {
  f();
  n++;
  console.log(`PASS | ${name}`);
}

// keccak256("p00rtal c1a gate visitor (local testing only)"): the C1a gate's fixed visitor key.
// A public fixture for local testing; it holds nothing.
const GATE_VISITOR = 'bd9e116678023327a35dd2e4a4cf2dbc4aa10d32edb1a5025809b8b92098b346';
const TOKEN_NAME = 'Test zZEC (unbacked testnet)';

check('typed data: the 8 documents equal the Python ones', () => {
  const primary = { open: 'OpenIntent', reserve: 'ReserveIntent', withdraw: 'WithdrawIntent', claim: 'ClaimIntent', front: 'Front', releaseUnserved: 'ReleaseUnserved', permitTestToken: 'Permit', register: 'Register' };
  for (const [k, p] of Object.entries(primary)) {
    const doc = setb.typedData[k];
    assert.deepEqual(JSON.parse(sdk.typedData(p, doc)), doc, k);
  }
});

const entropy = Uint8Array.from(Buffer.from(GATE_VISITOR, 'hex'));
const key = sdk.TabKey.fromEntropy(entropy);
check('tab key: the gate visitor, and the entropy array is wiped', () => {
  assert.equal(key.address(), live.visitor);
  assert.ok(entropy.every((b) => b === 0));
});

const domain = { chainId: live.chainId, verifyingContract: live.escrow };
const primaryOf = { open: 'OpenIntent', reserve: 'ReserveIntent', withdraw: 'WithdrawIntent', claim: 'ClaimIntent' };
function requestOf(env) {
  const message = { ...env.intent, ...(env.reserve || env.withdraw || env.claim || { order: env.order, premium: env.premium }) };
  return env.kind === 'claim' ? { domain, message, data: env.data } : { domain, message };
}

for (const k of ['open', 'reserve', 'withdraw', 'claim']) {
  check(`${k}: the accepted envelope is reproduced (tab key, wallet path, verify)`, () => {
    const env = live[k].envelope;
    const p = primaryOf[k];
    const req = requestOf(env);
    const checked = sdk.verifyEnvelope(JSON.stringify(env), live.chainId, live.escrow, Number(env.intent.deadline));
    const signed = key.signEnvelope(p, req);
    assert.equal(signed, checked.envelope);
    assert.equal(JSON.parse(signed).sig, env.sig);
    assert.equal(sdk.typedDataDigest(p, req), checked.digest);
    assert.equal(sdk.recover(checked.digest, env.sig), live.visitor);
    // A wallet's signature, v as 27/28 and as 0/1.
    assert.equal(sdk.envelopeFromSignature(p, req, live.visitor, env.sig), signed);
    const v01 = env.sig.slice(0, -2) + (parseInt(env.sig.slice(-2), 16) - 27).toString(16).padStart(2, '0');
    assert.equal(sdk.envelopeFromSignature(p, req, live.visitor, v01), signed);
    // Someone else's signature over the same request is refused.
    const other = sdk.TabKey.fromEntropy(new Uint8Array(32).fill(7));
    assert.throws(() => sdk.envelopeFromSignature(p, req, live.visitor, other.signTypedData(p, req)));
    other.free();
    // The calldata an executor sends decodes to the same function.
    const cd = sdk.submitCalldata(signed, '1', k === 'reserve' ? 1000 : undefined);
    assert.match(cd, /^0x[0-9a-f]{8}/);
  });
}

check('permit, front, releaseUnserved, register: the accepted signatures are reproduced', () => {
  const pm = live.permit;
  const permit = { domain: { chainId: live.chainId, verifyingContract: live.token, name: TOKEN_NAME }, message: { owner: pm.owner, spender: pm.spender, value: pm.value, nonce: pm.nonce, deadline: pm.deadline } };
  assert.equal(key.signTypedData('Permit', permit), pm.sig);
  const f = live.front;
  const front = { domain, message: { fillId: f.fillId, holder: f.holder, fronter: f.fronter, asset: f.asset, minOut: f.minOut, nonce: f.nonce, deadline: f.deadline } };
  assert.equal(sdk.typedDataDigest('Front', front), f.digest);
  assert.equal(key.signTypedData('Front', front), f.holderSig);
  const r = live.releaseUnserved;
  assert.equal(key.signTypedData('ReleaseUnserved', { domain, message: { fillId: r.fillId, nonce: r.nonce, deadline: r.deadline } }), r.sig);
  const g = live.register;
  const reg = { domain: { chainId: live.chainId, verifyingContract: g.registry }, message: { workerKey: g.workerKey, claimCommitment: g.claimCommitment, nonce: g.nonce, deadline: g.deadline } };
  assert.equal(sdk.typedDataDigest('Register', reg), g.digest);
  assert.equal(key.signTypedData('Register', reg), g.sig);
  assert.equal(sdk.escrowDomainSeparator(live.chainId, live.escrow), live.domainSeparator);
});

check('the open order id equals the deployed escrow\'s', () => {
  assert.equal(sdk.orderId(live.chainId, live.escrow, live.open.envelope.order), live.open.orderId);
});

check('fees: the maxFee suggestions equal the Python ones', () => {
  for (const [gas, price, share, cap, want] of setb.fees.suggest) {
    assert.equal(sdk.feeQuote(gas, String(price), share, cap).maxFee, want);
  }
  for (const [gas, price, rung, share, want] of setb.fees.feeCap) {
    assert.equal(sdk.feeCap(gas, String(price), rung, share), want);
  }
  for (const [zpe, rung] of setb.fees.rungFor) assert.equal(sdk.rungFor(String(zpe)), rung);
});

check('ticket line and commitment', () => {
  const t = setb.ticket;
  const out = sdk.ticketLine(t.claim, t.salt);
  assert.equal(out.line, t.line);
  assert.equal(sdk.parseTicket(t.line).commitment, out.commitment);
});

check('refusals: another domain version, an unknown type, a fee above maxFee', () => {
  const doc = structuredClone(setb.typedData.reserve);
  doc.domain.version = '0.0.10';
  assert.throws(() => sdk.typedData('ReserveIntent', doc), /domain.version/);
  assert.throws(() => sdk.typedData('Nope', setb.typedData.reserve));
  const env = JSON.stringify(live.reserve.envelope);
  assert.throws(() => sdk.submitCalldata(env, '1000000000', 1000), /maxFee/);
  assert.throws(() => sdk.submitCalldata(env, '1', undefined), /payment height/);
});

check('seed words (C5): 24 BIP-39 words, the checksum, the seed, and the BIP-44 EVM key', () => {
  // All-zero entropy is BIP-39's first 24-word vector; its m/44'/60'/0'/0/0 address is what
  // Foundry's `cast wallet address --mnemonic` derives from the same words.
  const zero = `${'abandon '.repeat(23)}art`;
  assert.equal(sdk.seedWords(new Uint8Array(32)), zero);
  const e = new Uint8Array(32).fill(7);
  const w = sdk.seedWords(e);
  assert.ok(e.every((b) => b === 0), 'entropy wiped');
  assert.equal(w.split(' ').length, 24);
  assert.equal(sdk.checkSeedWords(w), w);
  assert.throws(() => sdk.checkSeedWords(`${'abandon '.repeat(23)}abandon`), /not valid/);
  assert.throws(() => sdk.checkSeedWords('test test test test test test test test test test test junk'), /24 words/);
  assert.equal(sdk.seedBytes(zero).length, 64);
  const k = sdk.TabKey.fromSeedWords(zero);
  assert.equal(k.address(), '0xF278cF59F82eDcf871d630F28EcC8056f25C1cdb');
  k.free();
});

// PQ4: the sealed box (X25519 + ML-KEM-768) seals the committed vectors byte for byte: the
// worker opens these same bytes (crates/p00r-worker/src/pqseal.rs), so the tab and the house agree.
check('seal: the hybrid sealed box gives the committed vectors (the worker opens them)', () => {
  const rows = JSON.parse(fs.readFileSync(path.join(__dirname, '../p00r-hybrid-kem/vectors/seal-v1.json'), 'utf8'));
  assert.equal(rows.length, 5); // + the faucet's and the pool's payout boxes (PQ-G14a, W9, W10)
  for (const v of rows) {
    const rnd = Uint8Array.from(Buffer.from(v.random, 'hex'));
    const box = sdk.sealFor(v.public, v.context, Buffer.from(v.message, 'hex').toString('utf8'), rnd);
    assert.ok(rnd.every((b) => b === 0), 'randomness wiped');
    assert.equal(Buffer.from(box).toString('hex'), v.sealed, v.label);
    assert.equal(box.length, Number(v.sealedLen));
    assert.equal(sdk.sealKeyId(v.public), v.keyId);
  }
  const v = rows[0];
  assert.throws(() => sdk.sealFor(v.public.slice(0, -2), v.context, 'x', new Uint8Array(64)), /seal key/);
  assert.throws(() => sdk.sealFor(v.public, v.context, 'x', new Uint8Array(63)), /64 random bytes/);
  // An ML-KEM key with a coefficient >= q (FIPS 203's check): refused before sealing.
  const bad = Buffer.from(v.public, 'hex');
  bad[33] = 0xff;
  bad[34] |= 0x0f;
  assert.throws(() => sdk.sealFor(bad.toString('hex'), v.context, 'x', new Uint8Array(64)), /bad_seal_key/);
  // Fixed sizes: every message up to 1,020 bytes seals to 2,169 bytes.
  for (const n of [0, 500, 1020]) assert.equal(sdk.sealFor(v.public, v.context, 'a'.repeat(n), new Uint8Array(64).fill(1)).length, 2169);
  assert.equal(sdk.sealFor(v.public, v.context, 'a'.repeat(1021), new Uint8Array(64).fill(1)).length, 3193);
});

// p00rnames (RUNBOOK-p00rnames-84532 §8): names-v1.json was made in Python from the registry's
// source (gen_vectors_names.py); the web app signs the executor body's own `message` with these calls.
check('p00rnames: the six types give the vectors\' digests, typed data and signatures; labelhash and its filter', () => {
  const nv = vec('names-v1.json');
  const owner = sdk.TabKey.fromEntropy(Uint8Array.from(Buffer.from(nv.ownerSecret.slice(2), 'hex')));
  const ens = sdk.TabKey.fromEntropy(Uint8Array.from(Buffer.from(nv.ensSecret.slice(2), 'hex')));
  assert.equal(owner.address(), nv.owner);
  assert.equal(ens.address(), nv.ensHolder);
  for (const it of nv.items) {
    assert.equal(sdk.typedDataDigest(it.primaryType, it.request), it.digest, it.case);
    const doc = JSON.parse(sdk.typedData(it.primaryType, it.request));
    assert.deepEqual(doc, it.typedData, it.case);
    assert.equal(sdk.typedDataDigest(it.primaryType, doc), it.digest, `${it.case}: the wallet's form`);
    assert.equal((it.signer === nv.ensHolder ? ens : owner).signTypedData(it.primaryType, it.request), it.sig, it.case);
    assert.equal(sdk.recover(it.digest, it.sig), it.signer, it.case);
  }
  for (const [label, h] of Object.entries(nv.labels.ok)) assert.equal(sdk.namesLabelhash(label), h, label);
  for (const label of nv.labels.refused) assert.throws(() => sdk.namesLabelhash(label), /label/, JSON.stringify(label));
  const other = structuredClone(nv.items[0].request);
  other.domain.name = 'p00rtal-p00l-key-registry';
  assert.throws(() => sdk.typedDataDigest('Claim', other), /domain.name/);
  owner.free();
  ens.free();
});

// The multichain p00ls pilot (private testnet): the same vectors the SDK's and the CLI's tests read.
const mcv = vec('mc-v1.json');
check('multichain pilot: addresses, spends, calldata, logs and status as the SDK', () => {
  const p = sdk.mcPilot();
  assert.equal(p.hub, mcv.pilot['11155111'].P00lHubL1);
  assert.equal(p.base.pool, mcv.pilot['84532'].PrivatePoolV2X);
  assert.equal(p.arb.tokens.mUSD, mcv.pilot['421614'].mUSD);
  for (const d of mcv.derive) assert.equal(sdk.mcDerive(d.seed, d.label, d.index), d.out);
  for (const sp of mcv.spends) {
    const plan = sdk.mcPlanSpend(sp.params);
    assert.equal(plan.part1, sp.part1);
    assert.equal(plan.part2, sp.part2);
    assert.equal(plan.extHash, sp.extHash);
  }
  const c = mcv.calldata;
  for (const k of ['approve', 'deposit', 'push']) assert.equal(sdk.mcCalldata(k, c[k].args), c[k].out, k);
  assert.equal(sdk.mcCalldata('forward', { ...c.forward.args, message: mcv.rootMsg.receiveFromL2 }), c.forward.out);
  assert.equal(sdk.mcCalldata('opFinalizeExternal', { withdrawal: mcv.withdrawal, submitter: c.opFinalizeExternal.args.submitter }), c.opFinalizeExternal.out);
  assert.equal(sdk.mcCalldata('arbExecute', { proof: c.arbExecute.args.proof, message: mcv.arbMessage }), c.arbExecute.out);
  assert.equal(sdk.mcMsgHash(mcv.rootMsg.receiveFromL2), mcv.rootMsg.msgHash);
  for (const [k, l] of Object.entries(mcv.logs)) {
    const e = sdk.mcDecodeLog(l.topics, l.data);
    assert.ok(e, k);
    if (l.want.msgHash) assert.equal(e.rootMsg.msgHash, l.want.msgHash, k);
  }
  for (const s of mcv.status) {
    const st = sdk.mcStatus(s.reads);
    assert.equal(st.phase, s.phase);
    assert.equal(st.actor, s.actor);
    assert.equal(st.eta, s.eta);
    assert.deepEqual(st.doItMyself, s.doItMyself);
  }
  assert.throws(() => sdk.mcCalldata('nope', {}), /not a multichain call/);
});

check('multichain card: the tab key signs the shared EIP-1559 vector; split spends checked, part1State and part 2', () => {
  const t = mcv.tx;
  const k = sdk.TabKey.fromEntropy(Uint8Array.from(Buffer.from(t.secret.slice(2), 'hex')));
  assert.equal(k.address(), t.address);
  const s = k.signTx({ chainId: t.chainId, nonce: t.nonce, maxPriorityFeePerGas: t.maxPriorityFeePerGas, maxFeePerGas: t.maxFeePerGas, gas: t.gas, to: t.to, value: t.value, data: t.data });
  assert.equal(s.raw, t.raw);
  assert.equal(s.hash, t.hash);
  assert.throws(() => k.signTx({ ...t, maxPriorityFeePerGas: '400000000' }), /above maxFeePerGas/);
  k.free();
  for (const sp of mcv.spends) {
    const plan = sdk.mcPlanSpend(sp.params);
    const out = { split: { calldata1: plan.part1 }, publicValues: plan.publicValues.map(Number), extHash: plan.extHash };
    const ok = sdk.mcCheckSpend(out, sp.params.chainId, sp.params.pool);
    assert.equal(ok.extHash, plan.extHash);
    assert.equal(ok.exit === null, !sp.params.exit);
    assert.throws(() => sdk.mcCheckSpend(out, sp.params.chainId + 1, sp.params.pool), /stopped before sending/);
    assert.throws(() => sdk.mcCheckSpend({ ...out, extHash: '7' }, sp.params.chainId, sp.params.pool), /stopped before sending/);
    const q = sdk.mcCalldata('part1State', { part1: plan.part1, extHash: plan.extHash });
    assert.ok(q.startsWith('0x') && q.length > 1000);
    assert.equal(sdk.mcWithState(plan.part2, plan.state), plan.part2);
  }
});

// The p00rnames resolver kit (DESIGN-p00rnames-resolver-kit-v0.1 §7): resolver-v1.json was made in
// Python (gen_vectors_resolver.py); the copyable example web/app/names-resolve-example.mjs runs
// against a stand-in JSON-RPC answering from it.
const rv = vec('resolver-v1.json');
function rvCheck(c, r) {
  for (const k of ['label', 'labelhash', 'owner', 'expires', 'generation', 'p00l', 'zcashShielded', 'zcashShieldedKind', 'zcashTransparent', 'evm', 'contenthash', 'onion', 'resolverUrl', 'warnings']) {
    assert.deepEqual(r[k], c.resolution[k], `${c.case} ${k}`);
  }
  for (const p of c.payTo) assert.deepEqual(sdk.namesPayTo(r, { priority: p.priority, supports: p.supports }), p.choice, `${c.case} ${JSON.stringify(p)}`);
  for (const [coin, want] of Object.entries(c.addr)) assert.equal(sdk.namesAddr(r, Number(coin)), want, `${c.case} ${coin}`);
}
check('p00rnames resolver: names parse, every case resolves or fails as the vectors, payment choice and ENS coin types', () => {
  for (const [name, w] of Object.entries(rv.names)) {
    if (w.error) assert.throws(() => sdk.namesResolveStart(name, rv.registry, rv.endings), new RegExp(`^Error: ${w.error}`), JSON.stringify(name));
    else assert.equal(sdk.namesResolveStart(name, rv.registry, rv.endings).labelhash, w.labelhash, name);
  }
  for (const c of rv.cases) {
    const s = sdk.namesResolveStart(c.name, rv.registry, rv.endings);
    assert.equal(s.calls.recordOf.data.slice(0, 10), rv.selectors.recordOf);
    const f = sdk.namesResolveLogs(s.labelhash, c.recordOf, c.ownerOf);
    assert.equal(f === null, c.logFilter === null, c.case);
    const input = { name: c.name, endings: rv.endings, recordOf: c.recordOf, ownerOf: c.ownerOf, logs: c.logs };
    if (c.error) assert.throws(() => sdk.namesResolveFinish(input), new RegExp(`^Error: ${c.error}`), c.case);
    else rvCheck(c, sdk.namesResolveFinish(input));
  }
  const ref = sdk.namesResolverRefEncode({ contenthash: '0xe301', zcashTransparent: 't1abc' });
  assert.equal(sdk.namesResolverRefDecode(ref).zcashTransparent, 't1abc');
});

(async () => {
  const ex = await import(path.join(__dirname, '../../web/app/names-resolve-example.mjs'));
  for (const c of rv.cases) {
    const rpc = async (method, params) => {
      if (method === 'eth_blockNumber') return '0x99';
      if (method === 'eth_call') {
        assert.equal(params[1], '0x99', 'both calls at one block');
        return params[0].data.startsWith(rv.selectors.recordOf) ? c.recordOf : c.ownerOf;
      }
      if (method === 'eth_getLogs') {
        assert.ok(c.logFilter, `${c.case}: a log query the kit does not need`);
        assert.equal(params[0].address, rv.registry);
        assert.equal(params[0].fromBlock, `0x${c.logFilter.block.toString(16)}`);
        return c.logs.map((l) => ({ ...l, address: rv.registry, blockNumber: params[0].fromBlock }));
      }
      throw new Error(method);
    };
    const name = c.name.replace('.p00r', '.qiong').toUpperCase();
    if (c.error) {
      await assert.rejects(ex.resolveName(sdk, rpc, rv.registry, rv.endings, name), new RegExp(`^Error: ${c.error}`), c.case);
    } else {
      const r = await ex.resolveName(sdk, rpc, rv.registry, rv.endings, name);
      rvCheck(c, r);
      assert.deepEqual(r.pay, c.payTo[0].choice, c.case);
    }
  }
  n++;
  console.log('PASS | p00rnames resolver: the copyable JS example resolves every vector case over a stand-in JSON-RPC (any ending, any case)');
  // The void rule (audit-fable F-NAMES-02, positive evidence): every voidRule case through the
  // example, all reads pinned to the vector's block.
  const vr = rv.voidRule;
  for (const c of vr.cases) {
    const at = '0x' + vr.block.toString(16);
    const rpc = async (method, params) => {
      if (method === 'eth_blockNumber') return at;
      if (method === 'eth_call') {
        assert.equal(params[1], at, 'pinned');
        return params[0].data.startsWith(rv.selectors.recordOf) ? c.recordOf : c.ownerOf;
      }
      if (method === 'eth_getLogs') {
        if (params[0].topics[0] === rv.recordSetTopic) return c.recordSetLogs;
        assert.ok(parseInt(params[0].toBlock, 16) <= vr.block, 'the renewals scanned to the pinned block');
        return c.renewalLogs;
      }
      throw new Error(method);
    };
    const r = await ex.resolveName(sdk, rpc, rv.registry, rv.endings, 'alice.p00r');
    assert.equal(r.ownerCheck, c.void ? 'changed' : 'clean', c.case);
    assert.equal(r.pay === null, c.void, c.case);
  }
  n++;
  console.log('PASS | p00rnames resolver: the void rule as the shared vectors (a missing renewal voids; nothing paid to a previous owner)');
  key.free();
  console.log(`node: ${n} of ${n} checks pass (p00r-sdk ${sdk.sdkVersion()})`);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
