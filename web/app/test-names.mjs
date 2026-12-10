// The names screens (web/app/names.js) against the shared p00rnames vectors and a stand-in chain
// and executor, in Node. Stage: local testing; no network.
//
//   node web/app/test-names.mjs <sdk node pkg>     (crates/p00r-sdk-wasm/build.sh OUT/node)
//
// 1. The bodies the tab sends are names-v1.json's (made in Python from the registry's source; the
//    CLI's claim body is checked against the same file in crates/p00r-cli/src/name.rs), field for
//    field and signature for signature, for claim, sunrise, update, renew, transfer and release.
// 2. The registry's selectors are the CLI's; labels, records and Claimed logs read as the CLI does.
// 3. The screen's flows on a stand-in registry: a claim offers to publish the p00l key first and
//    sends nothing until asked; the claim then carries the record's next nonce and the invite code;
//    the executor's refusals (invite_used, key_not_published, nonce_gap, wrong_generation) are said
//    in words; renew names the record's generation; release asks twice; the sunrise checks the
//    holder's signature before sending it; "send to NAME" pays the record's p00l address hash.
// 4. Update and transfer from a row of "mine": one field changed and the record's others kept (read
//    back from the RecordSet event, checked against extHash), public fields and transfers asked
//    twice, a transfer refused to the same words' other keys; resolverRef v1 and the look-alike
//    skeleton (names-skeleton-v1.json) as the SDK and the CLI read them.
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import * as names from './names.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const pkg = process.argv[2];
if (!pkg) throw new Error('usage: node web/app/test-names.mjs <sdk node pkg dir>');
const sdk = createRequire(import.meta.url)(path.resolve(pkg, 'p00r_sdk_wasm.js'));
const V = JSON.parse(readFileSync(path.join(HERE, '../../crates/p00r-sdk/tests/vectors/names-v1.json'), 'utf8'));
const net = { chainId: V.chainId, registry: V.registry };
const keyOf = (hex) => sdk.TabKey.fromEntropy(Uint8Array.from(Buffer.from(hex.slice(2), 'hex')));
const item = (c) => V.items.find((i) => i.case === c);

let n = 0;
async function check(name, f) {
  await f();
  n++;
  console.log(`PASS | ${name}`);
}

await check('bodies: claim, claim with a Zcash address, sunrise, update, renew, transfer, release are the vectors\'', () => {
  const k = keyOf(V.ownerSecret);
  for (const c of ['claim', 'claim-zcash']) {
    const m = item(c).body.message;
    const got = names.claimItem(sdk, k, net, { label: m.label, p00lAddrHash: m.p00lAddrHash, zcashShielded: m.zcashShielded, nonce: Number(m.nonce), deadline: Number(m.deadline), code: V.code });
    assert.deepEqual(got, item(c).body, c);
  }
  const s = item('sunrise').body;
  const got = names.claimItem(sdk, k, net, { label: 'demo', p00lAddrHash: s.message.p00lAddrHash, nonce: 1, deadline: Number(s.message.deadline), code: V.code }, { deadline: Number(s.ensDeadline), sig: s.ensSig });
  assert.deepEqual(got, s, 'sunrise');
  for (const op of ['update', 'renew', 'transfer', 'release']) {
    const m = item(op).body.message;
    const f = { ...m, generation: Number(m.generation), nonce: Number(m.nonce), deadline: Number(m.deadline) };
    assert.deepEqual(names.ownerItem(sdk, k, net, op, f), item(op).body, op);
  }
  assert.throws(() => names.ownerItem(sdk, k, net, 'burn', {}), /not a name intent/);
  const r = names.sunriseRequest(sdk, net, { label: 'demo', owner: V.owner, nonce: 1, deadline: Number(s.ensDeadline) });
  assert.equal(r.digest, item('sunrise-ens').digest);
  assert.deepEqual(JSON.parse(r.typedData), item('sunrise-ens').typedData);
  k.free();
});

await check('reads: the selectors are the CLI\'s; labels, records and Claimed logs', () => {
  const S = names.selectors(sdk);
  // crates/p00r-cli/src/name.rs and keyreg.rs
  assert.equal(S.recordOf, '0xd1c60a3a');
  assert.equal(S.ownerOf, '0x7dd56411');
  assert.equal(S.keyRegistry, '0x086b5198');
  assert.equal(S.publishedAt, '0xf7473ff4');
  const E = ['p00r', 'poor', 'pobre', 'pauvre'];
  assert.equal(names.labelOf('Alice.P00R', E, sdk).label, 'alice');
  assert.equal(names.labelOf(' alice ', E, sdk).lh, V.labels.ok.alice);
  assert.throws(() => names.labelOf('alice.eth', E, sdk), /unknown ending/);
  assert.throws(() => names.labelOf('ñandú', E, sdk), /ASCII/);
  assert.throws(() => names.labelOf('ab--c', E, sdk), /filter/);
  assert.throws(() => names.labelOf('', E, sdk), /no name/);
  assert.equal(names.nameIn('Alice.pobre', E), 'alice');
  assert.equal(names.nameIn('alice.eth', E), null);
  assert.equal(names.nameIn('p00rpool1abc', E), null);
  assert.equal(names.nameIn('0x1111111111111111111111111111111111111111', E), null);
  const w = (x) => BigInt(x).toString(16).padStart(64, '0');
  const rec = '0x' + w('0xaa') + w(1900000000) + w(3) + '77'.repeat(32) + w(0) + w(1234) + w(2) + '00'.repeat(32);
  assert.deepEqual(names.decodeRecord(rec), { owner: '0x' + '0'.repeat(38) + 'aa', expires: 1900000000, nonce: 3, p00lAddrHash: '0x' + '77'.repeat(32), evmOptIn: '0x' + '0'.repeat(40), updatedBlock: 1234, generation: 2, extHash: '0x' + '0'.repeat(64) });
  assert.throws(() => names.decodeRecord('0x00'), /8 fields/);
  const label = Buffer.from('alice').toString('hex').padEnd(64, '0');
  assert.equal(names.claimedLabel('0x' + w(96) + w(1900000000) + w(0) + w(5) + label), 'alice');
});

await check('labels: names-labels-v1.json reads here as in the SDK, the CLI and the gate (case, endings, spaces, look-alikes, Unicode, length)', () => {
  const L = JSON.parse(readFileSync(path.join(HERE, '../../crates/p00r-sdk/tests/vectors/names-labels-v1.json'), 'utf8'));
  const kind = (e) => (/unknown ending/.test(e.message) ? 'unknown_ending' : /Unicode normalizer/.test(e.message) ? 'needs_normalizer' : /filter|no name/.test(e.message) ? 'bad' : `other: ${e.message}`);
  for (const c of L.cases) {
    const tag = JSON.stringify(c.in);
    if (c.refused) {
      let got = 'accepted';
      try {
        names.labelOf(c.in, L.endings, sdk);
      } catch (e) {
        got = kind(e);
      }
      assert.equal(got, c.refused, tag);
      continue;
    }
    const { label, lh } = names.labelOf(c.in, L.endings, sdk);
    assert.equal(label, c.label, tag);
    assert.equal(lh, sdk.keccak256('0x' + Buffer.from(c.label).toString('hex')), tag);
    assert.equal(names.nameIn(c.in, L.endings), c.ending ? c.label : null, `${tag}: paid by name only with a listed ending`);
    assert.equal(names.claimable(label) === '', c.claimable, `${tag}: ${names.claimable(label)}`);
  }
  // b0b and bob, al1ce and alice: two names each, never one (the look-alikes are said in the report).
  assert.notEqual(names.labelOf('b0b', L.endings, sdk).lh, names.labelOf('bob', L.endings, sdk).lh);
});

await check('send to: a name with an ending the registry does not list is said as such, with the o/0 typo named', () => {
  const E = ['p00r', 'poor', 'pobre', 'pauvre'];
  assert.match(names.endingHint('alice.eth', E), /^alice\.eth: \.eth is not an ending of this registry \(\.p00r, \.poor, \.pobre, \.pauvre\): not sent$/);
  assert.match(names.endingHint('Alice.P0OR', E), /did you mean alice\.p00r\?/);
  assert.match(names.endingHint('bob.po0r', E), /did you mean bob\.p00r\?/);
  for (const t of ['alice.p00r', 'alice.POOR', 'p00rpool1qqqq', '0x1111111111111111111111111111111111111111', 'https://x.onion/app/#pay=abc', 'alice', '']) assert.equal(names.endingHint(t, E), '', t);
  const pools = readFileSync(path.join(HERE, 'pools.js'), 'utf8');
  assert.match(pools, /const hint = NAMES && endingHint\(t, NAMES\.endings\);\s+if \(hint\) throw new Error\(hint\);\s+const \{ parsed: a \} = await ask\(\{ cmd: 'parseAddress'/, 'said before the address parser');
});

await check('refusals: the executor\'s codes in words', () => {
  for (const code of ['invite_used', 'key_not_published', 'nonce_gap', 'wrong_generation']) {
    const r = names.refusalOf(new Error(`the executor refused the name: ${code}`));
    assert.equal(r.code, code);
    assert.ok(r.words.length > 20);
  }
  assert.equal(names.refusalOf(new Error('the executor refused it: wrong_generation')).code, 'wrong_generation');
  assert.equal(names.refusalOf(new Error('network down')), null);
  for (const w of Object.values(names.NAME_REFUSED)) assert.ok(!/\bmix(er|ing)\b|privacy pools?|\btokens?\b|governance|\$p00r/i.test(w), w);
});

await check('look-alikes: names-skeleton-v1.json reads here as in the SDK, the CLI and the gate; the payer\'s note', () => {
  const K = JSON.parse(readFileSync(path.join(HERE, '../../crates/p00r-sdk/tests/vectors/names-skeleton-v1.json'), 'utf8'));
  assert.deepEqual(Object.fromEntries(Object.entries(names.SKELETON_CHARS).map(([k, v]) => [String(k), v])), K.chars);
  for (const c of K.cases) {
    assert.equal(names.skeletonOf(c.in), c.skeleton, JSON.stringify(c.in));
    assert.equal(names.digitsNextToLetters(c.in), c.digits, JSON.stringify(c.in));
    assert.equal(names.lookalikeNote(c.in, 'x') !== '', c.digits);
  }
  assert.equal(names.lookalikeNote('al1ce', 'al1ce.p00r'), `al1ce.p00r ${names.LOOKALIKE_NOTE}`);
  // The CLI's words (crates/p00r-cli/src/name.rs LOOKALIKE_NOTE and REFUSED) are the same.
  const cli = readFileSync(path.join(HERE, '../../crates/p00r-cli/src/name.rs'), 'utf8');
  assert.ok(cli.includes(`pub const LOOKALIKE_NOTE: &str = "${names.LOOKALIKE_NOTE}";`));
  assert.ok(cli.includes(`("label_lookalike", "${names.NAME_REFUSED.label_lookalike}")`));
});

await check('records: resolverRef v1, extHash and RecordSet as the SDK and the registry read them', () => {
  for (const e of V.extHashes) assert.equal(names.extHashOf(sdk, e.zcashShielded, e.resolverRef), e.extHash, JSON.stringify(e));
  const ref = { resolverUrl: 'https://resolver.example/names', zcashTransparent: 'tmHQEn1dK5ntLBP5fbizGMMhsx8wQynqqau' };
  const hex = names.refEncode(ref);
  assert.equal(hex, '0x01011e' + Buffer.from(ref.resolverUrl).toString('hex') + '0523' + Buffer.from(ref.zcashTransparent).toString('hex'));
  assert.deepEqual(names.refDecode(hex), ref);
  assert.equal(names.refEncode({}), '0x');
  assert.deepEqual(names.refDecode('0x'), {});
  assert.deepEqual(names.refDecode('0x' + Buffer.from('https://legacy.example').toString('hex')), { resolverUrl: 'https://legacy.example' });
  assert.throws(() => names.refDecode('0x01050161010161'), /out of order/);
  // The SDK's own encoder, where this package has it (crates/p00r-sdk-wasm namesResolverRefEncode).
  if (sdk.namesResolverRefEncode) assert.equal(names.refEncode(ref), sdk.namesResolverRefEncode(ref));
  // The CLI's RecordSet topic.
  assert.equal(names.selectors(sdk).RecordSet, '0x472e51c8a571057bcb2ad0a73cdcb45a40678fddf34a87ce65ade8da6dd3d6a0');
  const W2 = (x) => BigInt(x).toString(16).padStart(64, '0');
  const z = Buffer.from('utest1example').toString('hex');
  const data = '0x' + W2(2) + '77'.repeat(32) + W2(0) + W2(160) + W2(224) + W2(13) + z.padEnd(64, '0') + W2(0);
  assert.deepEqual(names.recordSetBytes(data), { zcashShielded: '0x' + z, resolverRef: '0x' });
});

await check('update and transfer: one field at a time, the public ones said first, the CLI\'s rules and words', () => {
  const mine = '0x' + '5a'.repeat(32);
  const cur = { p00lAddrHash: '0x' + '77'.repeat(32), zcashShielded: '0x', resolverRef: '0x', evmOptIn: '0x' + '0'.repeat(40) };
  let r = names.setField(cur, 'p00l', 'mine', mine);
  assert.deepEqual([r.f.p00lAddrHash, r.warn], [mine, '']);
  r = names.setField(cur, 'p00l', 'none', mine);
  assert.match(r.warn, /no p00l address/);
  assert.throws(() => names.setField(cur, 'p00l', cur.p00lAddrHash, mine), /nothing to change/);
  assert.match(names.setField(cur, 'p00l', '0x' + '11'.repeat(32), mine).warn, /is not your p00l address/);
  const ua = 'utest1qqqqzwcx4kqkm0f9rd6xpnw0g0chhjqfpsnf5yd3pjtvyq7mu9rqahzs8y7lz';
  r = names.setField(cur, 'zcash', ua, null);
  assert.deepEqual([r.f.zcashShielded, r.warn], ['0x' + Buffer.from(ua).toString('hex'), '']);
  assert.throws(() => names.setField(cur, 'zcash', 'tmHQEn1dK5ntLBP5fbizGMMhsx8wQynqqau', null), /zcash-transparent/);
  assert.throws(() => names.setField(cur, 'zcash', 'hello', null), /not a shielded Zcash address/);
  r = names.setField(cur, 'evm', '0x9999999999999999999999999999999999999999', null);
  assert.match(r.warn, /PUBLIC/);
  assert.throws(() => names.setField(cur, 'evm', '0x' + '0'.repeat(40), null), /say none/);
  r = names.setField(cur, 'resolver', 'https://resolver.example/names', null);
  r = names.setField(r.f, 'zcash-transparent', 'tmHQEn1dK5ntLBP5fbizGMMhsx8wQynqqau', null);
  assert.match(r.warn, /PUBLIC/);
  assert.deepEqual(names.refDecode(r.f.resolverRef), { resolverUrl: 'https://resolver.example/names', zcashTransparent: 'tmHQEn1dK5ntLBP5fbizGMMhsx8wQynqqau' });
  r = names.setField(r.f, 'resolver', 'none', null);
  assert.deepEqual(names.refDecode(r.f.resolverRef), { zcashTransparent: 'tmHQEn1dK5ntLBP5fbizGMMhsx8wQynqqau' });
  r = names.setField(r.f, 'zcash-transparent', '', null);
  assert.equal(r.f.resolverRef, '0x', 'no entries: no bytes');
  assert.throws(() => names.setField(cur, 'resolver', 'http://example.com', null));
  assert.ok(names.setField(cur, 'resolver', 'http://abcdef.onion/r', null));
  assert.throws(() => names.setField(cur, 'colour', 'red', null), /p00l, zcash/);
  const me = '0x' + '02'.repeat(20);
  const own = [[0, '0x' + '00'.repeat(20)], [1, '0x' + '01'.repeat(20)]];
  assert.match(names.newOwnerWhy('0x' + '0'.repeat(40), me, own), /zero address/);
  assert.match(names.newOwnerWhy(me, me, own), /already/);
  assert.match(names.newOwnerWhy('0x' + '01'.repeat(20), me, own), /index 1/);
  assert.match(names.newOwnerWhy('bob', me, own), /0x address/);
  assert.equal(names.newOwnerWhy('0x' + '09'.repeat(20), me, own), '');
});

// ---- a stand-in registry, key registry, ENS source and executor
const W = (x) => BigInt(x).toString(16).padStart(64, '0');
const A = (a) => a.toLowerCase().slice(2).padStart(64, '0');
const REG = V.registry.toLowerCase();
const KR = '0x1dd49b70773e4e2cfb338832b0e659cc59880ba8';
const ENS = '0x00000000000000000000000000000000000e05e0';
const SEL = names.selectors(sdk);
const words = sdk.seedWords(new Uint8Array(32));
const ownerKey = sdk.TabKey.fromSeedWordsAt(words, names.OWNER_INDEX);
const OWNER = sdk.checksumAddress(ownerKey.address());
const ens = keyOf(V.ensSecret);
const MY_HASH = '0x' + '5a'.repeat(32);
const chain = { t: 1_800_000_000, recs: new Map(), published: new Map(), ensOwners: new Map([[sdk.namesLabelhash('demo'), V.ensHolder]]), sunrise: true, reserved: new Set() };
const recOf = (lh) => chain.recs.get(lh) || { owner: '0x' + '0'.repeat(40), expires: 0, nonce: 0, hash: '0x' + '0'.repeat(64), gen: 0, evm: '0x' + '0'.repeat(40), z: '0x', r: '0x', block: 1 };
async function ethCall(to, data) {
  const sel = data.slice(0, 10);
  const arg = '0x' + data.slice(10, 74);
  to = to.toLowerCase();
  if (to === REG) {
    const r = recOf(arg);
    if (sel === SEL.recordOf) return '0x' + A(r.owner) + W(r.expires) + W(r.nonce) + r.hash.slice(2) + A(r.evm || '0x0') + W(r.block || 1) + W(r.gen) + names.extHashOf(sdk, r.z || '0x', r.r || '0x').slice(2);
    if (sel === SEL.ownerOf) return '0x' + (chain.t <= r.expires ? A(r.owner) : W(0));
    if (sel === SEL.available) return '0x' + W(BigInt(r.owner) === 0n || chain.t > r.expires + 30 * 86400 ? 1 : 0);
    if (sel === SEL.reserved) return '0x' + W(chain.reserved.has(arg) ? 1 : 0);
    if (sel === SEL.inSunrise) return '0x' + W(chain.sunrise ? 1 : 0);
    if (sel === SEL.ensSource) return '0x' + A(ENS);
    if (sel === SEL.keyRegistry) return '0x' + A(KR);
  }
  if (to === KR && sel === SEL.publishedAt) return '0x' + W(chain.published.get(arg) || 0);
  if (to === ENS && sel === SEL.ownerOfLabel) return '0x' + A(chain.ensOwners.get(arg) || '0x0');
  throw new Error(`stand-in chain: no ${sel} at ${to}`);
}
const sent = [];
let refuse = null;
async function viaExecutor(it, out) {
  sent.push(it);
  if (refuse) throw new Error(`the executor refused the ${it.kind}: ${refuse}`);
  // The registry's own rules, as the executor checks them first.
  const lh = sdk.namesLabelhash(it.message.label);
  const r = recOf(lh);
  // A transfer that clears (2026-12-09): the clear at the next nonce, the transfer at the one after.
  assert.equal(Number(it.message.nonce), r.nonce + (it.clearSig ? 2 : 1), 'N-01: the next nonce');
  if (it.clearSig) {
    assert.equal(it.op, 'transfer', 'only a transfer clears');
    const clear = { label: it.message.label, p00lAddrHash: '0x' + '0'.repeat(64), zcashShielded: '0x', resolverRef: '0x', evmOptIn: sdk.checksumAddress('0x' + '0'.repeat(40)), generation: it.message.generation, nonce: String(r.nonce + 1), deadline: it.message.deadline };
    assert.equal(sdk.recover(sdk.typedDataDigest('Update', { domain: { chainId: net.chainId, verifyingContract: V.registry }, message: clear }), it.clearSig).toLowerCase(), r.owner.toLowerCase(), 'the clear signed by the name key');
  }
  const signer = sdk.recover(sdk.typedDataDigest({ claim: 'Claim', sunrise: 'Claim', renew: 'Renew', release: 'Release', update: 'Update', transfer: 'Transfer' }[it.op], { domain: { chainId: net.chainId, verifyingContract: V.registry }, message: it.message }), it.sig);
  assert.equal(signer.toLowerCase(), (r.owner !== '0x' + '0'.repeat(40) && it.op !== 'claim' && it.op !== 'sunrise' ? r.owner : OWNER).toLowerCase(), 'signed by the name key (index 2)');
  if (it.op === 'claim' || it.op === 'sunrise') {
    assert.ok(it.code, 'a claim carries the invite code');
    chain.recs.set(lh, { owner: OWNER.toLowerCase(), expires: chain.t + 365 * 86400, nonce: r.nonce + 1, set: r.nonce + 1, hash: it.message.p00lAddrHash, gen: r.gen + 1, moves: r.moves });
  } else {
    assert.equal(Number(it.message.generation), r.gen, 'N-04: the record\'s generation');
    // A renewal emits Renewed at its nonce: the evidence the void rule needs (audit-fable F-NAMES-02).
    if (it.op === 'renew') chain.recs.set(lh, { ...r, nonce: r.nonce + 1, expires: r.expires + 365 * 86400, renewed: [...(r.renewed || []), r.nonce + 1] });
    if (it.op === 'release') chain.recs.set(lh, { ...r, nonce: r.nonce + 1, owner: '0x' + '0'.repeat(40), expires: 0 });
    if (it.op === 'update') chain.recs.set(lh, { ...r, nonce: r.nonce + 1, set: r.nonce + 1, hash: it.message.p00lAddrHash, evm: it.message.evmOptIn.toLowerCase(), z: it.message.zcashShielded, r: it.message.resolverRef, block: (r.block || 1) + 1 });
    // The live registry keeps the records on a transfer: the clear, when sent, empties them first.
    const moved = it.op === 'transfer' && { ...r, moves: [...(r.moves || []), Number(it.message.nonce)], nonce: Number(it.message.nonce), owner: it.message.newOwner.toLowerCase() };
    if (it.op === 'transfer') chain.recs.set(lh, it.clearSig ? { ...moved, set: r.nonce + 1, hash: '0x' + '0'.repeat(64), evm: '0x' + '0'.repeat(40), z: '0x', r: '0x', block: (r.block || 1) + 1 } : moved);
  }
  out(`${it.kind}: mined`);
  return { transactionHash: '0x' + 'ab'.repeat(32) };
}
let registered = 0;
const pools = {
  async ask(m) {
    assert.equal(m.cmd, 'myShort');
    return { fields: { addrHash: MY_HASH } };
  },
  async registerKey(out) {
    registered++;
    chain.published.set(MY_HASH, 68957492);
    out('registered');
  },
};
// A page of plain objects: value, textContent, hidden; one table body.
const tbody = { rows: [], replaceChildren(...r) { this.rows = r; } };
const els = new Map();
const $ = (id) => {
  if (!els.has(id)) els.set(id, { id, value: '', textContent: '', hidden: id === 'b-npub' || id === 's-typed-box', querySelector: () => tbody });
  return els.get(id);
};
const el = (tag, text, attrs = {}) => ({ tag, textContent: text, attrs, kids: [], append(...k) { this.kids.push(...k); } });
const cfg = { chainId: V.chainId, stage: 'private testnet', keyRegistry: KR, names: { registry: V.registry, endings: ['p00r', 'poor'] } };
// eth_getLogs of one block: the RecordSet that reveals a record's Zcash address and resolver reference.
// The label's Renewed (and Transferred) logs: every one in the first range asked (the head is block
// HEAD, the chain's record blocks are all below it); ranges counted, at most 5000 blocks each.
const HEAD = 12000;
const ranges = [];
async function getLogs(f) {
  const r = recOf(f.topics[1]);
  const W2 = (x) => BigInt(x).toString(16).padStart(64, '0');
  if (f.topics[0] === SEL.Transferred || f.topics[0] === SEL.Renewed) {
    ranges.push([Number(f.fromBlock), Number(f.toBlock)]);
    assert.ok(Number(f.toBlock) - Number(f.fromBlock) < 5000 && Number(f.toBlock) <= HEAD, 'chunked, to the head');
    if (Number(f.fromBlock) !== (r.block || 1)) return [];
    if (f.topics[0] === SEL.Renewed) return (r.renewed || []).map((n) => ({ topics: [SEL.Renewed, f.topics[1]], data: '0x' + W2(r.expires) + W2(n) }));
    return (r.moves || []).map((n) => ({ topics: [SEL.Transferred, f.topics[1], '0x' + A(r.owner)], data: '0x' + W2(n) }));
  }
  assert.equal(f.fromBlock, f.toBlock, 'one block');
  const bytes = (h) => W2((h.length - 2) / 2) + h.slice(2).padEnd(Math.ceil((h.length - 2) / 64) * 64, '0');
  if (Number(f.fromBlock) !== (r.block || 1)) return [];
  const z = r.z || '0x';
  return [{ topics: [SEL.RecordSet, f.topics[1]], blockNumber: f.fromBlock, data: '0x' + W2(r.set ?? r.nonce) + r.hash.slice(2) + A(r.evm || '0x0') + W2(160) + W2(160 + 32 + Math.ceil((z.length - 2) / 64) * 32) + bytes(z) + bytes(r.r || '0x') }];
}
const head = async () => HEAD;
const view = names.namesView({ cfg, sdk, S: { words: words.split(' ') }, $, el, viaExecutor, poolsOpen: async () => pools, ethCall, now: async () => chain.t, getLogsChunked: null, getLogs, head, codeIn: (t) => t.trim() || null });
const said = () => $('names-out').textContent;
const out = (l) => { $('names-out').textContent += `${l}\n`; };

await check('claim: an unpublished p00l key is offered for publication first, and nothing is signed or sent until asked', async () => {
  assert.match($('names-net').textContent, /private testnet/);
  $('i-nlabel').value = 'alice.p00r';
  $('i-ncode').value = V.code;
  assert.equal(await view.buttons.bClaim(), null);
  assert.equal(sent.length, 0);
  assert.equal($('b-npub').hidden, false);
  assert.match(said(), /not published in the key registry/);
  const after = await view.buttons.bPublishClaim();
  assert.equal(registered, 1);
  assert.equal(sent.length, 1);
  assert.deepEqual(Object.keys(sent[0]), ['v', 'kind', 'op', 'message', 'sig', 'code']);
  assert.equal(sent[0].message.nonce, '1');
  assert.equal(sent[0].message.p00lAddrHash, MY_HASH);
  assert.equal(after.rec.generation, 1);
  assert.match(said(), /claimed alice\.p00r/);
  assert.equal($('b-npub').hidden, true);
});

await check('claim: taken, sunrise-held and refused claims say why; the executor\'s code is in the words', async () => {
  await assert.rejects(view.buttons.bClaim(), /taken/);
  $('i-nlabel').value = 'demo';
  await assert.rejects(view.buttons.bClaim(), /held during the sunrise for the holder of demo\.eth/);
  $('i-nlabel').value = 'second';
  for (const code of ['invite_used', 'key_not_published', 'nonce_gap']) {
    refuse = code;
    await assert.rejects(view.buttons.bClaim(), (e) => e.message.includes(`(${code})`) && e.message.includes(names.NAME_REFUSED[code]));
  }
  refuse = null;
});

await check('claim: a label the gate would not vouch is refused here, before any read, signature or send', async () => {
  const n0 = sent.length;
  for (const [t, re] of [['ab', /3 to 63 characters/], ['a_b', /only the letters a to z/], ['-alice', /neither starts nor ends with a hyphen/]]) {
    $('i-nlabel').value = t;
    await assert.rejects(view.buttons.bClaim(), re, t);
  }
  assert.equal(sent.length, n0);
  $('i-nlabel').value = 'second';
});

await check('claim: the claimed name is in "your names" at once, without "read my names"', async () => {
  tbody.rows = [];
  assert.ok(chain.published.get(MY_HASH), 'published by the first claim');
  $('i-nlabel').value = 'tablecheck';
  await view.buttons.bClaim();
  assert.ok(tbody.rows.length >= 1, 'a row for the new name');
  assert.equal($('names-mine').hidden, false);
  assert.ok(tbody.rows.some((r) => r.kids && r.kids[0].textContent === 'tablecheck.p00r'), JSON.stringify(tbody.rows.map((r) => r.kids && r.kids[0].textContent)));
  await view.ownerOp('release', 'tablecheck', out);
  await view.ownerOp('release', 'tablecheck', out);
  assert.ok(!tbody.rows.some((r) => r.kids && r.kids[0].textContent === 'tablecheck.p00r'), 'a released name leaves the table at once');
});

await check('over Tor: a lookup reads the registry in 3 waves of reads at once, not 7 reads one after another', async () => {
  // Each read takes 40 ms here; sequential reads would take n x 40 ms.
  const slow = async (to, data) => { await new Promise((r) => setTimeout(r, 40)); return ethCall(to, data); };
  let live = 0;
  let peak = 0;
  const counted = async (to, data) => { live++; peak = Math.max(peak, live); try { return await slow(to, data); } finally { live--; } };
  const v3 = names.namesView({ cfg, sdk, S: { words: words.split(' ') }, $, el, viaExecutor, poolsOpen: async () => pools, ethCall: counted, now: async () => chain.t, getLogsChunked: null, codeIn: (t) => t.trim() || null });
  const t0 = Date.now();
  await v3.lookUp('nobody-here.p00r', out);
  const ms = Date.now() - t0;
  assert.ok(peak >= 3, `reads in flight at once: ${peak}`);
  // recordOf + ownerOf, then available + reserved + inSunrise + ensSource, then ownerOfLabel.
  assert.ok(ms < 4 * 40 + 40, `lookup took ${ms} ms (7 reads one after another: 280 ms)`);
  console.log(`      lookup of an unclaimed name, 40 ms a read: ${ms} ms, at most ${peak} reads at once`);
});

await check('show and renew: the record\'s generation and next nonce; release asks twice', async () => {
  await view.buttons.bMine();
  assert.equal(tbody.rows.length, 1);
  assert.match(said(), /no names\.fromBlock/);
  const before = recOf(sdk.namesLabelhash('alice'));
  const r = await view.ownerOp('renew', 'alice', out);
  assert.equal(r.rec.expires, before.expires + 365 * 86400);
  assert.equal(sent.at(-1).message.generation, '1');
  assert.equal(sent.at(-1).message.nonce, '2');
  refuse = 'wrong_generation';
  await assert.rejects(view.ownerOp('renew', 'alice', out), /earlier claim of this label.*\(wrong_generation\)/);
  refuse = null;
  const n0 = sent.length;
  assert.equal(await view.ownerOp('release', 'alice', out), null);
  assert.equal(sent.length, n0, 'the first press only asks');
  const gone = await view.ownerOp('release', 'alice', out);
  assert.equal(gone.active, false);
  assert.equal(sent.at(-1).op, 'release');
});

await check('update from a row: the edit box, one field, the record\'s other fields kept, a public field asked twice', async () => {
  $('i-nlabel').value = 'upd';
  await view.buttons.bClaim();
  const lh = sdk.namesLabelhash('upd');
  const row = tbody.rows.find((x) => x.kids && x.kids[0].textContent === 'upd.p00r');
  const ops = row.kids.at(-1).kids.map((b) => b.attrs['data-op']);
  assert.deepEqual(ops, ['renew', 'update', 'transfer', 'release'], 'an active name\'s row');
  await view.buttons.bRow({ target: { closest: () => ({ dataset: { op: 'update', label: 'upd' } }) } });
  assert.equal($('names-edit').hidden, false);
  assert.equal($('ne-update').hidden, false);
  assert.match($('ne-now').textContent, /zcash none/);
  const n0 = sent.length;
  const ua = 'utest1qqqqzwcx4kqkm0f9rd6xpnw0g0chhjqfpsnf5yd3pjtvyq7mu9rqahzs8y7lz';
  $('i-nefield').value = 'zcash';
  $('i-nevalue').value = ua;
  assert.equal(await view.buttons.bEditSend(), null, 'the first press asks');
  assert.equal(sent.length, n0);
  assert.match(said(), /set upd\.p00r's zcash to utest1/);
  const after = await view.buttons.bEditSend();
  assert.equal(sent.length, n0 + 1);
  const it = sent.at(-1);
  assert.deepEqual([it.op, it.message.generation, it.message.nonce, it.message.p00lAddrHash, it.message.zcashShielded], ['update', '1', '2', MY_HASH, '0x' + Buffer.from(ua).toString('hex')]);
  assert.equal(after.rec.nonce, 2);
  assert.equal($('names-edit').hidden, true, 'closed after');
  // A second field keeps the first: the Zcash address read back from the RecordSet event.
  await view.editOpen('update', 'upd', out);
  assert.match($('ne-now').textContent, /zcash utest1qqqqzwcx…s8y7lz/);
  $('i-nefield').value = 'evm';
  $('i-nevalue').value = '0x9999999999999999999999999999999999999999';
  assert.equal(await view.buttons.bEditSend(), null);
  assert.match(said(), /PUBLIC/);
  await view.buttons.bEditSend();
  assert.equal(sent.at(-1).message.zcashShielded, '0x' + Buffer.from(ua).toString('hex'), 'the Zcash address kept');
  assert.equal(sent.at(-1).message.evmOptIn, '0x9999999999999999999999999999999999999999');
  assert.equal(recOf(lh).evm, '0x9999999999999999999999999999999999999999');
  // A refusal in words.
  await view.editOpen('update', 'upd', out);
  $('i-nefield').value = 'evm';
  $('i-nevalue').value = 'none';
  refuse = 'wrong_generation';
  await view.buttons.bEditSend();
  await assert.rejects(view.buttons.bEditSend(), /earlier claim of this label.*\(wrong_generation\)/);
  refuse = null;
  await view.buttons.bEditCancel();
  assert.equal($('names-edit').hidden, true);
});

await check('transfer from a row: refused to the same words\' keys, asked twice, the name leaves "mine"', async () => {
  await view.editOpen('transfer', 'upd', out);
  assert.equal($('ne-transfer').hidden, false);
  const n0 = sent.length;
  $('i-neto').value = OWNER;
  await assert.rejects(view.buttons.bEditSend(), /your own name key already/);
  const k1 = sdk.TabKey.fromSeedWordsAt(words, 1);
  $('i-neto').value = sdk.checksumAddress(k1.address());
  k1.free();
  await assert.rejects(view.buttons.bEditSend(), /index 1 of your words/);
  const BOB = '0x' + 'b0'.repeat(20);
  $('i-neto').value = BOB;
  assert.equal(await view.buttons.bEditSend(), null);
  assert.equal(sent.length, n0, 'nothing sent before the second press');
  assert.match(said(), /transfer upd\.p00r to 0x/);
  await view.buttons.bEditSend();
  assert.deepEqual([sent.at(-1).op, sent.at(-1).message.newOwner.toLowerCase()], ['transfer', BOB]);
  // 2026-12-09: the transfer carries the clear (checked by the stand-in executor), two nonces on.
  assert.ok(sent.at(-1).clearSig, 'the clear rides with the transfer');
  const moved = recOf(sdk.namesLabelhash('upd'));
  assert.equal(moved.owner, BOB);
  assert.deepEqual([moved.hash, moved.z, moved.r, moved.evm], ['0x' + '0'.repeat(64), '0x', '0x', '0x' + '0'.repeat(40)], 'the records cleared');
  assert.match(said(), /Clear the payment records of upd, then transfer it/);
  assert.ok(!tbody.rows.some((x) => x.kids && x.kids[0].textContent === 'upd.p00r'), 'gone from "mine"');
  await assert.rejects(view.editOpen('update', 'upd', out), /not an active name of your name key/);
  // Its payer: nothing to pay until BOB sets his.
  const nm = await names.checkVoid({ sdk, ethCall, getLogs, head }, net, await names.readName({ sdk, ethCall }, net, 'upd', sdk.namesLabelhash('upd')));
  // Cleared at the nonce before the transfer: empty, and void too (set before the transfer).
  assert.equal(nm.void, true);
  assert.throws(() => names.payHash(nm, 'upd.p00r'), new RegExp(`^Error: upd\\.p00r ${names.OWNER_CHANGED}$`));
});

await check('a name that changed owner (2026-12-09): records set before its latest transfer pay nothing; its new owner is asked to set them', async () => {
  // The CLI's words, word for word (crates/p00r-cli/src/name.rs).
  const cli = readFileSync(path.resolve(HERE, '../../crates/p00r-cli/src/name.rs'), 'utf8');
  assert.ok(cli.includes(`pub const OWNER_CHANGED: &str = "${names.OWNER_CHANGED}";`), 'OWNER_CHANGED as the CLI says it');
  assert.ok(cli.includes(`pub const SET_RECORDS: &str = "${names.SET_RECORDS}";`), 'SET_RECORDS as the CLI says it');
  // The rule, as p00r-sdk resolve has it (positive evidence since audit-fable F-NAMES-02): the
  // second argument the set's nonce, the third the nonces found renewed.
  const rec = { nonce: 2 };
  assert.equal(names.voidBy(rec, 1, []), true, 'the live finding: set at 1, nonce 2 not a renewal found');
  assert.equal(names.voidBy(rec, 1, [2]), false, 'a renewal, found');
  assert.equal(names.voidBy(rec, 2, []), false, 'set at the latest intent');
  assert.equal(names.voidBy({ nonce: 4 }, 3, [4]), false, 'the new owner set after the transfer, then renewed');
  assert.equal(names.voidBy(rec, null, []), true, 'no RecordSet: void (fail closed)');
  assert.equal(names.voidBy(rec, null, [1, 2]), true, 'no RecordSet, whatever the renewals: void');
  // The shared vectors (crates/p00r-sdk/tests/vectors/resolver-v1.json voidRule; the SDK, the
  // WASM binding, the worker's resolver and the CLI run the same cases).
  const RV = JSON.parse(readFileSync(path.join(HERE, '../../crates/p00r-sdk/tests/vectors/resolver-v1.json'), 'utf8')).voidRule;
  assert.equal(SEL.Renewed, RV.renewedTopic);
  for (const c of RV.cases) {
    const renewed = c.renewalLogs.map((l) => names.renewedNonce(l, RV.labelhash, SEL.Renewed)).filter((x) => x !== null);
    assert.equal(names.voidBy({ nonce: c.nonce }, c.setNonce, renewed), c.void, `voidRule ${c.case}: voidBy`);
    // Through checkVoid and payHash: recordOf, ownerOf and every log read at the vector's block.
    const at = RV.block;
    const vCall = async (to, data, block) => {
      assert.equal(block, at, `voidRule ${c.case}: pinned`);
      return data.startsWith(SEL.recordOf) ? c.recordOf : c.ownerOf;
    };
    const vLogs = async (f) => {
      if (f.topics[0] === SEL.RecordSet) return c.recordSetLogs;
      assert.ok(parseInt(f.toBlock, 16) <= at, `voidRule ${c.case}: to the pinned block`);
      return c.renewalLogs;
    };
    const vctx = { sdk, ethCall: vCall, getLogs: vLogs, head: async () => at };
    const nm = await names.checkVoid(vctx, net, await names.readName(vctx, net, 'alice', RV.labelhash));
    assert.equal(nm.void, c.void, `voidRule ${c.case}: checkVoid`);
    if (c.void) assert.throws(() => names.payHash(nm, 'alice.p00r'), new RegExp(names.OWNER_CHANGED));
    else assert.equal(names.payHash(nm, 'alice.p00r'), '0x' + '77'.repeat(32), `voidRule ${c.case}: paid`);
  }
  // transferItem: the transfer at the given nonce and the clear one below, both by the name key.
  const k = sdk.TabKey.fromSeedWordsAt(words, names.OWNER_INDEX);
  const f = { label: 'zed', newOwner: '0x' + 'c0'.repeat(20), generation: 1, nonce: 3, deadline: 1_900_000_000 };
  const it = names.transferItem(sdk, k, net, f);
  assert.deepEqual(it.message, names.ownerItem(sdk, k, net, 'transfer', f).message);
  const clear = { label: 'zed', p00lAddrHash: '0x' + '0'.repeat(64), zcashShielded: '0x', resolverRef: '0x', evmOptIn: sdk.checksumAddress('0x' + '0'.repeat(40)), generation: '1', nonce: '2', deadline: '1900000000' };
  assert.equal(sdk.recover(sdk.typedDataDigest('Update', { domain: { chainId: net.chainId, verifyingContract: V.registry }, message: clear }), it.clearSig).toLowerCase(), OWNER.toLowerCase());
  assert.throws(() => names.transferItem(sdk, k, net, { ...f, nonce: 1 }), /nonce 2 at least/);
  k.free();
  // The live finding: a name transferred by the old path (no clear) keeps the old owner's
  // p00l address; to its payer and its lookup that address is void.
  const lh = sdk.namesLabelhash('zed');
  chain.recs.set(lh, { owner: OWNER.toLowerCase(), expires: chain.t + 86400, nonce: 1, set: 1, hash: MY_HASH, gen: 1, block: 4000 });
  const CAROL = '0x' + 'c0'.repeat(20);
  chain.recs.set(lh, { ...recOf(lh), owner: CAROL, nonce: 2, moves: [2] });
  ranges.length = 0;
  const ctx = { sdk, ethCall, getLogs, head };
  await assert.rejects(names.resolveName(ctx, net, 'zed.p00r', ['p00r'], { publishedAt: async () => 1n }), new RegExp(`^Error: zed\\.p00r ${names.OWNER_CHANGED}$`));
  assert.deepEqual(ranges, [[4000, 8999], [9000, 12000]], 'the Transferred logs from the record\'s block to the head, 5000 a read');
  $('i-nlook').value = 'zed.p00r';
  $('names-out').textContent = '';
  await view.buttons.bLook();
  assert.match(said(), /no payment address: zed\.p00r changed owner and has no payment address yet/);
  assert.doesNotMatch(said(), /payable in the p00ls|p00l address hash/);
  // A read that fails pays nothing.
  const bad = { sdk, ethCall, getLogs: async () => { throw new Error('rpc down'); }, head };
  await assert.rejects(names.resolveName(bad, net, 'zed.p00r', ['p00r'], { publishedAt: async () => 1n }), /rpc down/);
  // Held by this key with void records: its row says so and offers "set your payment records".
  chain.recs.set(lh, { ...recOf(lh), owner: OWNER.toLowerCase(), nonce: 3, moves: [2, 3] });
  $('names-out').textContent = '';
  await view.buttons.bLook();
  assert.match(said(), /set your payment records: press "set your payment records" on its row in "mine"/);
  const row = (await view.drawMine([])).find((n) => n.label === 'zed');
  assert.ok(row && row.void, 'void on its row');
  const tr = tbody.rows.find((x) => x.kids && x.kids[0].textContent === 'zed.p00r');
  assert.equal(tr.kids[1].textContent, 'active, no payment address');
  assert.ok(tr.kids.at(-1).kids.some((b) => b.textContent === names.SET_RECORDS && b.attrs['data-op'] === 'update'));
  // Its update starts from empty fields (the old owner's are not signed again), and once set the
  // name pays again.
  await view.editOpen('update', 'zed', out);
  assert.match($('ne-now').textContent, /now: p00l none · zcash none/);
  $('i-nefield').value = 'p00l';
  $('i-nevalue').value = 'mine';
  await view.buttons.bEditSend();
  await view.buttons.bEditSend();
  const after = await names.checkVoid(ctx, net, await names.readName(ctx, net, 'zed', lh));
  assert.equal([after.void, names.payHash(after)].join(), [false, MY_HASH].join());
  chain.recs.delete(lh);
});

await check('lookup and pay by name: the record\'s p00l address hash, only while active', async () => {
  $('i-nlook').value = 'alice.p00r';
  await view.buttons.bLook();
  assert.match(said(), /alice\.p00r: not claimed/);
  $('i-nlabel').value = 'alice';
  await view.buttons.bClaim();
  const nm = await names.readName({ sdk, ethCall }, net, 'alice', sdk.namesLabelhash('alice'));
  assert.equal(nm.rec.generation, 2, 'claimed again: a new generation');
  assert.throws(() => names.payHash(nm), /whether it changed owner was not read/, "unread: nothing paid");
  assert.equal(names.payHash(await names.checkVoid({ sdk, ethCall, getLogs, head }, net, nm)), MY_HASH);
  chain.t += 400 * 86400;
  const old = await names.readName({ sdk, ethCall }, net, 'alice', sdk.namesLabelhash('alice'));
  assert.throws(() => names.payHash(old), /not an active name/);
  chain.t -= 400 * 86400;
});

await check('send to NAME: any configured ending in any case resolves through the record and the key registry; each refusal says why', async () => {
  const E = ['p00r', 'poor'];
  // The founder's case: the main ending has digits (.p00r), which the old matcher missed.
  assert.equal(names.nameIn('alice.p00r', E), 'alice');
  assert.equal(names.nameIn('Alice.P00R', E), 'alice');
  assert.equal(names.nameIn(' bob.poor ', E), 'bob');
  assert.equal(names.nameIn('a-long-name-0.p00r', E), 'a-long-name-0');
  assert.equal(names.nameIn('alice.p00rx', E), null);
  assert.equal(names.nameIn('alice.bob.p00r', E), null);
  assert.equal(names.nameIn('ñandú.p00r', E), 'ñandú', 'taken as a name, so labelOf says ASCII');
  const brief = (h) => `p00rpool1short${h.slice(2, 14)}`;
  const kr = {
    publishedAt: async (h) => BigInt(chain.published.get(h) || 0),
    keyFromLog: async (h, at) => {
      assert.equal(at, BigInt(chain.published.get(h)));
      return { short: brief(h), full: `p00rpool1full${h.slice(2, 14)}` };
    },
    hashOf: async (s) => (s === brief(MY_HASH) ? MY_HASH : '0x' + '00'.repeat(32)),
  };
  const ctx = { sdk, ethCall, getLogs, head };
  // alice is active (the lookup check above claimed it again) and points at MY_HASH, published.
  for (const t of ['alice.p00r', 'Alice.P00R', 'alice.POOR']) {
    const r = await names.resolveName(ctx, net, t, E, kr);
    assert.equal(r.name, t.toLowerCase());
    assert.equal(r.hash, MY_HASH);
    assert.equal(r.short, brief(MY_HASH));
    assert.equal(r.at, 68957492n);
    assert.equal(r.owner, OWNER.toLowerCase());
  }
  await assert.rejects(names.resolveName(ctx, net, 'bob.p00r', E, kr), /^Error: bob\.p00r is not claimed/);
  await assert.rejects(names.resolveName(ctx, net, 'ñandú.p00r', E, kr), /ASCII/);
  await assert.rejects(names.resolveName(ctx, net, 'alice.p00r', E, null), /needs the key registry/);
  chain.t += 400 * 86400;
  await assert.rejects(names.resolveName(ctx, net, 'alice.p00r', E, kr), /alice\.p00r expired on \d{4}-\d\d-\d\d: not an active name/);
  chain.t -= 400 * 86400;
  const bob = sdk.namesLabelhash('bob');
  const live = { owner: '0x' + 'b0'.repeat(20), expires: chain.t + 86400, nonce: 1, gen: 1 };
  chain.recs.set(bob, { ...live, hash: '0x' + '0'.repeat(64) });
  await assert.rejects(names.resolveName(ctx, net, 'bob.p00r', E, kr), /bob\.p00r has no p00l address in its record/);
  const BOB_HASH = '0x' + '6b'.repeat(32);
  chain.recs.set(bob, { ...live, hash: BOB_HASH });
  await assert.rejects(names.resolveName(ctx, net, 'bob.poor', E, kr), /bob\.poor: the key of its p00l address \(hash 0x6b6b6b6b…\) is not published in the key registry/);
  chain.published.set(BOB_HASH, 70000000);
  // The registry's key makes another address than the record's hash: refused, nothing sent.
  await assert.rejects(names.resolveName(ctx, net, 'bob.p00r', E, kr), /bob\.p00r: the key registry's key makes the address hash 0x00000000…, not the record's 0x6b6b6b6b…/);
  await assert.rejects(names.resolveName(ctx, net, 'bob.p00r', E, { ...kr, keyFromLog: async () => { throw new Error('the key registry\'s published key does not check out'); } }), /^Error: bob\.p00r: the key registry's published key does not check out/);
  chain.recs.delete(bob);
  chain.published.delete(BOB_HASH);
});

await check('read my names: once per press or open; presses while a read runs wait for it and write nothing more', async () => {
  let reads = 0;
  let release;
  const gate = new Promise((r) => { release = r; });
  const logs = async (filter) => {
    if (filter.topics[0] === SEL.Claimed && filter.topics[2]) {
      reads++;
      await gate;
      return [{ topics: [SEL.Claimed, sdk.namesLabelhash('alice'), filter.topics[2]], data: '0x' + W(96) + W(1) + W(0) + W(5) + Buffer.from('alice').toString('hex').padEnd(64, '0') }];
    }
    return [];
  };
  const v2 = names.namesView({ cfg: { ...cfg, names: { ...cfg.names, fromBlock: 100 } }, sdk, S: { words: words.split(' ') }, $, el, viaExecutor, poolsOpen: async () => pools, ethCall, now: async () => chain.t, getLogsChunked: logs, codeIn: (t) => t.trim() || null });
  const runs = Array.from({ length: 12 }, () => v2.buttons.bMine());
  release();
  const got = await Promise.all(runs);
  assert.equal(reads, 1, 'one log read for twelve presses');
  assert.ok(got.every((r) => r === got[0]));
  const once = (re) => (said().match(re) || []).length;
  assert.equal(once(/read the registry's logs from block 100/g), 1, said());
  assert.equal(once(/held by your name key now/g), 1, said());
  await v2.buttons.bMine();
  assert.equal(reads, 2, 'a press after the read reads again');
  assert.equal(once(/read the registry's logs from block 100/g), 1, 'the log starts over for a new read');
  // The advanced view reads them as it opens, not on every route() that stays in it.
  const app = readFileSync(path.join(HERE, 'app.js'), 'utf8');
  assert.match(app, /v === 'names' && shownView !== 'names' && namesReady\(\)\) busy = namesOpen\(\)\.then\(\(n\) => n\.buttons\.bMine\(\)\)/);
});

await check('sunrise: the holder\'s typed data; a signature by anyone else is refused before sending; the holder\'s is sent with the claim', async () => {
  $('i-slabel').value = 'demo';
  const s = await view.buttons.bSunPrep();
  assert.equal($('s-typed-box').hidden, false);
  const doc = JSON.parse($('s-typed').textContent);
  assert.equal(doc.primaryType, 'Sunrise');
  assert.equal(doc.message.owner, OWNER);
  assert.equal(doc.message.nonce, 1);
  const req = { domain: { chainId: net.chainId, verifyingContract: V.registry }, message: { label: 'demo', owner: OWNER, nonce: '1', deadline: String(s.ensDeadline) } };
  const other = keyOf(V.ownerSecret);
  $('i-ssig').value = other.signTypedData('Sunrise', req);
  const n0 = sent.length;
  await assert.rejects(view.buttons.bSunSend(), /not by the holder of demo\.eth/);
  assert.equal(sent.length, n0);
  $('i-ssig').value = ens.signTypedData('Sunrise', req);
  await view.buttons.bSunSend();
  const it = sent.at(-1);
  assert.equal(it.op, 'sunrise');
  assert.equal(it.ensDeadline, String(s.ensDeadline));
  assert.equal(it.ensSig, $('i-ssig').value.toLowerCase());
  assert.ok(it.code);
  assert.deepEqual(Object.keys(it), ['v', 'kind', 'op', 'message', 'sig', 'ensDeadline', 'ensSig', 'code']);
  other.free();
});

ownerKey.free();
ens.free();
console.log(`node: ${n} of ${n} names checks pass`);
