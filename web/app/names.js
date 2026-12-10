// p00rnames in the tab (an internal record §8; an internal record).
// Stage: private testnet; unaudited.
//
// A name such as alice.p00r points at a short p00l address (version 5), so a sender can pay it in
// the p00ls by name. Everything here is read from the P00rNameRegistry through this site's /rpc and
// signed in this tab by the name key, m/44'/60'/0'/0/2 of the words (OWNER_INDEX: not the trip key,
// index 0, and not the 0x for p00ls, index 1), with the SDK's EIP-712 types (Claim, Update, Renew,
// Transfer, Release; the ENS holder's Sunrise is signed in the holder's own wallet). The house
// executor sends the intents (kind "name", POST /intent/v1/intent, sealed to its hybrid key as
// every item of the tab): the visitor needs no ETH, and the invite code goes to the executor and no
// further. The bodies are the CLI's (crates/p00r-cli/src/name.rs) and the vectors'
// (crates/p00r-sdk/tests/vectors/names-v1.json; web/app/test-names.mjs checks them).
//
// Paying a name needs no resolver: the record's p00lAddrHash is a version-5 address hash, and the
// p00ls view's short-address path (the key registry's published key, checked against the hash)
// pays it (pools.js `recipient`, through `resolveName` below). A name that changed owner after its
// record was set pays nothing until its new owner sets theirs (the founder's decision of
// 2026-12-09; `checkVoid`), and a transfer from here clears the records first (`transferItem`).
//
// The pure helpers are exported for the Node test; `namesView` is the screen.

export const OWNER_INDEX = 2;
const ZERO_ADDR = '0x0000000000000000000000000000000000000000';
const ZERO32 = '0x' + '0'.repeat(64);

/** The registry's and the ENS source's views, by signature (selectors from the SDK's keccak). */
export const SIGS = {
  recordOf: 'recordOf(bytes32)',
  ownerOf: 'ownerOf(bytes32)',
  available: 'available(bytes32)',
  reserved: 'reserved(bytes32)',
  inSunrise: 'inSunrise()',
  ensSource: 'ensSource()',
  keyRegistry: 'keyRegistry()',
  ownerOfLabel: 'ownerOfLabel(bytes32)',
  publishedAt: 'publishedAt(bytes32)',
};
/** Event topics: Claimed(bytes32 indexed, string, address indexed, uint64, bool), Transferred(bytes32 indexed, address indexed, uint32),
 * RecordSet(bytes32 indexed, uint32, bytes32, address, bytes, bytes): the record's Zcash address and resolver reference in full,
 * Renewed(bytes32 indexed, uint64, uint32): the evidence that an intent after a set left its values in place (checkVoid). */
export const EVENTS = { Claimed: 'Claimed(bytes32,string,address,uint64,bool)', Transferred: 'Transferred(bytes32,address,uint32)', RecordSet: 'RecordSet(bytes32,uint32,bytes32,address,bytes,bytes)', Renewed: 'Renewed(bytes32,uint64,uint32)' };

const asciiHex = (s) => '0x' + [...new TextEncoder().encode(s)].map((b) => b.toString(16).padStart(2, '0')).join('');
export function selectors(sdk) {
  const out = {};
  for (const [k, s] of Object.entries(SIGS)) out[k] = sdk.keccak256(asciiHex(s)).slice(0, 10);
  for (const [k, s] of Object.entries(EVENTS)) out[k] = sdk.keccak256(asciiHex(s));
  return out;
}

/** Trims what Rust's `str::trim` trims (Unicode White_Space), and only that, so a name pasted
 * with a byte-order mark or a zero-width space is refused here as by the SDK and the CLI
 * (JavaScript's own trim() also eats U+FEFF and keeps U+0085). */
const WS = '\\t\\n\\v\\f\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000';
const TRIM = new RegExp(`^[${WS}]+|[${WS}]+$`, 'g');
export const trimName = (text) => String(text ?? '').replace(TRIM, '');

/** A name as typed, to its label: trimmed, ASCII lower-cased, a known ending taken off
 * (alice.p00r); then the registry's filter (the SDK's labelhash). Non-ASCII is refused: this
 * build has no Unicode normalizer (as the CLI). Returns {label, lh}. */
export function labelOf(text, endings, sdk) {
  const n = trimName(text);
  if (!n) throw new Error('no name: type one such as alice.p00r');
  if (!/^[\x00-\x7f]+$/.test(n)) throw new Error(`"${n.slice(0, 70)}": a name in ASCII letters, digits and hyphens (this build has no Unicode normalizer)`);
  const low = n.toLowerCase();
  const dot = low.lastIndexOf('.');
  let label = low;
  if (dot >= 0) {
    const end = low.slice(dot + 1);
    if (!endings.includes(end)) throw new Error(`${low}: unknown ending .${end} (known: ${endings.map((e) => `.${e}`).join(', ')})`);
    label = low.slice(0, dot);
  }
  let lh;
  try {
    lh = sdk.namesLabelhash(label);
  } catch (e) {
    throw new Error(`${label}: refused by the registry's filter (${e.message || e})`);
  }
  return { label, lh };
}

/** The label of a "send to" text that names a name (LABEL.ENDING with a known ending, any case),
 * or null. Endings carry digits (.p00r), so an ending is letters and digits; the label is
 * anything without a dot or a space here, and `labelOf` then says what the registry refuses. */
export function nameIn(text, endings) {
  const m = /^([^\s.]+)\.([a-z0-9]{1,32})$/i.exec(trimName(text));
  return m && endings.includes(m[2].toLowerCase()) ? m[1].toLowerCase() : null;
}

/** What the house's gate vouches for a claim in the proof of concept (crates/p00r-worker/src/
 * names.rs `vouchable`): `[a-z0-9-]`, 3 to 63 bytes, no hyphen first or last, and the registry's
 * filter (no `--` at bytes 3-4). Said here before anything is signed, so a label the gate would
 * refuse costs no round trip. Returns '' or the reason; the CLI's `name::claimable` says the same
 * (crates/p00r-sdk/tests/vectors/names-labels-v1.json holds both to it). */
export function claimable(label) {
  const l = String(label || '');
  if (l.length < 3 || l.length > 63) return `${l}: a name you claim here has 3 to 63 characters`;
  if (!/^[a-z0-9-]+$/.test(l)) return `${l}: a name you claim here has only the letters a to z, the digits 0 to 9 and hyphens`;
  if (l[0] === '-' || l[l.length - 1] === '-') return `${l}: a name you claim here neither starts nor ends with a hyphen`;
  if (l.slice(2, 4) === '--') return `${l}: no "--" as the 3rd and 4th characters (kept for encoded names)`;
  return '';
}

/** A "send to" text that looks like a name with an ending this registry does not list
 * (alice.eth, bob.p0or): the reason to say instead of "not an address", or ''. */
export function endingHint(text, endings) {
  const m = /^([^\s.:/@#?]+)\.([a-z0-9]{1,32})$/i.exec(trimName(text));
  if (!m || endings.includes(m[2].toLowerCase())) return '';
  const end = m[2].toLowerCase();
  // o and 0 look alike: .p0or, .po0r are typos of .p00r or .poor, which are one namespace.
  const near = endings.find((e) => e.replace(/o/g, '0') === end.replace(/o/g, '0'));
  return `${m[0]}: .${end} is not an ending of this registry (${endings.map((e) => `.${e}`).join(', ')})${near ? `; did you mean ${m[1].toLowerCase()}.${near}?` : ''}: not sent`;
}

const word = (hex, i) => '0x' + hex.slice(2 + 64 * i, 2 + 64 * (i + 1));
const addrOf = (w) => '0x' + w.slice(26);
const num = (w) => Number(BigInt(w));

/** recordOf's 8 words: owner, expires, nonce, p00lAddrHash, evmOptIn, updatedBlock, generation
 * (word 6; audit N-04), extHash. Addresses lower-case here; the page checksums what it shows. */
export function decodeRecord(hex) {
  if (typeof hex !== 'string' || !/^0x[0-9a-fA-F]*$/.test(hex) || hex.length !== 2 + 64 * 8) throw new Error('the registry\'s record has 8 fields');
  return {
    owner: addrOf(word(hex, 0)),
    expires: num(word(hex, 1)),
    nonce: num(word(hex, 2)),
    p00lAddrHash: word(hex, 3).toLowerCase(),
    evmOptIn: addrOf(word(hex, 4)),
    updatedBlock: num(word(hex, 5)),
    generation: num(word(hex, 6)),
    extHash: word(hex, 7).toLowerCase(),
  };
}

/** The label of a Claimed log's data: abi.encode(string label, uint64 expires, bool sunrise). */
export function claimedLabel(data) {
  const off = num(word(data, 0)) / 32;
  const len = num(word(data, off));
  const hex = data.slice(2 + 64 * (off + 1), 2 + 64 * (off + 1) + 2 * len);
  return new TextDecoder().decode(Uint8Array.from(hex.match(/../g) || [], (h) => parseInt(h, 16)));
}

const domainOf = (net) => ({ chainId: net.chainId, verifyingContract: net.registry });

/** A claim (`op` "claim") or, with `ens` {deadline, sig}, a sunrise claim: the executor's body
 * (crates/p00r-worker/src/intentapi.rs parse_name), signed by `key` (the name key). nonce: the
 * record's plus 1 (N-01); the invite code rides beside it (N-02 for the sunrise too). */
export function claimItem(sdk, key, net, f, ens = null) {
  const message = {
    label: f.label,
    owner: sdk.checksumAddress(key.address()),
    p00lAddrHash: f.p00lAddrHash.toLowerCase(),
    zcashShielded: f.zcashShielded || '0x',
    resolverRef: f.resolverRef || '0x',
    evmOptIn: sdk.checksumAddress(f.evmOptIn || ZERO_ADDR),
    nonce: String(f.nonce),
    deadline: String(f.deadline),
  };
  const sig = key.signTypedData('Claim', { domain: domainOf(net), message });
  const item = { v: 1, kind: 'name', op: ens ? 'sunrise' : 'claim', message, sig };
  if (ens) {
    item.ensDeadline = String(ens.deadline);
    item.ensSig = ens.sig;
  }
  if (f.code) item.code = f.code;
  return item;
}

/** What the holder of LABEL.eth signs for a sunrise claim: Sunrise {label, owner, nonce (the
 * claim's), deadline (its own)}. Returns the request and the eth_signTypedData_v4 document. */
export function sunriseRequest(sdk, net, { label, owner, nonce, deadline }) {
  const request = { domain: domainOf(net), message: { label, owner: sdk.checksumAddress(owner), nonce: String(nonce), deadline: String(deadline) } };
  return { request, typedData: sdk.typedData('Sunrise', request), digest: sdk.typedDataDigest('Sunrise', request) };
}

/** An owner's intent (renew, release, transfer, update), under the record's generation (N-04)
 * and its next nonce (N-01): the executor's body, signed by `key`. */
export function ownerItem(sdk, key, net, op, f) {
  const base = { label: f.label };
  const tail = { generation: String(f.generation), nonce: String(f.nonce), deadline: String(f.deadline) };
  let primary;
  let message;
  if (op === 'renew' || op === 'release') {
    primary = op === 'renew' ? 'Renew' : 'Release';
    message = { ...base, ...tail };
  } else if (op === 'transfer') {
    primary = 'Transfer';
    message = { ...base, newOwner: sdk.checksumAddress(f.newOwner), ...tail };
  } else if (op === 'update') {
    primary = 'Update';
    message = { ...base, p00lAddrHash: f.p00lAddrHash.toLowerCase(), zcashShielded: f.zcashShielded || '0x', resolverRef: f.resolverRef || '0x', evmOptIn: sdk.checksumAddress(f.evmOptIn || ZERO_ADDR), ...tail };
  } else {
    throw new Error(`not a name intent: ${op}`);
  }
  const sig = key.signTypedData(primary, { domain: domainOf(net), message });
  return { v: 1, kind: 'name', op, message, sig };
}

/** A transfer that clears the name's payment records first (the founder's decision of
 * 2026-12-09; the CLI's name::transfer_clear_body): the Transfer at `f.nonce` (the record's nonce
 * + 2) and `clearSig`, an Update to empty fields at `f.nonce - 1` under the same generation and
 * deadline. The executor sends the clear, then the transfer: the chain shows empty records, and
 * paying the name fails until its new owner sets theirs. */
export function transferItem(sdk, key, net, f) {
  if (!(Number(f.nonce) >= 2)) throw new Error('a transfer that clears is at nonce 2 at least');
  const item = ownerItem(sdk, key, net, 'transfer', f);
  const clear = { label: f.label, p00lAddrHash: ZERO32, zcashShielded: '0x', resolverRef: '0x', evmOptIn: ZERO_ADDR, generation: String(f.generation), nonce: String(Number(f.nonce) - 1), deadline: String(f.deadline) };
  item.clearSig = key.signTypedData('Update', { domain: domainOf(net), message: clear });
  return item;
}

// ---- a name that changed owner (2026-12-09)

/** What a payer is told about a name that changed owner after its records were set (the CLI's
 * name::OWNER_CHANGED, word for word), and the new owner's next step (name::SET_RECORDS). */
export const OWNER_CHANGED = 'changed owner and has no payment address yet; nothing sent';
export const SET_RECORDS = 'set your payment records';

/** The nonce a RecordSet's data carries (word 0), and a Transferred's (its only word). */
export const eventNonce = (data) => num(word(data, 0));

/** The nonce of a Renewed log of `lh` (topics [Renewed, lh]; data: the expiry within 64 bits, the
 * nonce within 32), or null for anything else: decoded strictly, as p00r-sdk resolve::decode_renewed
 * (resolver-v1.json voidRule holds every reader to it). `renewedTopic`: selectors(sdk).Renewed. */
export function renewedNonce(log, lh, renewedTopic) {
  const t = (log.topics || []).map((x) => String(x).toLowerCase());
  if (t.length !== 2 || t[0] !== String(renewedTopic).toLowerCase() || t[1] !== String(lh).toLowerCase()) return null;
  const d = String(log.data || '').toLowerCase();
  if (!/^0x[0-9a-f]{128}$/.test(d)) return null;
  if (!/^0{48}$/.test(d.slice(2, 50)) || !/^0{56}$/.test(d.slice(66, 122))) return null;
  return parseInt(d.slice(122), 16);
}

/** The void rule (p00r-sdk resolve::void_by_nonces, the CLI's name::records_void; positive
 * evidence since audit-fable F-NAMES-02): `set` is the nonce the record's RecordSet (at
 * updatedBlock) carries (null: not found), `renewed` the nonces of the label's Renewed logs from
 * that block to the block the record was read at. The values stand only when `set` is known and
 * every nonce after it up to the record's is found renewed; a set at the record's nonce needs
 * none. An unknown set, a transfer, a missing or late log: void. */
export function voidBy(rec, set, renewed) {
  if (set === null || set === undefined || set > rec.nonce) return true;
  if (rec.nonce - set > renewed.length) return true;
  for (let k = set + 1; k <= rec.nonce; k++) if (!renewed.includes(k)) return true;
  return false;
}

/** A record that points at nothing a payer could pay. */
export const emptyRecord = (rec) => rec.p00lAddrHash === ZERO32 && rec.extHash === ZERO32 && rec.evmOptIn === ZERO_ADDR;

/** The logs of `filter` from block `from` to block `to` (the block the record was read at; the
 * head when not given): ctx.getLogsChunked (the app's cache, to its own head, cut at `to`) when
 * there is one, else ctx.getLogs in ctx.logChunk (5000) block reads. */
async function logsFrom(ctx, filter, from, to) {
  if (ctx.getLogsChunked) {
    const got = await ctx.getLogsChunked(filter, from);
    return to === undefined ? got : got.filter((l) => l.blockNumber === undefined || Number(l.blockNumber) <= to);
  }
  const head = to === undefined ? await ctx.head() : to;
  const chunk = Number(ctx.logChunk) > 0 ? Number(ctx.logChunk) : 5000;
  const out = [];
  for (let a = from; a <= head; a += chunk) {
    const b = Math.min(head, a + chunk - 1);
    out.push(...await ctx.getLogs({ ...filter, fromBlock: '0x' + a.toString(16), toBlock: '0x' + b.toString(16) }));
  }
  return out;
}

/** Reads `n.void` (and the record's RecordSet bytes, n.set) for a held name: one getLogs of the
 * record's block, and, when intents followed its set, its Renewed logs from that block to the
 * block the record was read at (n.block, when readName pinned it). Throws when the chain cannot
 * be read (nothing is paid then). Returns n. */
export async function checkVoid(ctx, net, n) {
  n.void = undefined; // a read that throws leaves it unknown: payHash refuses (fail closed)
  if (!n.rec.owner || n.rec.owner === ZERO_ADDR) return Object.assign(n, { void: false });
  if (!ctx.getLogs) throw new Error(`${n.label}: reading whether it changed owner needs eth_getLogs, which this page has not: not sent`);
  const S = selectors(ctx.sdk);
  const b = '0x' + n.rec.updatedBlock.toString(16);
  const logs = n.block !== undefined && n.rec.updatedBlock > n.block ? [] : (await ctx.getLogs({ address: net.registry, topics: [S.RecordSet, n.lh], fromBlock: b, toBlock: b }))
    .filter((x) => x.blockNumber === undefined || Number(x.blockNumber) === n.rec.updatedBlock);
  const last = logs.at(-1);
  n.set = last ? { nonce: eventNonce(last.data), ...recordSetBytes(last.data) } : null;
  const set = n.set ? n.set.nonce : null;
  if (set === n.rec.nonce) return Object.assign(n, { void: false });
  const renewed = set === null ? [] : await logsFrom(ctx, { address: net.registry, topics: [S.Renewed, n.lh] }, n.rec.updatedBlock, n.block);
  n.void = voidBy(n.rec, set, renewed.map((l) => renewedNonce(l, n.lh, S.Renewed)).filter((x) => x !== null));
  return n;
}

// ---- a record's fields (update), and look-alikes

/** The look-alike map (p00r-sdk names::skeleton; names-skeleton-v1.json holds both to it). */
export const SKELETON_CHARS = {
  0: 'o', 1: 'l', 3: 'e', 5: 's', 8: 'b', i: 'l',
  'а': 'a', 'в': 'b', 'е': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c', 'т': 't', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'һ': 'h', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w',
  'α': 'a', 'β': 'b', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'γ': 'y',
};
/** A label's look-alike skeleton: al1ce, a1ice and alice → allce; rnike → mike. */
export function skeletonOf(label) {
  let s = [...String(label)].map((c) => {
    const l = /[A-Z]/.test(c) ? c.toLowerCase() : c;
    return SKELETON_CHARS[l] || l;
  }).join('');
  for (const [f, t] of [['rn', 'm'], ['vv', 'w']]) s = s.split(f).join(t);
  return s;
}
/** Whether a digit stands next to a letter (al1ce, bob8, alice2026). */
export const digitsNextToLetters = (label) => /[a-z][0-9]|[0-9][a-z]/i.test(String(label));
/** The payer's note for such a name (the CLI's name::LOOKALIKE_NOTE, word for word): informational. */
export const LOOKALIKE_NOTE = 'has a digit next to a letter: check it is the name you were given (0 and o, 1 and l, 3 and e, 5 and s, 8 and b look alike)';
export const lookalikeNote = (label, name) => (digitsNextToLetters(label) ? `${name} ${LOOKALIKE_NOTE}` : '');

/** What a Zcash address is by its prefix (p00r-sdk resolve::zcash_kind). */
export function zcashKind(addr) {
  const a = String(addr).toLowerCase();
  const has = (p) => a.startsWith(p);
  if (has('u1') || has('utest1') || has('uregtest1')) return 'unified';
  if (has('zs1') || has('ztestsapling1') || has('zregtestsapling1')) return 'sapling';
  if (has('tex1') || has('textest1') || ((has('t1') || has('t3') || has('tm') || has('t2')) && String(addr).length === 35)) return 'transparent';
  return 'unknown';
}

const hexBytes = (h) => Uint8Array.from((String(h).replace(/^0x/, '').match(/../g) || []).map((x) => parseInt(x, 16)));
const bytesHex = (b) => '0x' + [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const utf8 = (s) => new TextEncoder().encode(s);
const text = (b) => new TextDecoder('utf-8', { fatal: true }).decode(b);

/** resolverRef v1 (p00r-sdk resolve::ResolverRef; DESIGN-p00rnames-contenthash §1.1): 0x01 ‖
 * (type ‖ len ‖ value)*, types in increasing order, each once; a first byte other than 0x01 is a
 * legacy URL. Entries: resolverUrl 1, contenthash 2, onion 3, pin 4, zcashTransparent 5,
 * receivePolicy 6 (byte values as 0x hex, text values as text); unknown types are skipped. */
const REF = [['resolverUrl', 1, true], ['contenthash', 2, false], ['onion', 3, false], ['pin', 4, false], ['zcashTransparent', 5, true], ['receivePolicy', 6, false]];
export function refDecode(hex) {
  const b = hexBytes(hex);
  if (b.length === 0) return {};
  if (b.length > 256) throw new Error('resolverRef: over 256 bytes');
  if (b[0] !== 1) return { resolverUrl: text(b) };
  const out = {};
  let i = 1;
  let last = 0;
  while (i < b.length) {
    if (i + 2 > b.length) throw new Error('resolverRef: short entry');
    const [t, n] = [b[i], b[i + 1]];
    if (i + 2 + n > b.length) throw new Error('resolverRef: short entry');
    if (t <= last) throw new Error('resolverRef: entries out of order or repeated');
    last = t;
    const v = b.slice(i + 2, i + 2 + n);
    const e = REF.find((r) => r[1] === t);
    if (e) out[e[0]] = e[2] ? text(v) : bytesHex(v);
    i += 2 + n;
  }
  return out;
}
export function refEncode(entries) {
  const out = [1];
  for (const [k, t, isText] of REF) {
    if (entries[k] === undefined || entries[k] === null) continue;
    const v = isText ? utf8(entries[k]) : hexBytes(entries[k]);
    if (v.length > 255) throw new Error('resolverRef: entry over 255 bytes');
    out.push(t, v.length, ...v);
  }
  if (out.length === 1) return '0x';
  if (out.length > 256) throw new Error('resolverRef: over 256 bytes');
  return bytesHex(out);
}

/** The registry's extHashOf(zcashShielded, resolverRef), 0x hex in and out; zero when both are empty. */
export function extHashOf(sdk, z, r) {
  if ((z || '0x') === '0x' && (r || '0x') === '0x') return ZERO32;
  return sdk.keccak256(sdk.keccak256(z || '0x') + sdk.keccak256(r || '0x').slice(2)).toLowerCase();
}

/** A RecordSet log's data: abi.encode(uint32 nonce, bytes32 p00lAddrHash, address evmOptIn, bytes
 * zcashShielded, bytes resolverRef) → {zcashShielded, resolverRef} as 0x hex. */
export function recordSetBytes(data) {
  const at = (k) => {
    const i = num(word(data, k)) / 32;
    const len = num(word(data, i));
    return '0x' + data.slice(2 + 64 * (i + 1), 2 + 64 * (i + 1) + 2 * len).toLowerCase();
  };
  return { zcashShielded: at(3), resolverRef: at(4) };
}

/** The fields an update can change (the CLI's name::SET_FIELDS). */
export const RECORD_FIELDS = {
  p00l: 'mine, none, or a p00l address hash (0x and 64 hex)',
  zcash: 'a shielded Zcash address (utest1…), or none',
  'zcash-transparent': 'a transparent Zcash address (t…), or none: PUBLIC',
  evm: 'a public 0x address, or none: PUBLIC',
  resolver: 'https://… or http://….onion, or none',
};

/** One field of a record set to `value` (the CLI's name::set_field, word for word): `cur` and
 * the result are {p00lAddrHash, zcashShielded, resolverRef, evmOptIn} (0x hex; addresses lower
 * case). Returns {f, warn}: warn, when not '', is said before signing. `myHash`: the visitor's
 * own p00l address hash, for "mine". */
export function setField(cur, field, value, myHash) {
  const clean = (s) => String(s).replace(/[^\x20-\x7e]/g, '?').slice(0, 120);
  const v = String(value ?? '').trim();
  const none = v === '' || v.toLowerCase() === 'none';
  const f = { ...cur };
  let warn = '';
  let r = null;
  if (field === 'zcash-transparent' || field === 'resolver') {
    try {
      r = refDecode(cur.resolverRef);
    } catch (e) {
      throw new Error(`the record's resolver reference does not read (${e.message}): set it whole with the SDK`);
    }
  }
  if (field === 'p00l') {
    if (none) {
      f.p00lAddrHash = ZERO32;
      warn = 'the name will point at no p00l address: nobody can pay it in the p00ls until you set one again';
    } else if (v.toLowerCase() === 'mine') {
      if (!myHash) throw new Error('your p00l address is not known here');
      f.p00lAddrHash = myHash.toLowerCase();
    } else {
      if (!/^0x[0-9a-fA-F]{64}$/.test(v)) throw new Error(`${clean(v)}: the p00l field takes mine, none or a p00l address hash (0x and 64 hex)`);
      f.p00lAddrHash = v.toLowerCase();
      if (f.p00lAddrHash !== String(myHash || '').toLowerCase()) warn = `${f.p00lAddrHash} is not your p00l address: payments to the name then go to whoever holds that address`;
    }
  } else if (field === 'zcash') {
    if (none) f.zcashShielded = '0x';
    else {
      const k = zcashKind(v);
      if (k === 'transparent') throw new Error(`${clean(v)}: a transparent address; it goes in zcash-transparent, where it is public`);
      if (k === 'unknown') throw new Error(`${clean(v)}: not a shielded Zcash address (utest1…, u1…, zs1…)`);
      if (v.length > 512) throw new Error('a Zcash address of at most 512 characters');
      f.zcashShielded = bytesHex(utf8(v));
    }
  } else if (field === 'zcash-transparent') {
    if (none) delete r.zcashTransparent;
    else {
      if (zcashKind(v) !== 'transparent') throw new Error(`${clean(v)}: not a transparent Zcash address (t…, tm…, tex1…)`);
      r.zcashTransparent = v;
      warn = `${v} is PUBLIC: every payment to it can be seen and is linked to the name`;
    }
  } else if (field === 'evm') {
    if (none) f.evmOptIn = ZERO_ADDR;
    else {
      if (!/^0x[0-9a-fA-F]{40}$/.test(v)) throw new Error(`${clean(v)}: not a 0x address`);
      if (/^0x0{40}$/.test(v)) throw new Error('the zero address: say none to clear it');
      f.evmOptIn = v.toLowerCase();
      warn = `${v} is PUBLIC: every payment to it can be seen and is linked to the name`;
    }
  } else if (field === 'resolver') {
    if (none) delete r.resolverUrl;
    else {
      const m = /^http:\/\/([^/:]+)/.exec(v);
      const onion = !!m && m[1].endsWith('.onion');
      if (!(v.startsWith('https://') || onion) || v.length > 200 || /[\s\x00-\x1f\x7f]/.test(v)) throw new Error(`${clean(v)}: a resolver URL is https://… or http://….onion, at most 200 characters`);
      r.resolverUrl = v;
    }
  } else {
    throw new Error(`${clean(field)}: a field is one of ${Object.keys(RECORD_FIELDS).join(', ')}`);
  }
  if (r) f.resolverRef = refEncode(r);
  const same = ['p00lAddrHash', 'zcashShielded', 'resolverRef', 'evmOptIn'].every((k) => String(f[k]).toLowerCase() === String(cur[k]).toLowerCase());
  if (same) throw new Error(`${field}: the record already says that; nothing to change`);
  return { f, warn };
}

/** What a transfer must not go to (the CLI's name::check_new_owner): nobody, the name key
 * itself, or the same words' trip key (index 0) or 0x for p00ls (index 1). '' or the reason. */
export function newOwnerWhy(to, me, own) {
  const t = String(to).toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(t)) return `${String(to).slice(0, 70)}: the new owner is a 0x address (their name key, shown under "mine" in their names card)`;
  if (/^0x0{40}$/.test(t)) return 'the zero address owns nothing: not sent';
  if (t === String(me).toLowerCase()) return `${to} is your own name key already: not sent`;
  const o = own.find(([, a]) => String(a).toLowerCase() === t);
  if (o) return `${to} is your own key at index ${o[0]} of your words, not a name key: a name is held by index ${OWNER_INDEX}; not sent`;
  return '';
}

/** The executor's refusals of a name intent, in words (runbook §8.4, and the endpoint's own). */
export const NAME_REFUSED = {
  nonce_used: 'That intent\'s nonce is spent: the record moved on. Read the name again and press again.',
  nonce_gap: 'The registry takes exactly the record\'s next nonce, and another intent for this name is ahead of this one. Read the name again, wait for the other to land, and press again.',
  wrong_generation: 'Signed under an earlier claim of this label (its generation moved on): the name was released or claimed again. Read it again.',
  not_active: 'The name is not active (never claimed, expired, or released; a renewal has 30 days of grace).',
  not_owner: 'Your name key is not this name\'s owner.',
  taken: 'Someone holds this name.',
  reserved: 'This label is reserved by the registry.',
  reserved_for_ens: 'During the sunrise this label is held for the holder of the same .eth name: they claim it with the sunrise.',
  not_sunrise: 'The sunrise is over: claim the name the usual way.',
  not_ens_owner: 'The signature is not from the holder of the .eth name (as the registry\'s ENS source reads it).',
  outside_window: 'A deadline is too near or too far: sign again (the holder\'s signature too, for a sunrise).',
  no_code: 'A claim needs your invite code.',
  invite_used: 'This invite code already claimed a name: one name per invite code.',
  label_locked: 'The gate vouched this label for another code in the last 24 hours. Try again later or pick another label.',
  label_not_vouched: 'The gate does not vouch for this label (too short, or not a plain label). Pick another.',
  label_lookalike: 'This label reads like a name someone holds (a digit for a letter, rn for m, vv for w): pick another.',
  key_not_published: 'Your p00l key is not published in the key registry yet: a name points at a published short p00l address. Publish it first, then claim.',
  not_our_gate: 'This executor is not the registry\'s gate: claims go through another house.',
  bad_signature: 'The executor could not check the signature. Start again (reload the page, or run the command again).',
  bad_label: 'The registry\'s filter refuses this label.',
  bad_message: 'The executor could not read the intent. Start again (reload the page, or run the command again).',
  bad_code: 'The executor did not accept that code: use the invite code from your invitation.',
  unsupported_kind: 'This house does not take names yet.',
  chain_unavailable: 'The executor could not read the chain just now. Press again in a minute.',
  rate_limited: 'Too many requests just now: wait a minute and press again.',
};

/** {code, words} of an executor refusal in an error's message, or null. */
export function refusalOf(e) {
  const msg = String((e && e.message) || e || '');
  const m = /(?:refused (?:the name|it): )([a-z_]+)/.exec(msg) || /\b([a-z]+(?:_[a-z]+)+)\b/.exec(msg);
  const code = m && m[1];
  return code && NAME_REFUSED[code] ? { code, words: NAME_REFUSED[code] } : null;
}

/** A name's state on chain, for the screen and for paying it: {label, lh, rec, active, block?}.
 * With ctx.head (the pay path), both reads are made at one block taken once, kept as `block`:
 * checkVoid scans the renewals up to it (audit-fable F-NAMES-02). ctx.ethCall(to, data, block)
 * takes that block as a number (undefined: latest). */
export async function readName(ctx, net, label, lh) {
  const { sdk, ethCall } = ctx;
  const S = selectors(sdk);
  const block = ctx.head ? Number(await ctx.head()) : undefined;
  const call = (data) => (block === undefined ? ethCall(net.registry, data) : ethCall(net.registry, data, block));
  // Both reads at once: over Tor each is a round trip of a second or more.
  const [r, o] = await Promise.all([call(S.recordOf + lh.slice(2)), call(S.ownerOf + lh.slice(2))]);
  const rec = decodeRecord(r);
  const owner = addrOf(word(o, 0));
  return { label, lh, rec, active: owner !== ZERO_ADDR, ...(block === undefined ? {} : { block }) };
}

/** What "send to NAME" pays: the record's p00lAddrHash, or why not (not claimed, expired, no
 * p00l address). `name` is the name as said back (LABEL.ENDING; the label alone by default). */
export function payHash(n, name = n.label) {
  if (!n.rec.owner || n.rec.owner === ZERO_ADDR) throw new Error(`${name} is not claimed: no one holds it on chain, so it points at no p00l address; not sent`);
  if (!n.active) throw new Error(`${name} expired${n.rec.expires ? ` on ${new Date(n.rec.expires * 1000).toISOString().slice(0, 10)}` : ''}: not an active name on chain; not sent`);
  // 2026-12-09: values set before the name's latest transfer are the previous owner's.
  if (n.void !== false) throw new Error(n.void ? `${name} ${OWNER_CHANGED}` : `${name}: whether it changed owner was not read: not sent`);
  if (n.rec.p00lAddrHash === ZERO32) throw new Error(`${name} has no p00l address in its record (a name that changed owner has none until its new owner sets one): not sent`);
  return n.rec.p00lAddrHash;
}

/** "send to NAME" (RUNBOOK-p00rnames-84532 §8.5), resolved: the name as typed (any configured
 * ending, any case) → the registry's record, active → its p00lAddrHash → the key registry's
 * published key for that hash → the short address that key makes, whose hash must be the
 * record's. No resolver. `kr` is the p00ls view's key registry: {publishedAt(hash) → block
 * (0: not published), keyFromLog(hash, block) → {short, full} (the pool module checks the key
 * against the hash), hashOf(short) → its address hash}; null when the build has none.
 * Returns {name, label, hash, at, short, full, owner}; throws a plain reason, nothing sent. */
export async function resolveName(ctx, net, text, endings, kr) {
  const { label, lh } = labelOf(text, endings, ctx.sdk);
  const t = trimName(text).toLowerCase();
  const dot = t.lastIndexOf('.');
  const name = `${label}.${dot >= 0 ? t.slice(dot + 1) : endings[0]}`;
  const n = await readName(ctx, net, label, lh);
  if (n.active) await checkVoid(ctx, net, n);
  const hash = payHash(n, name);
  if (!kr) throw new Error(`${name}: paying a name needs the key registry, which is not in this build; not sent`);
  const at = BigInt(await kr.publishedAt(hash));
  if (at === 0n) throw new Error(`${name}: the key of its p00l address (hash ${hash.slice(0, 10)}…) is not published in the key registry: not sent; ask its owner to publish it, or for a payment link`);
  let r;
  try {
    r = await kr.keyFromLog(hash, at);
  } catch (e) {
    throw new Error(`${name}: ${(e && e.message) || e}`);
  }
  const got = String(await kr.hashOf(r.short)).toLowerCase();
  if (got !== hash) throw new Error(`${name}: the key registry's key makes the address hash ${got.slice(0, 10)}…, not the record's ${hash.slice(0, 10)}…: not sent`);
  return { name, label, hash, at, short: r.short, full: r.full, owner: n.rec.owner };
}

// ------------------------------------------------------------------ the screen

export function namesView(ctx) {
  const { cfg, sdk, S, $, el, viaExecutor, poolsOpen, ethCall, now, getLogsChunked, getLogs, codeIn } = ctx;
  const N = cfg.names;
  const net = { chainId: cfg.chainId, registry: sdk.checksumAddress(N.registry) };
  const endings = (N.endings || ['p00r']).map((e) => String(e).toLowerCase());
  const main = endings[0];
  const SEL = selectors(sdk);
  const call = (to, data) => ethCall(to, data);
  const reg = (data) => call(net.registry, data);
  const bool = async (data) => BigInt(await reg(data)) !== 0n;
  const mine = new Map(); // label -> lh: names this tab claimed or read as the visitor's
  const deadline = async (s) => (await now()) + s;

  function lines(id) {
    const box = $(id);
    box.textContent = '';
    return (l) => {
      box.textContent += (box.textContent ? '\n' : '') + l;
    };
  }

  function nameKey() {
    if (!S.words || S.words.length !== 24) throw new Error('your name key comes from your 24 words: make or restore them first (round trip, step 1)');
    return sdk.TabKey.fromSeedWordsAt(S.words.join(' '), OWNER_INDEX);
  }
  function myOwner() {
    const k = nameKey();
    try {
      return sdk.checksumAddress(k.address());
    } finally {
      if (k.free) k.free();
    }
  }

  const fmtTime = (unix) => new Date(unix * 1000).toISOString().slice(0, 10);
  const short = (h) => `${h.slice(0, 10)}…${h.slice(-6)}`;

  /** Sends one signed item to the executor; a refusal is said in words with its code. */
  async function send(item, out) {
    try {
      return await viaExecutor(item, out);
    } catch (e) {
      const r = refusalOf(e);
      if (!r) throw e;
      throw new Error(`not done: ${r.words} (${r.code})`);
    }
  }

  async function sunriseHolder(lh) {
    const [on, s] = await Promise.all([bool(SEL.inSunrise), reg(SEL.ensSource)]);
    if (!on) return null;
    const src = addrOf(word(s, 0));
    if (src === ZERO_ADDR) return null;
    const o = addrOf(word(await call(src, SEL.ownerOfLabel + lh.slice(2)), 0));
    return o === ZERO_ADDR ? null : sdk.checksumAddress(o);
  }

  /** Your short p00l address's hash (the pool wallet's registry fields) and whether its key is
   * published in the key registry the names registry checks. */
  async function myHash() {
    const pools = await poolsOpen();
    const { fields } = await pools.ask({ cmd: 'myShort', name: 'me' });
    const kr = sdk.checksumAddress(addrOf(word(await reg(SEL.keyRegistry), 0)));
    if (cfg.keyRegistry && sdk.checksumAddress(cfg.keyRegistry) !== kr) {
      throw new Error(`not claimed: the site's key registry ${sdk.checksumAddress(cfg.keyRegistry)} is not the one the names registry checks (${kr}); the house executor publishes to the site's`);
    }
    const at = BigInt(await call(kr, SEL.publishedAt + fields.addrHash.slice(2)));
    return { pools, addrHash: fields.addrHash.toLowerCase(), published: at !== 0n, kr };
  }

  // ---- show
  /** A held, active name of the visitor's that pays nobody: its records were set before it came to
   * this key (void), or are empty (cleared on the transfer). Its row asks for the records. */
  const needsRecords = (n) => n.active && (n.void === true || emptyRecord(n.rec));

  function row(n) {
    const tr = el('tr');
    const state = !n.rec.owner || n.rec.owner === ZERO_ADDR ? 'not claimed' : !n.active ? 'expired' : needsRecords(n) ? 'active, no payment address' : 'active';
    tr.append(el('td', `${n.label}.${main}`), el('td', state), el('td', n.rec.expires ? fmtTime(n.rec.expires) : '-', { class: 'n' }),
      el('td', String(n.rec.nonce), { class: 'n' }), el('td', String(n.rec.generation), { class: 'n' }));
    const act = el('td');
    if (n.rec.owner !== ZERO_ADDR) {
      act.append(el('button', 'renew', { type: 'button', 'data-op': 'renew', 'data-label': n.label }));
      // Update and transfer need an unexpired name (the registry's rule); renew has its grace.
      // A name that came with no payment address of its owner's: its update says what it is for.
      if (n.active) {
        act.append(el('button', needsRecords(n) ? SET_RECORDS : 'update', { type: 'button', 'data-op': 'update', 'data-label': n.label }),
          el('button', 'transfer', { type: 'button', 'data-op': 'transfer', 'data-label': n.label }));
      }
      act.append(el('button', 'release', { type: 'button', 'data-op': 'release', 'data-label': n.label }));
    }
    tr.append(act);
    return tr;
  }

  /** The table of the visitor's names, from `mine` (no log read): each record read again, at
   * once, and kept when the name key holds it. `fresh`: records already read (a claim's, a
   * renewal's), used as they are. So a claim, a renewal or a release shows in the table at once,
   * without "read my names". */
  async function drawMine(fresh = []) {
    const owner = myOwner().toLowerCase();
    const got = new Map(fresh.map((n) => [n.label, n]));
    const all = await Promise.all([...mine].map(([label, lh]) => got.get(label) || readName(ctx, net, label, lh)));
    const rows = all.filter((n) => n.rec.owner === owner);
    // Whether each came with its previous owner's records (2026-12-09); a read that fails leaves
    // the row as it was (the update box reads it again).
    await Promise.all(rows.filter((n) => n.active && n.void === undefined).map((n) => checkVoid(ctx, net, n).catch(() => {})));
    $('names-mine').querySelector('tbody').replaceChildren(...rows.map(row));
    $('names-mine').hidden = rows.length === 0;
    return rows;
  }

  /** The visitor's names: Claimed and Transferred logs to the name key (from names.fromBlock),
   * and the names this tab claimed, each read again from recordOf; only those the key owns now.
   * One read at a time: a press (or the view opening again) while one runs waits for that one
   * and writes nothing more, so its lines show once. */
  let reading = null;
  function readMine(out) {
    if (!reading) reading = readMineOnce(out).finally(() => { reading = null; });
    return reading;
  }
  async function readMineOnce(out) {
    const owner = myOwner();
    const topicOwner = '0x' + owner.slice(2).toLowerCase().padStart(64, '0');
    if (N.fromBlock !== undefined && getLogsChunked) {
      const from = Number(N.fromBlock);
      const claimed = await getLogsChunked({ address: net.registry, topics: [SEL.Claimed, null, topicOwner] }, from);
      for (const l of claimed) mine.set(claimedLabel(l.data), l.topics[1].toLowerCase());
      const moved = await getLogsChunked({ address: net.registry, topics: [SEL.Transferred, null, topicOwner] }, from);
      for (const l of moved) {
        const lh = l.topics[1].toLowerCase();
        if ([...mine.values()].includes(lh)) continue;
        const c = await getLogsChunked({ address: net.registry, topics: [SEL.Claimed, lh] }, from);
        if (c.length) mine.set(claimedLabel(c[c.length - 1].data), lh);
      }
      out(`read the registry's logs from block ${from}: ${mine.size} name${mine.size === 1 ? '' : 's'} ever claimed by or moved to your name key ${owner}`);
    } else {
      out('this build\'s config has no names.fromBlock, so the registry\'s logs are not read: your names below are the ones this tab claimed or looked up; look yours up by name');
    }
    const rows = await drawMine();
    out(rows.length ? `${rows.length} of them held by your name key now` : 'no name held by your name key yet');
    for (const n of rows.filter(needsRecords)) out(`${n.label}.${main} has no payment address of yours yet (it came to your name key by a transfer, or its records were cleared): ${SET_RECORDS} with its "${SET_RECORDS}" button`);
    out(`your name key, to give to someone who transfers a name to you: ${owner}`);
    return rows;
  }

  async function lookUp(text, out) {
    const { label, lh } = labelOf(text, endings, sdk);
    const n = await readName(ctx, net, label, lh);
    const r = n.rec;
    if (r.owner === ZERO_ADDR) {
      const [avail, res, holder] = await Promise.all([bool(SEL.available + lh.slice(2)), bool(SEL.reserved + lh.slice(2)), sunriseHolder(lh)]);
      out(`${label}.${main}: not claimed${res ? '; reserved by the registry' : ''}${holder ? `; held during the sunrise for the holder of ${label}.eth (${holder})` : ''}${avail && !res && !holder ? '; free to claim with an invite code' : ''}`);
      return n;
    }
    const me = myOwner().toLowerCase();
    if (r.owner === me) mine.set(label, lh);
    // A failed read leaves n.void unknown: the lookup still answers, but offers nothing to pay.
    let unread = null;
    if (n.active) await checkVoid(ctx, net, n).catch((e) => { unread = e.message || String(e); });
    out(`${label}.${main}: ${n.active ? 'active' : 'expired'}, owner ${sdk.checksumAddress(r.owner)}${r.owner === me ? ' (your name key)' : ''}, until ${fmtTime(r.expires)}`);
    out(`  nonce ${r.nonce}, generation ${r.generation}`);
    if (n.void) {
      // 2026-12-09: the values are the previous owner's; none is shown, nothing pays them.
      out(`  no payment address: ${label}.${main} ${OWNER_CHANGED.replace('; nothing sent', '')} (the records it holds were set by its previous owner)`);
    } else if (emptyRecord(r)) {
      out('  no payment address: its records are empty');
    } else {
      out(`  p00l address hash ${r.p00lAddrHash === ZERO32 ? 'none' : short(r.p00lAddrHash)}${r.extHash !== ZERO32 ? ', with a Zcash address or resolver reference' : ''}`);
    }
    if (unread) out(`  whether it changed owner was not read (${unread}): not offered to pay; look it up again`);
    if (n.active && n.void === false && r.p00lAddrHash !== ZERO32) out(`  payable in the p00ls by name: "send to" ${label}.${main}`);
    if (n.active && r.owner === me && needsRecords(n)) out(`  ${SET_RECORDS}: press "${SET_RECORDS}" on its row in "mine" (your p00l address: p00l mine)`);
    const note = lookalikeNote(label, `${label}.${main}`);
    if (note) out(`  note: ${note}`);
    return n;
  }

  /** The record after a mined intent, read until it shows the change (`done(n)`): the site's RPC
   * may answer "latest" from a node a block behind the receipt's, and a stale read would show the
   * old record (no owner, a 1970 expiry) and drop the name from the table. Five tries, 1.5 s
   * apart; the last read is returned either way. */
  async function readAfter(label, lh, done) {
    let n = await readName(ctx, net, label, lh);
    for (let i = 0; i < 4 && !done(n); i++) {
      await new Promise((r) => setTimeout(r, ctx.retryMs ?? 1500));
      n = await readName(ctx, net, label, lh);
    }
    return n;
  }

  // ---- claim
  const PUB = { label: null };
  async function claim(out, { publish = false } = {}) {
    const { label, lh } = labelOf($('i-nlabel').value, endings, sdk);
    const why = claimable(label);
    if (why) throw new Error(why);
    const code = codeIn($('i-ncode').value);
    if (!code) throw new Error('a claim needs your invite code (one name per invite code)');
    // The registry's four reads at once (each a round trip over Tor), then the checks in order.
    const [n, avail, res, holder] = await Promise.all([readName(ctx, net, label, lh), bool(SEL.available + lh.slice(2)), bool(SEL.reserved + lh.slice(2)), sunriseHolder(lh)]);
    if (n.active) throw new Error(`${label}.${main} is taken (owner ${sdk.checksumAddress(n.rec.owner)})`);
    if (!avail) throw new Error(`${label}.${main} is in its 30 days of grace: its owner may still renew it`);
    if (res) throw new Error(`${label}.${main} is reserved by the registry`);
    if (holder) throw new Error(`${label}.${main} is held during the sunrise for the holder of ${label}.eth (${holder}): they claim it with the sunrise below`);
    const h = await myHash();
    if (!h.published) {
      if (!publish) {
        PUB.label = label;
        $('b-npub').hidden = false;
        out(`your p00l key is not published in the key registry ${h.kr} yet, and ${label}.${main} cannot point at your short p00l address until it is. Publish it first: free, signed by your 0x for p00ls (index 1 of your words), sent by the house executor. Press "publish my p00l key, then claim".`);
        return null;
      }
      await h.pools.registerKey(out);
    }
    const key = nameKey();
    try {
      const item = claimItem(sdk, key, net, { label, p00lAddrHash: h.addrHash, nonce: n.rec.nonce + 1, deadline: await deadline(1800), code });
      out(`signed by ${item.message.owner} (your name key, index ${OWNER_INDEX} of your words): Claim ${label}, nonce ${item.message.nonce}`);
      const rc = await send(item, out);
      mine.set(label, lh);
      const me = item.message.owner.toLowerCase();
      const after = await readAfter(label, lh, (x) => x.rec.owner === me && x.rec.generation > n.rec.generation);
      out(`claimed ${label}.${main} for your name key, until ${fmtTime(after.rec.expires)} (generation ${after.rec.generation}): ${rc.transactionHash}`);
      $('b-npub').hidden = true;
      await drawMine([after]);
      return after;
    } finally {
      if (key.free) key.free();
    }
  }

  // ---- renew, release
  const ARMED = { release: null };
  async function ownerOp(op, label, out) {
    const lh = sdk.namesLabelhash(label);
    const n = await readName(ctx, net, label, lh);
    const me = myOwner().toLowerCase();
    if (n.rec.owner !== me) throw new Error(`${label}.${main} is not held by your name key`);
    if (op === 'release' && ARMED.release !== label) {
      ARMED.release = label;
      out(`release ${label}.${main}? It stops pointing at your p00l address and anyone with an invite code may claim it. Press release again to confirm.`);
      return null;
    }
    ARMED.release = null;
    const key = nameKey();
    try {
      const item = ownerItem(sdk, key, net, op, { label, generation: n.rec.generation, nonce: n.rec.nonce + 1, deadline: await deadline(1800) });
      out(`signed by your name key: ${op === 'renew' ? 'Renew' : 'Release'} ${label}, generation ${item.message.generation}, nonce ${item.message.nonce}`);
      const rc = await send(item, out);
      const after = await readAfter(label, lh, (x) => x.rec.nonce > n.rec.nonce);
      out(op === 'renew' ? `renewed ${label}.${main} until ${fmtTime(after.rec.expires)}: ${rc.transactionHash}` : `released ${label}.${main}: ${rc.transactionHash}`);
      if (op === 'release') mine.delete(label);
      await drawMine(op === 'release' ? [] : [after]);
      return after;
    } finally {
      if (key.free) key.free();
    }
  }

  // ---- update and transfer (a row's buttons open the edit box under the table)
  /** The record's writable fields now: its stored ones and the RecordSet event's bytes, checked
   * against its extHash (the CLI's name::fields_of). */
  async function readFields(n) {
    let z = '0x';
    let r = '0x';
    // Records set before the name came to this key are the previous owner's: an update starts
    // from empty fields, so none of them is signed again by the new owner (2026-12-09).
    if (n.void === undefined && n.active) await checkVoid(ctx, net, n);
    if (n.void) return { p00lAddrHash: ZERO32, zcashShielded: '0x', resolverRef: '0x', evmOptIn: ZERO_ADDR };
    if (n.rec.extHash !== ZERO32) {
      const filter = { address: net.registry, topics: [SEL.RecordSet, n.lh], fromBlock: '0x' + n.rec.updatedBlock.toString(16), toBlock: '0x' + n.rec.updatedBlock.toString(16) };
      const logs = getLogs ? await getLogs(filter) : await getLogsChunked({ address: net.registry, topics: [SEL.RecordSet, n.lh] }, n.rec.updatedBlock);
      const l = logs.filter((x) => Number(x.blockNumber ?? n.rec.updatedBlock) === n.rec.updatedBlock).at(-1);
      if (!l) throw new Error('the record\'s RecordSet event is not in its block: not changed');
      ({ zcashShielded: z, resolverRef: r } = recordSetBytes(l.data));
    }
    if (extHashOf(sdk, z, r) !== n.rec.extHash) throw new Error('the record\'s event does not hash to its extHash (a lying RPC?): not changed');
    return { p00lAddrHash: n.rec.p00lAddrHash, zcashShielded: z, resolverRef: r, evmOptIn: n.rec.evmOptIn };
  }
  const shownFields = (f) => {
    const ref = (() => {
      try {
        return refDecode(f.resolverRef);
      } catch {
        return {};
      }
    })();
    const z = f.zcashShielded === '0x' ? 'none' : new TextDecoder().decode(Uint8Array.from(f.zcashShielded.slice(2).match(/../g).map((h) => parseInt(h, 16))));
    return `now: p00l ${f.p00lAddrHash === ZERO32 ? 'none' : short(f.p00lAddrHash)} · zcash ${z.length > 24 ? `${z.slice(0, 14)}…${z.slice(-6)}` : z} · zcash-transparent ${ref.zcashTransparent || 'none'} · evm ${f.evmOptIn === ZERO_ADDR ? 'none' : sdk.checksumAddress(f.evmOptIn)} · resolver ${ref.resolverUrl || 'none'}`;
  };

  const EDIT = { op: null, label: null, armed: null };
  async function editOpen(op, label, out) {
    const lh = sdk.namesLabelhash(label);
    const n = await readName(ctx, net, label, lh);
    if (n.rec.owner !== myOwner().toLowerCase() || !n.active) throw new Error(`${label}.${main} is not an active name of your name key`);
    Object.assign(EDIT, { op, label, armed: null });
    $('names-edit').hidden = false;
    $('ne-update').hidden = op !== 'update';
    $('ne-transfer').hidden = op !== 'transfer';
    $('ne-title').textContent = op === 'update' ? `update ${label}.${main}: one field of its record` : `transfer ${label}.${main} to another name key`;
    $('b-nesend').textContent = 'sign and send';
    if (op === 'update') {
      editField();
      $('ne-now').textContent = shownFields(await readFields(n));
    } else {
      $('ne-now').textContent = 'The new owner\'s name key holds it then: your words can no longer update, renew or release it. Its payment records are cleared in the same step: payments to it stop until its new owner sets theirs.';
    }
    out(`${op} ${label}.${main}: fill in the box under your names, then press "sign and send"`);
    return n;
  }
  function editField() {
    EDIT.armed = null;
    $('b-nesend').textContent = 'sign and send';
    $('i-nevalue').placeholder = RECORD_FIELDS[$('i-nefield').value] || '';
  }
  function editClose() {
    Object.assign(EDIT, { op: null, label: null, armed: null });
    $('names-edit').hidden = true;
  }

  async function editSend(out) {
    const { op, label } = EDIT;
    if (!op) throw new Error('press update or transfer on one of your names first');
    const lh = sdk.namesLabelhash(label);
    const n = await readName(ctx, net, label, lh);
    const me = myOwner();
    if (n.rec.owner !== me.toLowerCase() || !n.active) throw new Error(`${label}.${main} is not an active name of your name key`);
    let item;
    let said;
    const key = nameKey();
    try {
      const tail = { label, generation: n.rec.generation, nonce: n.rec.nonce + 1, deadline: await deadline(1800) };
      if (op === 'transfer') {
        const to = $('i-neto').value.trim();
        const own = [0, 1].map((i) => {
          const k = sdk.TabKey.fromSeedWordsAt(S.words.join(' '), i);
          try {
            return [i, k.address()];
          } finally {
            if (k.free) k.free();
          }
        });
        const why = newOwnerWhy(to, me, own);
        if (why) throw new Error(why);
        const ask = `transfer ${label}.${main} to ${sdk.checksumAddress(to)}? That key then holds it: your words can no longer update, renew or release it. Press "sign and send" again to confirm.`;
        if (EDIT.armed !== ask) {
          EDIT.armed = ask;
          $('b-nesend').textContent = 'sign and send: confirm';
          out(ask);
          return null;
        }
        // 2026-12-09: the records cleared first (an empty update at nonce + 1), then the transfer.
        item = transferItem(sdk, key, net, { ...tail, nonce: n.rec.nonce + 2, newOwner: to });
        said = `Clear the payment records of ${label}, then transfer it to ${item.message.newOwner}`;
      } else {
        const field = $('i-nefield').value;
        const value = $('i-nevalue').value;
        const cur = await readFields(n);
        const mineP00l = field === 'p00l';
        const h = mineP00l ? await myHash() : null;
        const { f, warn } = setField(cur, field, value, h && h.addrHash);
        if (f.p00lAddrHash !== ZERO32 && f.p00lAddrHash !== cur.p00lAddrHash) {
          const published = h && f.p00lAddrHash === h.addrHash ? h.published : BigInt(await call(h ? h.kr : sdk.checksumAddress(addrOf(word(await reg(SEL.keyRegistry), 0))), SEL.publishedAt + f.p00lAddrHash.slice(2))) !== 0n;
          if (!published) throw new Error('the key of that p00l address is not published in the key registry: publish yours first (claim a name, or "register" in the p00ls), then set it');
        }
        const v = value.trim() && value.trim().toLowerCase() !== 'none' ? value.trim() : 'nothing (cleared)';
        const ask = `set ${label}.${main}'s ${field} to ${v}?${warn ? ` ${warn}.` : ''} Press "sign and send" again to confirm.`;
        if (EDIT.armed !== ask) {
          EDIT.armed = ask;
          $('b-nesend').textContent = 'sign and send: confirm';
          out(ask);
          return null;
        }
        item = ownerItem(sdk, key, net, 'update', { ...tail, ...f });
        said = `Update ${label} (${field})`;
      }
    } finally {
      if (key.free) key.free();
    }
    EDIT.armed = null;
    out(`signed by your name key: ${said}, generation ${item.message.generation}, nonce ${item.message.nonce}`);
    const rc = await send(item, out);
    const after = await readAfter(label, lh, (x) => x.rec.nonce > n.rec.nonce);
    out(op === 'transfer' ? `transferred ${label}.${main} to ${item.message.newOwner}: ${rc.transactionHash}` : `updated ${label}.${main}: ${rc.transactionHash}`);
    if (op === 'transfer') mine.delete(label);
    editClose();
    await drawMine(op === 'transfer' ? [] : [after]);
    return after;
  }

  // ---- the sunrise: the holder of LABEL.eth signs in their own wallet
  let sun = null;
  async function sunrisePrepare(out) {
    const { label, lh } = labelOf($('i-slabel').value, endings, sdk);
    const holder = await sunriseHolder(lh);
    if (!holder) throw new Error(`${label}: no sunrise for it now (the sunrise is over, or no one holds ${label}.eth by the registry's ENS source)`);
    const n = await readName(ctx, net, label, lh);
    if (n.active) throw new Error(`${label}.${main} is taken (owner ${sdk.checksumAddress(n.rec.owner)})`);
    const owner = myOwner();
    const ensDeadline = await deadline(3600);
    const r = sunriseRequest(sdk, net, { label, owner, nonce: n.rec.nonce + 1, deadline: ensDeadline });
    sun = { label, lh, owner, nonce: n.rec.nonce + 1, ensDeadline, digest: r.digest, holder };
    $('s-typed').textContent = JSON.stringify(JSON.parse(r.typedData), null, 1);
    $('s-typed-box').hidden = false;
    out(`the holder of ${label}.eth is ${holder}. They sign this typed data (eth_signTypedData_v4) in their own wallet within the hour: it names your name key ${owner} for the claim at nonce ${sun.nonce}. Paste their signature below.`);
    return sun;
  }

  async function sunriseSend(out) {
    if (!sun) throw new Error('prepare the holder\'s signature first');
    const sig = $('i-ssig').value.trim();
    if (!/^0x[0-9a-fA-F]{130}$/.test(sig)) throw new Error('the holder\'s signature: 0x and 130 hex characters (65 bytes)');
    let who;
    try {
      who = sdk.recover(sun.digest, sig);
    } catch (e) {
      throw new Error(`the holder's signature does not read (${e.message || e})`);
    }
    if (who.toLowerCase() !== sun.holder.toLowerCase()) throw new Error(`that signature is by ${who}, not by the holder of ${sun.label}.eth (${sun.holder}): not sent`);
    const code = codeIn($('i-ncode').value);
    if (!code) throw new Error('a sunrise claim needs your invite code too');
    const n = await readName(ctx, net, sun.label, sun.lh);
    if (n.rec.nonce + 1 !== sun.nonce) throw new Error('the record moved on since the holder signed: prepare again');
    const h = await myHash();
    if (!h.published) throw new Error('your p00l key is not published in the key registry yet: claim a name above to be offered the publication, or publish it under p00ls, then send the sunrise claim');
    const key = nameKey();
    try {
      const item = claimItem(sdk, key, net, { label: sun.label, p00lAddrHash: h.addrHash, nonce: sun.nonce, deadline: await deadline(1800), code }, { deadline: sun.ensDeadline, sig: sig.toLowerCase() });
      out(`signed by your name key: Claim ${sun.label} (sunrise), with the holder's signature`);
      const rc = await send(item, out);
      mine.set(sun.label, sun.lh);
      out(`claimed ${sun.label}.${main} in the sunrise: ${rc.transactionHash}`);
      await drawMine([]);
      sun = null;
      $('s-typed-box').hidden = true;
      return rc;
    } finally {
      if (key.free) key.free();
    }
  }

  async function bMine() {
    // lines() empties the log: only for a read that starts now, not one already on its way.
    return reading || readMine(lines('names-out'));
  }
  async function bLook() {
    return lookUp($('i-nlook').value, lines('names-out'));
  }
  // One claim at a time: a second press while one is in flight waits for it (no second signature).
  let claiming = null;
  function once(run) {
    if (claiming) {
      lines('names-out')('a claim is already on its way: waiting for it');
      return claiming;
    }
    claiming = run().finally(() => { claiming = null; });
    return claiming;
  }
  async function bClaim() {
    return once(() => claim(lines('names-out')));
  }
  async function bPublishClaim() {
    return once(() => {
      const out = lines('names-out');
      if (PUB.label) $('i-nlabel').value = PUB.label;
      return claim(out, { publish: true });
    });
  }
  async function bRow(e) {
    const b = e.target.closest('button[data-op]');
    if (!b) return null;
    if (b.dataset.op === 'update' || b.dataset.op === 'transfer') return editOpen(b.dataset.op, b.dataset.label, lines('names-out'));
    return ownerOp(b.dataset.op, b.dataset.label, lines('names-out'));
  }
  // One update or transfer at a time, as a claim.
  let editing = null;
  async function bEditSend() {
    if (editing) return editing;
    editing = editSend(lines('names-out')).finally(() => { editing = null; });
    return editing;
  }
  async function bEditCancel() {
    editClose();
    lines('names-out')('nothing signed');
  }
  async function bEditField() {
    editField();
  }
  async function bSunPrep() {
    return sunrisePrepare(lines('names-out'));
  }
  async function bSunSend() {
    return sunriseSend(lines('names-out'));
  }
  async function bSunCopy() {
    await navigator.clipboard.writeText($('s-typed').textContent);
    lines('names-out')('copied the typed data for the holder\'s wallet');
  }

  $('names-net').textContent = `${cfg.stage} · the P00rNameRegistry ${net.registry} on chain ${cfg.chainId} · endings ${endings.map((e) => `.${e}`).join(', ')} · test network names with no value · sent by the house executor, so you need no ETH`;
  return { readMine, drawMine, lookUp, claim, ownerOp, editOpen, editSend, sunrisePrepare, sunriseSend, myOwner, net, endings, buttons: { bMine, bLook, bClaim, bPublishClaim, bRow, bEditSend, bEditCancel, bEditField, bSunPrep, bSunSend, bSunCopy } };
}
