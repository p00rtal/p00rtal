// audit-fable, area NAMES (2026-12-09): names.js `checkVoid` / `payHash` (what "send to NAME" pays)
// when the log reads lag the record read. Regression for F-NAMES-02 (fixed 2026-12-09;
// docs/records/audit-fable/FIXES.md): the void rule needs positive evidence, every intent after the
// record's set found as a Renewed up to the block the record was read at, so a lagging or empty
// eth_getLogs answer voids the values instead of paying the previous owner. No network.
//
//   node web/app/audit_fable_names.test.mjs <sdk node pkg>   (crates/p00r-sdk-wasm/build.sh OUT/node)
import { createRequire } from 'node:module';
import path from 'node:path';
import assert from 'node:assert/strict';
import * as names from './names.js';

const pkg = process.argv[2];
if (!pkg) throw new Error('usage: node web/app/audit_fable_names.test.mjs <sdk node pkg dir>');
const sdk = createRequire(import.meta.url)(path.resolve(pkg, 'p00r_sdk_wasm.js'));
const S = names.selectors(sdk);
const net = { chainId: 84532, registry: '0x' + '4e'.repeat(20) };
const w = (n) => BigInt(n).toString(16).padStart(64, '0');
const lh = sdk.keccak256('0x' + Buffer.from('alice').toString('hex'));
const P_ALICE = '0x' + 'aa'.repeat(32);
const ZERO32 = '0x' + '00'.repeat(32);
const ALICE = '0x' + 'a1'.repeat(20);
const BOB = '0x' + 'b0'.repeat(20);
const recordSet = { blockNumber: 1000, topics: [S.RecordSet, lh], data: '0x' + w(1) + P_ALICE.slice(2) + w(0) + w(160) + w(192) + w(0) + w(0) };

// The live build: alice claimed (nonce 1, block 1000, her p00l address), the name was transferred
// to bob (nonce 2, block 1050). The record still holds alice's p00l address.
const rec = { owner: BOB, expires: 2_000_000_000, nonce: 2, p00lAddrHash: P_ALICE, evmOptIn: '0x' + '00'.repeat(20), updatedBlock: 1000, generation: 1, extHash: ZERO32 };
const transferred = [recordSet, { blockNumber: 1050, topics: [S.Transferred, lh, '0x' + '00'.repeat(12) + BOB.slice(2)], data: '0x' + w(2) }];
// No transfer: alice renewed (nonce 2, block 1050).
const renewed = [recordSet, { blockNumber: 1050, topics: [S.Renewed, lh], data: '0x' + w(2_000_000_000) + w(2) }];
/** eth_getLogs of a backend that has indexed blocks up to `seen` (an honest answer for what it has). */
const getLogsAt = (chain, seen) => async (f) => {
  assert.equal(f.address, net.registry, 'the filter names the registry');
  const [a, b] = [parseInt(f.fromBlock, 16), parseInt(f.toBlock, 16)];
  return chain.filter((l) => l.blockNumber >= a && l.blockNumber <= b && l.blockNumber <= seen && l.topics[0] === f.topics[0] && l.topics[1] === f.topics[1])
    .map((l) => ({ ...l, blockNumber: '0x' + l.blockNumber.toString(16) }));
};
/** The name as readName leaves it; `block`: the block the record was read at (pools.js pins it). */
const name = (r, block) => ({ label: 'alice', lh, rec: { ...r }, active: true, ...(block === undefined ? {} : { block }) });
const paysNothing = (n) => assert.throws(() => names.payHash(n, 'alice.p00r'), /changed owner and has no payment address yet; nothing sent/);

// 1. Every read up to date: void, nothing paid.
let n = await names.checkVoid({ sdk, getLogs: getLogsAt(transferred, 1050), head: async () => 1050, logChunk: 200 }, net, name(rec, 1050));
assert.equal(n.void, true);
paysNothing(n);
console.log('PASS | up-to-date reads: alice.p00r pays nothing');

// 2. recordOf answered by a backend at the head (bob owns it, nonce 2), the block the reads are
//    pinned to one behind: no renewal explains nonce 2, void.
n = await names.checkVoid({ sdk, getLogs: getLogsAt(transferred, 1050), head: async () => 1049, logChunk: 200 }, net, name(rec, 1049));
assert.equal(n.void, true, 'a head behind the record read: void');
paysNothing(n);
n = await names.checkVoid({ sdk, getLogs: getLogsAt(transferred, 1050), head: async () => 1049, logChunk: 200 }, net, name(rec));
assert.equal(n.void, true, 'unpinned, the scan to a lagging head: void');
console.log('PASS | head one block behind the record read: "send to alice.p00r" pays nothing (F-NAMES-02 fixed)');

// 3. The head is right, but the log backend has not indexed the transfer's block yet and answers
//    an empty list for it (no error): void.
n = await names.checkVoid({ sdk, getLogs: getLogsAt(transferred, 1049), head: async () => 1050, logChunk: 200 }, net, name(rec, 1050));
assert.equal(n.void, true);
paysNothing(n);
console.log('PASS | an empty eth_getLogs answer for the transfer\'s block: pays nothing (F-NAMES-02 fixed)');

// 4. Neither log read answers anything (a p00l-only record): the set is unknown, void.
n = await names.checkVoid({ sdk, getLogs: async () => [], head: async () => 1050, logChunk: 200 }, net, name(rec, 1050));
assert.equal(n.void, true);
paysNothing(n);
console.log('PASS | two empty answers: pays nothing (F-NAMES-02 fixed)');

// 5. A renewal (no transfer): payable when its Renewed is found; void while the log backend is
//    behind it (the safe side: the payer tries again).
const alices = { ...rec, owner: ALICE };
n = await names.checkVoid({ sdk, getLogs: getLogsAt(renewed, 1050), head: async () => 1050, logChunk: 200 }, net, name(alices, 1050));
assert.equal([n.void, names.payHash(n, 'alice.p00r')].join(), [false, P_ALICE].join());
n = await names.checkVoid({ sdk, getLogs: getLogsAt(renewed, 1049), head: async () => 1050, logChunk: 200 }, net, name(alices, 1050));
assert.equal(n.void, true);
console.log('PASS | a renewal found pays its owner; the same renewal not yet indexed pays nothing');
