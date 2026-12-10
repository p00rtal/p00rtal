# audit-fable, area NAMES: "a name transfer voids/clears its payment records" (commit 2638e71e7)

Date 2026-12-09. Stage: private testnet (the registry live on 84532 is the older build: a transfer
keeps the record's values; the build in the tree clears them, for the next deploy). Blind review:
formed from the code, the commit's own diff and message; no earlier audit report read.

## What was reviewed

| Part | Files, functions |
|---|---|
| Contract | `contracts/src/names/P00rNameRegistry.sol` whole: `claim`, `claimSunrise`, `update`, `renew`, `transfer`, `release`, `_claim`, `_set`, `_clearRecords`, `_active`, `_auth`, `_checkNonce`, `_signedBy`, `_ecdsaBy`; OpenZeppelin `ECDSA.tryRecover`, `SignatureChecker.isValidERC1271SignatureNow` as used |
| Contract tests | `contracts/test/names/P00rNameRegistry.t.sol` (`test_transfer`, helpers), `NamesInvariants.t.sol` (handler, `invariant_transferClearsRecords`) |
| SDK | `crates/p00r-sdk/src/resolve.rs` whole (`finish`, `set_filter`, `void_by_transfers`, `Resolution::{value, pay_to, targets, addr, transfers_filter, apply_transfers}`, `Resolver::resolve`, decoders); `names.rs` digests, `ext_hash` |
| WASM | `crates/p00r-sdk-wasm/src/resolve.rs` whole (`start`, `logs_filter`, `finish`, `resolution_json`, `resolution_of`, `pay_to`, `addr`) |
| Worker intake | `crates/p00r-worker/src/intentapi.rs`: `parse_name`, `signature`, `check_name`, the change's test |
| Worker executor | `crates/p00r-worker/src/names.rs`: `NameIntent::{clears, clear_digest, clear_calldata, first_nonce, verify, verify_with, to_json, from_json}`, `erc1271_ok`, `send_queued`, `send_one`; `executor.rs` `names`; `rpc.rs` `send`; `evmkey.rs` `recover` |
| Worker resolver | `crates/p00r-worker/src/nameresolver.rs`: `records_void`, `EvmNames::{record_set, transfers_since}`, `handle`, `live`, `pay`, `delegate`, `hand_out` |
| CLI | `crates/p00r-cli/src/name.rs`: `record`, `set_of`, `transfers_since`, `transferred_logs`, `records_void`, `show`, `KitRpc`, `resolve_name`, `transfer_body`, `transfer_clear_body`, `fields_of`, `set_field`, `check_pay`; `main.rs` `name transfer`, `name set`, `name show`, `name receive-address`, `pay` |
| Web | `web/app/names.js`: `transferItem`, `voidBy`, `logsFrom`, `checkVoid`, `payHash`, `resolveName`, `readName`, the view's `row`, `drawMine`, lookup, `readFields`, transfer; `app.js` `getLogsChunked`, `scanLogs`, `gnGo`; `pools.js` `recipient`'s name branch; `names-resolve-example.mjs` |

## Invariants

| | Verdict | How it was checked |
|---|---|---|
| **N1** no payment to a previous owner | **Broken** (F-NAMES-01, F-NAMES-02; F-NAMES-03 and F-NAMES-04 are its weaker forms) | By execution: a model of the registry (both builds) behind the SDK's `Resolver` over transfer, renewals, a second transfer, a transfer back, set / transfer / set in one block, reversed logs, a missing `RecordSet`, release and a new claim (`holds_*` tests pass: on complete, consistent logs the rule holds on both builds). Then the failures: the CLI's update path (run), lagging / empty log answers in SDK, CLI and app (run), the `Pending` surface (run), the resolver's one-time receivers (run, private copy). |
| **N2** only the owner clears / transfers | **Holds** for what was tried | By execution in a private copy of the worker (`audit_fable_names_clear_sig_is_the_owners_empty_update_at_the_nonce_before`): a `clearSig` over another label, generation, deadline, nonce (the transfer's own, two below), chain or registry, over a non-empty update (p00l address, public 0x, extHash), the transfer's own signature, a renewal's signature, a high-s twin, junk / empty / null bytes are all `bad_signature`; extra keys `bad_message`; v 0/1 is taken and queued as 27/28; the queued clear's calldata is `update(lh, empty fields, nonce − 1, deadline, clearSig)`; a stranger's transfer with the owner's captured clear is refused. On the contract (forge, run): an `Update` signature is not a `Transfer` and the reverse, another new owner, another nonce, high s, v 0/1, an expired name: all refused, record untouched; ERC-1271 by the magic value exactly, read at the call. The executor's send path: by reading only. |
| **N3** nonce order | **Holds** (reading; contract part run) | The record at `n`: the CLI (`main.rs:891`, `name.rs:417-426`) and the app (`names.js` `transferItem`, call site `nonce: n.rec.nonce + 2`) sign the clear (`Update`, empty) at `n + 1` and the `Transfer` at `n + 2`. The contract takes exactly `nonce + 1` per call, so clear then transfer is the only order; the intake requires the clear's nonce to be the record's next (`check_name`), the executor the same (`send_one`). "nonce + 2" is the transfer's nonce and is right. On the next build a client that still sends the clear works: `update` (empty) at `n + 1`, `transfer` at `n + 2`, two empty `RecordSet`s (forge test, run). An intent of the same owner landing between: the pair is dropped unless the record is empty at the clear's nonce, in which case the transfer the owner signed is sent alone. Resume, double-send, stuck: by reading `send_one`; see the notes below. |
| **N4** contract `transfer()` (next deploy) | **Holds**; its invariant test is weaker than it reads (F-NAMES-05, Info) | Forge, run: `contracts/test/audit-fable/names/NamesTransferAudit.t.sol` (4 tests) plus the existing 29 of `P00rNameRegistryTest`; two mutants of `_clearRecords` in a private copy. `transfer` clears the three stored fields (the Zcash address and resolver reference live only in `extHash`), sets `updatedBlock`, emits `Transferred` then an empty `RecordSet` at the same nonce from the registry; refused calls leave the record byte for byte; an expired name (grace included) cannot be transferred; a transfer signed under an earlier claim is dead. |

## Findings

| Id | Severity | One line | Reproducer | Run |
|---|---|---|---|---|
| F-NAMES-01 | High | `p00r name set` on a transferred (void) name starts from the previous owner's values and signs them again; every reader then pays them. `name show`'s own next step does it for the Zcash address | `crates/p00r-cli/tests/audit_fable_names.rs` `finding_01_*`; `crates/p00r-sdk/tests/audit_fable_names.rs` `finding_01_*` | yes |
| F-NAMES-02 | Medium | The void rule needs a `Transferred` log to be found: a head one block behind the record read, or an empty `eth_getLogs` answer, reads as "not transferred" and pays the previous owner (SDK, WASM, CLI, app; worker resolver by reading) | SDK and CLI tests `finding_02_*`; `web/app/audit_fable_names.test.mjs` | yes (worker: reasoned) |
| F-NAMES-03 | Low | A `Pending` resolution still carries the record's values in its public fields and in the WASM JSON; only the choosers refuse | SDK test `finding_03_*`; CLI test `finding_03_*` (WASM binding, native) | yes |
| F-NAMES-04 | Low | The worker's resolver hands out one-time receivers for the delegated address after the record moved to another address, and for a void / empty record (`receive` disagrees with `pay`) | `docs/records/audit-fable/repro/audit_fable_names_worker_resolver.rs` | yes (private copy) |
| F-NAMES-05 | Info | `invariant_transferClearsRecords` passes when `transfer()` keeps the p00l address, the public 0x and the block (the handler never sets them, never rolls); `test_transfer` catches it | `docs/records/audit-fable/repro/audit_fable_names_transfer_mutant.md` | yes (private copy) |

## Notes that are not findings

Observed by a run:

- **An EOA that names itself as `signer` is refused** (`intentapi.rs:1536`: in the arm where the
  named key equals the recovered one, a non-claim intent's `owner` stays 0, so `check_name` answers
  `not_owner`). Liveness only; no client sends `signer` for an EOA. In the intake reproducer's last
  block.
- **A nonce word wider than 32 bits is not refused by the kit**: `decode_transferred` reads
  `2^32 + 1` as 1 (alloy's decode does not validate). Only a forged log has one; the registry's
  nonce is a `uint32`. In `holds_foreign_and_malformed_logs_do_not_unvoid`.

Checked, not confirmed (by reading unless said):

- **Readers pick the set's `RecordSet` differently**: the SDK takes the last one whose fields are
  the record's and whose nonce is not above it; the CLI, the worker and the app take the block's
  last. On logs as the registry emits them (either build) these are the same log; no sequence found
  where they differ. With a block's logs reversed the SDK gives either nothing or the current
  owner's values (run).
- **Nonce equality by coincidence**: a `RecordSet` of the registry at the record's nonce exists only
  if the latest intent set the record, so neither the old nor the new owner can craft "clean" from
  older values. The only way to "clean" old values is to sign them again (F-NAMES-01).
- **Events of another contract**: every reader's filter names the registry address and the label
  topic (SDK trait contract, CLI `set_of` / `transferred_logs`, worker `evm.logs(registry, ..)`,
  app `checkVoid`); the test stand-ins assert the address.
- **A transfer to oneself, or back** (alice, bob, alice) on the live build: alice's own old values
  are void until she sets again. The safe side; a usability cost only.
- **The clear and the transfer are two transactions.** A `clearSig` is a complete `Update`
  authorisation that anyone holding the intent body can send to the registry directly; the worst
  outcome is the one the owner signed (records emptied at that nonce) without the transfer
  following (deadline passed, the executor stopped). The owner still holds the name and sets again.
- **`send_one` resume**: `clear_done` is "record empty at the clear's nonce". If another of the
  owner's intents (a renewal) took that nonce while the record was already empty, the transfer the
  owner signed is sent alone: nothing unsigned happens. A send that times out and is mined later is
  reported as dropped ("a later intent won") though it landed: reporting, and older than this
  change. For an ERC-1271 owner whose answer for the clear's digest changes after the clear landed,
  `verify_with` drops the intent with the records cleared and the name not moved. None run: the
  executor needs a chain (`names_it.rs` on anvil was not run).
- **ERC-1271 off chain vs on chain**: `erc1271_ok` is an `eth_call` (no gas cap of its own) decoded
  as `bytes4`; the registry compares the whole 32-byte word. A difference can only make the
  executor's estimate revert (kept, then dropped at the deadline), never send what the contract
  refuses.
- **`getLogsChunked`** re-reads the last 12 blocks each time; a deeper reorg would leave stale
  cached logs. Not tested.

## Not covered

- The executor's `send_one` against a chain (anvil end to end), and the whole flow on the live
  registry: no network, no boxes.
- The WASM binding in a browser; the app's screens beyond `names.js`'s exported functions and the
  diff of `app.js` / `pools.js` (read, not driven); `test-layout.mjs`, the browser and phone
  scenarios, `tools/names/names-cli-check.sh`: not run.
- Claims, the sunrise, vouchers, endings, the look-alike guard, `OneTimeReceiver*` and the sweeper:
  outside the change; read only where the transfer path touches them.
- The Python vector generators were not re-run; the SDK's `names` and `resolver` vector tests and
  `web/app/test-names.mjs` (21 checks) were run and pass.

## Tests added

| File | What | Command |
|---|---|---|
| `crates/p00r-sdk/tests/audit_fable_names.rs` | 5 tests: a registry model (both builds) behind `Resolver`; 2 `holds_*`, 3 `finding_*` | `cd crates/p00r-sdk && cargo test -j2 --locked --test audit_fable_names` |
| `crates/p00r-cli/tests/audit_fable_names.rs` | 3 `finding_*` tests over the CLI's `Transport` | `cd crates/p00r-cli && cargo test -j2 --locked --test audit_fable_names` |
| `web/app/audit_fable_names.test.mjs` | `checkVoid` / `payHash` with lagging reads | `node web/app/audit_fable_names.test.mjs <sdk node pkg>` |
| `contracts/test/audit-fable/names/NamesTransferAudit.t.sol` | 4 tests for N4, all pass | `cd contracts && FOUNDRY_PROFILE=names FOUNDRY_SRC=test/audit-fable/names FOUNDRY_TEST=test/audit-fable/names FOUNDRY_SCRIPT=test/audit-fable/names FOUNDRY_OUT=out/audit-fable-names FOUNDRY_CACHE_PATH=cache/audit-fable-names ../ops/forge-slot.sh forge test -j2 --offline -vv` |
| `docs/records/audit-fable/repro/audit_fable_names_worker_resolver.rs`, `…_worker_intake.rs` | test functions for the worker's private modules; run in the private copy | in the copy: `cargo test -j2 --locked --offline --bin p00r-worker audit_fable_names` |
| `docs/records/audit-fable/repro/audit_fable_names_transfer_mutant.md` | the two `_clearRecords` mutants and their results | in it |

Every test passes on the current code: `finding_*` tests assert the behaviour their finding
describes (they will fail once it is fixed, which is the signal to turn them around).

The Solidity test sits in its own folder so that it builds with the names profile alone (no STARK
verifier is compiled; the import closure was checked before building). Build outputs it left:
`contracts/out/audit-fable-names`, `contracts/cache/audit-fable-names` (both ignored by git). The
private worker copy was built into `crates/p00r-worker/target` to reuse its dependencies (one more
test binary there). No existing file was edited; nothing committed.
