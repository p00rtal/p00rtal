# F-NAMES-02: the void rule reads "no `Transferred` log came back" as "nobody transferred": a lagging or empty `eth_getLogs` answer pays the previous owner

- **Severity:** Medium
- **Invariant broken:** N1, no payment to a previous owner (the rule fails open on missing logs).
- **Confidence:** confirmed by a run (SDK, CLI, app). The worker's resolver has the same code shape
  (`nameresolver.rs:187-234`); reasoned there, not run.
- **Affected:**
  - `crates/p00r-sdk/src/resolve.rs:290` (`void_by_transfers`), `:635` (`apply_transfers`), `:734` (`Pending` unless the set nonce is the record's)
  - `crates/p00r-cli/src/name.rs:248-258` (`transferred_logs`: its own `eth_blockNumber`), `:274` (`records_void`)
  - `crates/p00r-worker/src/nameresolver.rs:224-234` (`transfers_since`: its own `block_number`), `:187` (`records_void`)
  - `web/app/names.js:225` (`voidBy`), `:235-245` (`logsFrom`), `:250` (`checkVoid`); `web/app/pools.js:742-743` (record at `"latest"`, head from a second call); `web/app/app.js:312` (`getLogsChunked`: its own head)
  - `crates/p00r-sdk-wasm/src/resolve.rs:86` (`finish`: `transfers: []` is "clean")

## What happens

On the live registry a transferred name keeps its previous owner's values, and the only thing that
tells a reader so is a `Transferred` log. The rule is negative: the values are void **if a
`Transferred` at a higher nonce is found** between `updatedBlock` and the head. Any way the log is
not found yields "clean":

1. **A head behind the record read.** Every reader except the copyable JS example reads `recordOf`
   at `"latest"` and then asks `eth_blockNumber` separately to bound the scan (CLI
   `transferred_logs`, worker `transfers_since`, app `logsFrom` / `getLogsChunked`). Behind a
   load-balanced RPC (the app's `/rpc` upstream on 84532 is a public one) the two calls can be
   answered by backends at different heights. `recordOf` already shows bob as owner at nonce 2; the
   head that comes back is the transfer's block minus one; the scan ends before the transfer.
2. **An empty answer.** A backend that has not indexed the last blocks answers `eth_getLogs` over
   them with `[]` and no error. Same result, also with a pinned head.
3. **Both reads empty** for a p00l-only record (`extHash == 0`): no `RecordSet` (set nonce
   unknown) and no `Transferred` gives `Clean`. The "fail closed" of the missing `RecordSet` only
   holds if the second read is truthful.

In each case the reader holds enough to know something is missing: the record's nonce is above the
set's nonce, so `nonce − set` intents happened after the set, and none of them is accounted for.
The kit takes the unexplained gap for renewals.

The window for 1 and 2 is the time a backend lags (seconds on a healthy provider, longer on a
degraded one), right after a transfer: the moment a payer who was told "the name is bob's now" is
likely to pay. A hostile RPC can of course lie about `recordOf` too; this finding is about honest
but inconsistent backends, and about the rule's direction.

## Reproducer

- SDK: `crates/p00r-sdk/tests/audit_fable_names.rs`, `finding_02_an_empty_transferred_answer_reads_as_no_transfer`
- CLI: `crates/p00r-cli/tests/audit_fable_names.rs`, `finding_02_a_head_behind_the_record_read_pays_the_previous_owner`
- App: `web/app/audit_fable_names.test.mjs`

```
cd crates/p00r-sdk && cargo test -j2 --locked --test audit_fable_names
cd crates/p00r-cli && cargo test -j2 --locked --test audit_fable_names
node web/app/audit_fable_names.test.mjs /tmp/p00r-names-sdkpkg/node
```

**Run: yes, all three.** Observed:

```
test finding_02_an_empty_transferred_answer_reads_as_no_transfer ... ok          (p00r-sdk)
test finding_02_a_head_behind_the_record_read_pays_the_previous_owner ... ok     (p00r-cli)
PASS | up-to-date reads: alice.p00r pays nothing
FINDING F-NAMES-02 | head one block behind the record read: "send to alice.p00r" pays the previous owner 0xaaaa…aaaa
FINDING F-NAMES-02 | an empty eth_getLogs answer for the transfer's block: pays the previous owner
FINDING F-NAMES-02 | two empty answers: pays the previous owner
```

The asserts: with honest logs the name pays nothing; with the log backend one block behind,
`Resolution.owner` is bob, `(nonce, set_nonce)` is `(2, Some(1))`, `owner_check` is `Clean`,
`pay_to` is alice's p00l hash and `addr(133)` alice's Zcash address; on the CLI `records_void` is
false, `check_pay` returns `Ok(alice's hash)`, `name show` says `payable: true`; in the app
`checkVoid` gives `void === false` and `payHash` returns alice's hash.

(The app test used the SDK node package at `/tmp/p00r-names-sdkpkg/node` for `keccak256` only; that
package was not rebuilt for this review.)

## Proposed fix (not applied)

Make the rule need positive evidence. Between a set at nonce `s` and the record's nonce `n`, on
the live build every intent is a `Renewed` or a `Transferred` (an update or a claim would have
moved `updatedBlock`; a release empties the record). So:

- read `Renewed` and `Transferred` of the label from `updatedBlock` on; the values stand only if
  the nonces `s+1 … n` are **all** found as `Renewed`; a `Transferred` among them, or any nonce not
  found, voids. A missing or late log then fails closed.
- with the set nonce unknown (no `RecordSet` answered), refuse (`Pending` / an error), never
  `Clean`.
- pin the reads: take the head once (`eth_blockNumber`), make `recordOf` / `ownerOf` at that block
  number and scan to it (the JS example already does the first half); treat an `eth_getLogs` answer
  for a range above the backend's own head as an error where the transport can tell.

The next deploy's `transfer()` (which empties the record in storage) removes the dependence on
logs for the values themselves; until then the readers carry it.
