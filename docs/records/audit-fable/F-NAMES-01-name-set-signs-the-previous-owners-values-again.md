# F-NAMES-01: `p00r name set` on a transferred name signs the previous owner's addresses again, and every reader then pays them

- **Severity:** High (stage: private testnet; test coins only)
- **Invariant broken:** N1, no payment to a previous owner.
- **Confidence:** confirmed by a run.
- **Affected:**
  - `crates/p00r-cli/src/main.rs:930` (`name set`: `let cur = name::fields_of(&rpc, &nc, lh, &rec)?;`, no void check)
  - `crates/p00r-cli/src/name.rs:552` (`fields_of`: the record's stored fields and its `RecordSet` bytes, void or not)
  - `crates/p00r-cli/src/name.rs:70` (`set_records_hint`: the next step `name show` prints)
  - `crates/p00r-cli/src/name.rs:312` (`show` prints the void `p00lAddrHash` / `zcashShielded` beside `recordsVoid: true`)

## What happens

The registry live on 84532 keeps a record's values on a transfer. The change of 2026-12-09 makes
every reader treat them as void (set before the latest `Transferred`), and makes the web app's
update start from empty fields when the record is void (`web/app/names.js:812-813`, `readFields`).

The command line does not. `p00r name set NAME FIELD VALUE` builds the new owner's `Update` from
`fields_of(rec)`, "the others as the chain has them", then changes one field. On a void record
"the others" are the previous owner's p00l address hash, Zcash address, resolver reference and
public 0x. bob signs them with his name key at the record's next nonce. The registry emits a
`RecordSet` at that nonce, so the void rule's first test (`set nonce == record nonce`) now says
"clean" in the SDK, the WASM binding, the worker's resolver, the CLI and the app alike: alice's
addresses have become bob's records.

The step `name show` prints for exactly this name is
`set your payment records: p00r name set alice.p00r p00l mine (and zcash mine, if you take Zcash)`.
Following its first half replaces the p00l address and keeps alice's Zcash address: a Zcash payer of
bob's name (`addr(133)`, `supports: [zcashShielded]`) pays alice. Setting any other field first
(`evm`, `resolver`, `zcash-transparent`, `zcash`) keeps alice's p00l address, which is the first
target in the kit's order: `p00r pay alice.p00r …` and "send to alice.p00r" pay alice.

Nothing is shown to bob before he signs: `set_field` returns no warning for it, and the confirm
line names only the field he typed.

Reachable when the name was transferred without the clear: every name transferred before the change
(the one the live finding was about), any plain `Transfer` (the executor still takes one,
`intentapi.rs` test "a plain transfer is still taken"; anyone may send one to the registry), and a
transfer from an older client. A transfer with `clearSig` leaves empty fields, so `fields_of`
starts from nothing there.

## Reproducer

`crates/p00r-cli/tests/audit_fable_names.rs`, test
`finding_01_name_set_signs_the_previous_owners_values_again` (a stand-in chain behind the CLI's own
`Transport`; it calls `name::record`, `records_void`, `show`, `fields_of`, `set_field`,
`resolve_name`, `check_pay`, as `main.rs` does), and the readers' half in
`crates/p00r-sdk/tests/audit_fable_names.rs`,
`finding_01_values_signed_again_by_the_new_owner_are_clean`.

```
cd crates/p00r-cli && cargo test -j2 --locked --test audit_fable_names
cd crates/p00r-sdk && cargo test -j2 --locked --test audit_fable_names
```

**Run: yes.** Both pass; the asserts state the behaviour:

```
test finding_01_name_set_signs_the_previous_owners_values_again ... ok      (p00r-cli)
test finding_01_values_signed_again_by_the_new_owner_are_clean ... ok       (p00r-sdk)
```

Asserted, in order: before bob acts `recordsVoid` is true and `payable` false; `fields_of` returns
alice's p00l hash and Zcash address; after `set_field(cur, "p00l", "mine", bob's hash)` the update
still carries alice's Zcash address, `warn` is `None`; once it lands `records_void` is false and
`name resolve` returns `zcashShielded` = alice's with `ownerChanged: false`; after
`set_field(cur, "evm", bob)` instead, `check_pay(..)` returns `Ok(alice's p00l hash)` and
`name resolve`'s `pay.value` is alice's p00l hash.

## Proposed fix (not applied)

- `name set`: read `records_void` first; when void, start from empty `Fields` (as `readFields` in
  names.js does) and say so in the confirm line ("the records it holds were its previous owner's
  and are dropped").
- `name show`: print no `p00lAddrHash` / `zcashShielded` / `evmOptIn` values for a void record (or
  mark each as the previous owner's), so a script reading the JSON cannot take them.
- Put the rule in one shared function (SDK) that both the app and the CLI call to build an update's
  starting fields, with a shared vector, so the two cannot drift again.
