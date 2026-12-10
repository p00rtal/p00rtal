# F-NAMES-03: a `Pending` resolution still carries the record's values in its fields and in the WASM answer

- **Severity:** Low
- **Invariant touched:** N1 (a reader that "offers" the previous owner's address), through the
  kit's sans-I/O surface.
- **Confidence:** confirmed by a run.
- **Affected:**
  - `crates/p00r-sdk/src/resolve.rs:666-745` (`finish` fills `p00l`, `zcash_shielded`, `zcash_transparent`, `evm`, `contenthash`, `resolver_url` whatever `owner_check` is; only `value()`, `:590`, looks at it)
  - `crates/p00r-sdk-wasm/src/resolve.rs:67-79` (`resolution_json` prints the fields), `:86` (`finish` without `transfers`)

## What happens

The sans-I/O path is: two `eth_call`s, one `eth_getLogs`, `finish`. Since 2026-12-09 a fourth step
exists for a name whose record had intents after it was set: read `transfers_filter` and call
`apply_transfers` (WASM: call `namesResolveFinish` again with `transfers`). Until then
`owner_check` is `Pending`, and `pay_to`, `targets` and `addr` return nothing.

(Since the F-NAMES-02 fix the fourth step reads `renewals_filter` and calls `apply_renewals`; WASM:
`renewals`. The finding stands as written.)

The resolution's public fields are not held back. `Resolution.p00l`, `.zcash_shielded`, `.evm`
(Rust) and `p00l`, `zcashShielded`, `zcashTransparent`, `evm` (the WASM JSON) hold the record's
values, with an empty `warnings` list. An integrator written against the kit as it was before the
change (it had no fourth step, and reading `resolution.p00l` or `.zcashShielded` was the documented
way to show or use an address), rebuilt against the new package without code changes, never sends
the `Transferred` query and reads the previous owner's addresses for a transferred name. Nothing
fails: the answer has the same shape as before plus three fields it does not look at.

In this repository every caller uses the choosers or the full `Resolver::resolve`
(`names-resolve-example.mjs`, the CLI's `resolve_name`), so no in-tree reader is affected. The kit
is meant to be copied by wallets (design: resolver kit), which is where this bites.

## Reproducer

- `crates/p00r-sdk/tests/audit_fable_names.rs`, `finding_03_a_pending_resolution_carries_the_previous_owners_values`
- `crates/p00r-cli/tests/audit_fable_names.rs`, `finding_03_the_wasm_answer_carries_the_values_while_pending` (the WASM binding's `resolve::finish` / `pay_to`, linked natively through the CLI's dependency on `p00r-sdk-wasm`)

```
cd crates/p00r-sdk && cargo test -j2 --locked --test audit_fable_names
cd crates/p00r-cli && cargo test -j2 --locked --test audit_fable_names
```

**Run: yes.** Both `ok`. Asserted: after claim (alice) and transfer (bob) on the live build,
`finish` with the block's `RecordSet` gives `owner == bob`, `owner_check == Pending`, no target from
`pay_to` / `targets` / `addr` (holds), and `p00l == Some(alice's hash)`,
`zcash_shielded == Some("utest1alice")`, `warnings` empty; the JSON has `ownerCheck: "pending"`,
`targets: []`, `namesPayTo` null (holds), `p00l` = alice's hash, `zcashShielded` = alice's address,
`warnings: []`.

## Proposed fix (not applied)

Hold the values back while `Pending`: either `finish` leaves the payment fields `None` until
`apply_transfers` says `Clean` (keeping them in a private field), or it returns a distinct type
(`PendingResolution`) that has no address fields at all, so old integrator code stops compiling
instead of paying. In the JSON, emit `null` for the address fields and a `pending_owner_check`
warning while `ownerCheck` is `pending`. Note the break in the kit's changelog.
