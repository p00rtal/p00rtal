# F-NAMES-04: the worker's resolver hands out one-time receivers for an address the record no longer names (or for a void record)

- **Severity:** Low
- **Invariant touched:** N1's "different answers between readers" (the resolver's `pay` and
  `receive` disagree with each other and with the record). The payee is always an address the
  **current** owner once delegated, never a previous owner's.
- **Confidence:** confirmed by a run (private copy of the worker crate; the module is private to
  the binary).
- **Affected:** `crates/p00r-worker/src/nameresolver.rs:465-469` (`pay`: the comment says "only
  while its address is the record's", the test is `d.owner == rec.owner` only), `:435-438`
  (`receive`: `live` then `hand_out`, no `records_void`), `:516-521` (`hand_out`: owner and
  liveness only).

## What happens

A delegation stores the owner key and the p00l address (`to`) it was made for; `delegate` checks
once that `addr_hash(to)` is the record's `p00lAddrHash`. After that, `hand_out` asks only whether
the record's owner is still the delegation's owner. So:

1. **The owner points the name at another p00l address** (an `Update`; for example because the old
   p00l key leaked). `pay` answers the new `p00lAddrHash` and, in the same answer, a `oneTime`
   receiver whose note pays the old address; `receive` (the CLI's `name receive-address`) hands out
   the same kind. Payers who use the one-time 0x keep funding the address the owner moved away from,
   until the owner thinks of delegating again.
2. **The name left and came back** (alice to bob to alice) on the live build: its record is void.
   `pay` refuses with `owner_changed`; `receive` hands out a receiver from the delegation alice made
   before the transfers. The two operations of one resolver disagree on whether the name has a
   payment address. The same holds after a transfer with the clear, or on the next deploy, where the
   record is empty: `receive` still pays the delegated address.

While bob holds the name, `receive` answers `not_delegated` (holds).

## Reproducer

`docs/records/audit-fable/repro/audit_fable_names_worker_resolver.rs` (a test function for
`mod tests` of `crates/p00r-worker/src/nameresolver.rs`; it uses that module's `OneName` and
`FakeTemplates`). Run in a private copy of the crate
(`JOBTMP/audit-names/ws/crates/p00r-worker`, path dependencies
pointed at the repository):

```
cargo test -j2 --locked --offline --bin p00r-worker audit_fable_names
```

**Run: yes.**

```
test nameresolver::tests::audit_fable_names_one_time_receivers_outlive_the_record ... ok
```

Asserted: after the record's `p00lAddrHash` moves from `a5…` to `5b…` at nonce 2, `pay` returns
`p00lAddrHash = 5b…` and a `oneTime` whose `receiver.p` is the template note for the delegated
(old) address, and `receive` the same; with the owner changed to bob `pay` is `owner_changed` and
`receive` `not_delegated`; back at alice (transfers at 3 and 4, set at 2) `pay` is `owner_changed`
and `receive` returns a receiver for the old address.

## Proposed fix (not applied)

In `hand_out` (so both paths get it): require `addr_hash(d.to) == rec.p00lAddrHash` (what the
comment already says) and `!records_void(..)`; otherwise `not_delegated`. Drop the delegation when
either fails, so a later match by coincidence does not revive it.
