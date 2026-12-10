# F-NAMES-05: `invariant_transferClearsRecords` passes when `transfer()` keeps the p00l address, the public 0x and the block

- **Severity:** Info (a test gap; the contract is right, and the unit test catches the same mutant)
- **Invariant touched:** N4, "the invariant test really covers it".
- **Confidence:** confirmed by a run (a mutant in a private copy).
- **Affected:** `contracts/test/names/NamesInvariants.t.sol:129-141` (the handler's `transfer`),
  `:65-71`, `:120-127` (`claim` and `update` use `_fields(0)`: no p00l address, no public 0x),
  `:50-54` (`_tick` warps, never rolls the block).

## What happens

The handler flags a transfer that leaves `p00lAddrHash`, `evmOptIn` or `extHash` set, or
`updatedBlock != block.number`. But no handler call ever sets a p00l address hash or a public 0x
(`_fields(0)`, `evmOptIn` untouched), and the block number never changes during a run, so three of
the four conditions cannot be true whatever `transfer()` does. Only `extHash` is exercised.

A `transfer()` that clears the Zcash address / resolver reference and keeps the previous owner's
p00l address (the first payment target in every reader) passes the invariant.

## Reproducer

`docs/records/audit-fable/repro/audit_fable_names_transfer_mutant.md` (the two mutants, the
command, the table).

**Run: yes**, in `JOBTMP/audit-names/contracts`,
`FOUNDRY_PROFILE=names`, through `forge-slot.sh`:

- mutant 1 (`_clearRecords` clears `extHash` only): `invariant_transferClearsRecords` **passes**;
  `test_transfer` fails with "no p00l address of the previous owner: 0xe77c…39ee != 0x00…00".
- mutant 2 (clears nothing): the invariant fails, shrunk to `claimWithUsedTag`, `transfer`.

## Proposed fix (not applied)

In the handler: publish a key in `setUp` and let `claim` / `update` set `p00lAddrHash` and
`evmOptIn` from the fuzzed arguments; `vm.roll(block.number + 1)` in `_tick`. Then mutant 1 fails
the invariant too.
