# audit-fable NAMES: two mutants of `_clearRecords` (F-NAMES-05)

Private copy: `JOBTMP/audit-names/contracts` (`foundry.toml`,
`src/names`, `src/P00lKeyRegistry.sol`, `src/private/v2`, `test/names` copied; `lib` linked). Never
applied in the repository.

Mutant 1 (`contracts/src/names/P00rNameRegistry.sol`, `_clearRecords`): the p00l address, the public
0x and the block are kept.

```diff
-        r.p00lAddrHash = 0;
-        r.evmOptIn = address(0);
         r.extHash = 0;
-        // forge-lint: disable-next-line(unsafe-typecast) -- block numbers fit 64 bits
-        r.updatedBlock = uint64(block.number);
         emit RecordSet(lh, r.nonce, 0, address(0), "", "");
```

Mutant 2: mutant 1 and `r.extHash = 0;` removed too (nothing cleared).

```
FOUNDRY_PROFILE=names ../ops/forge-slot.sh forge test -j2 --offline \
  --match-contract 'P00rNameRegistryInvariants|P00rNameRegistryTest' \
  --match-test 'invariant_transferClearsRecords|test_transfer' -vv
```

| | `invariant_transferClearsRecords` | `test_transfer` |
|---|---|---|
| current code | passes | passes |
| mutant 1 | **passes** (128 runs, depth 64) | fails: "no p00l address of the previous owner" |
| mutant 2 | fails (shrunk to claim, transfer) | not run |
