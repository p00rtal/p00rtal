# F-POOL-01: a part 1 lands (and is paid for by the relayer) when its part 2 can no longer land

**Severity:** Low (relayer griefing and a burnt proof; no note is lost, nothing is stolen).
**Confidence:** confirmed by a run (the p00l's own logic, on the real `PrivatePoolV2Split` with a mock verifier).
**Breaks:** AUDIT-SCOPE §3 "Denial of service" (a valid proof refused; here the cost falls on the relayer the proof names), and the split's stated economics (`PrivatePoolV2Split.sol:34-35`, `:39-41`: "it is paid only in part 2").

## Where

- `contracts/src/private/v2/PrivatePoolV2Split.sol:106-132` (`transactPart1`: no reserve check, sees only the ciphertexts' hashes, pays nothing)
- `contracts/src/private/v2/PrivatePoolV2Split.sol:139-141` (`BadGasDrop`, `_checkCiphertext` only in part 2)
- `contracts/src/private/v2/PrivatePoolV2Split.sol:154-157` (`ReserveFloor` only in part 2)
- `contracts/src/private/v2/PrivatePoolV2Split.sol:175-181` (the token transfers and the gas drop: a revert here reverts part 2)
- `contracts/src/private/v2/PrivatePoolV2Split.sol:126` (`KeyUsed`: the same proof never begins again)

## What happens

The relayer (`ExtData.executor`) pays for two transactions and is paid (`fee`) only at the end of the second. In the one-transaction `transact` a spend that cannot land costs the relayer nothing but a failed simulation. In the split, part 1 is final before part 2 is tried, and the following conditions of part 2 are either not checked in part 1 or are in someone else's hands between the two transactions:

1. **The recipient's behaviour (owner-controlled).** With `gasDrop != 0`, part 2 ends in `e.recipient.call{value: gasDrop}("")` and reverts `GasDropFailed` if the call fails. The note's owner picks the recipient; a contract (or, on a chain with EIP-7702, an account that installs code after part 1) that starts refusing ether after part 1 lands makes every part 2 revert. The same holds for a token that calls its receiver (ERC-777 style) or lets an account block incoming transfers. The relayer's own checks before sending (`part1State`, `checkPart2`, an `eth_call` of part 2 against a state override) all pass, because the switch happens after part 1.
2. **The withdraw reserve.** Once `size >= DEPOSIT_LEAVES`, part 2 requires an outflow of at least one asset's minimum (`ReserveFloor`). Part 1 does not look: a private transfer (or one whose only outflow is a fee below the minimum) is accepted and locked, and its part 2 is refused. It also covers the race where the tree crosses `DEPOSIT_LEAVES` between the parts (anyone can make it cross with deposits).
3. **Ciphertext lengths.** Part 1 has only `ciphertextHash0/1`. A proof made over a ciphertext of a length other than 1185 or 1697 passes part 1 and can never pass part 2 (`BadCiphertext`). The relayer holds the ciphertexts and can check them itself; the p00l cannot.
4. (Known, §6 "the lock ignores the spend's deadline": a `deadline` between part 1 and `until`.)

In every case: the relayer has paid part 1 (about half a STARK verification and about 70 kB of calldata; not measured here, the `p2split` profile cannot be built on this machine), gets no fee, the two nullifiers stay locked for 30 blocks, and the proof is spent as far as this relayer goes (`pending[key]` stays non-zero, `KeyUsed`), so even when the cause goes away (the recipient reopens, a deposit-free block passes) the same proof cannot be retried; the owner has to make a new one.

Who can cause it: for (1) and (3) only the proof's owner, against the relayer it chose (a griefing vector against relayers: cost to the attacker one cheap transaction or nothing, cost to the relayer part 1's gas, repeatable with fresh zero-value notes since both circuits accept two dummy inputs). For (2) nobody needs to act once the tree is in its reserve; before that, a third party who front-runs part 2 with the deposits that cross `DEPOSIT_LEAVES` (a one-time event in the life of a tree).

What it is not: no path found where a third party makes an arbitrary honest part 2 revert. The nullifiers are locked, the root is not re-checked in part 2 (a moving ring cannot refuse it), `TreeFull` needs the last leaf.

## Reproducer

`contracts/test/audit-fable/PoolPart2Doomed.t.sol` (base: `PoolAuditBase.sol`). Real `PrivatePoolV2Split`; `AfMockSplitVerifier` accepts every proof and keeps the public-values binding; `AfMockHasher` stands in for Poseidon2. A mock verifier is legitimate here: the behaviour shown is the p00l's order of checks and payments, whatever the proof.

```
cd contracts
FOUNDRY_SRC=test/audit-fable FOUNDRY_TEST=test/audit-fable FOUNDRY_SCRIPT=test/audit-fable \
FOUNDRY_OUT=out/audit-fable-pool FOUNDRY_CACHE_PATH=cache/audit-fable-pool \
../ops/forge-slot.sh forge test -j2 \
  --match-path 'test/audit-fable/Pool*' --skip 'test/audit-fable/wire/**'
```

**Ran it** (2026-12-09, forge 1.4.4, 36 files, no STARK verifier compiled). Output:

```
Ran 3 tests for test/audit-fable/PoolPart2Doomed.t.sol:PoolPart2DoomedTest
[PASS] test_audit_fable_pool_ownerMakesPart2FailAfterPart1() (gas: 539823)
[PASS] test_audit_fable_pool_part1CannotSeeCiphertextLength() (gas: 174523)
[PASS] test_audit_fable_pool_part1IgnoresReserveFloor() (gas: 182198)
```

The tests pass because they assert the issue: part 1 succeeds and locks, `checkPart2` passes beforehand, part 2 reverts with `GasDropFailed` / `ReserveFloor` / `BadCiphertext`, the relayer's token balance stays 0, and a second part 1 of the same proof after the lock reverts `KeyUsed`. Case 2 sets `size` to `DEPOSIT_LEAVES` with a storage write (slot 283, checked against `size()` first), since 15,728,640 insertions do not fit a test.

Not run: the EIP-7702 variant (reasoned from the call at `:179`), and part 1's real gas.

## Proposed fix (not applied)

- Do not let the gas drop revert part 2: on a failed call, return the ether to `msg.sender` (or leave it claimable by the recipient) and go on. The relayer is then paid whatever the recipient does. Paying any part of the fee in part 1 is **not** a fix: part 1 alone has weaker soundness (§6, F1), so a payment there would be a payment for a statement that is not proven yet.
- Check `ReserveFloor` in `transactPart1` too (same expression, `_outflows` already gives `out0`, `out1`), so a transfer that the reserve will refuse does not lock.
- Document for relayers: check the ciphertext lengths off chain before part 1, and treat a recipient with code, a `gasDrop` and a token with receiver hooks as a spend whose part 2 the owner can veto.
- Optionally let the executor of an expired entry begin the same proof again (for example `pending[key]` back to zero in `clearExpired` when the caller is the entry's sender), bounded by the deadline; today an honest relayer that misses the 30 blocks needs the owner to prove again.
