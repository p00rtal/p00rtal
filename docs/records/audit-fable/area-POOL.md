# Area POOL: the p00l contracts' use of the verifier (independent review, 2026-12-09)

Stage: private testnet. Reviewer area `POOL`. Blind: no earlier audit record, review or fix history was read; the view below comes from the code.

## What was reviewed

| File | What |
|---|---|
| `contracts/src/private/v2/PrivatePoolV2Split.sol` (274 lines, all) | `IPoolStarkVerifierSplit`, `transact` (`SplitOnly`), `transactPart1`, `transactPart2`, `clearExpired`, `part1State`, `checkPart2`, `extHashHead`, `_entry`, `_window`, `_outflows`, `pending`, `lockedUntil` |
| `contracts/src/private/v2/PrivatePoolV2.sol` (516 lines, all) | constructor and immutables, `deposit`, `transact`, `publicValues`, `extHash`, `_canonical`, `_lanes`, `_limbs`, `_av`, `_asset`, `_insert`, `_insertPair`, `_pushRoot`, `_hash` |
| `crates/p00r-pool-stark/src/air.rs` (all), `src/note.rs` (all) | only for what the public values mean: `pv_t` layout, slot assets, the limb balance and its carries, dummy inputs (`VSUM`), nullifier and commitment derivation, `bytes_to_digest`, `ExtData::hash` |
| `contracts/src/stark/StarkVerifier5.sol` | only lines 246-300: that `verifyPart2` checks `keccak(state)`, the state's length and `keccak(publicValues)` (the p00l's part 2 leans on it) |
| `contracts/script/DeployPoolStarkVerifierP2.s.sol`, `contracts/script/private/DeployPoolV2.s.sol` | how the verifier reaches the p00l |
| `contracts/src/private/v2/Poseidon2BB24Hasher.sol` | the entry only (input checks) |
| `contracts/test/p2split/*.t.sol` | test names only (they need the real verifier: not run here) |

## Invariants and threats: verdicts

"Run" = checked by `contracts/test/audit-fable/Pool*.t.sol` on the real p00l contracts with a mock verifier and a mock hasher (11 tests, all pass) or by the lanes script. "Read" = by reading the code only. Nothing here ran the real STARK verifier.

| Invariant / threat | Verdict | How |
|---|---|---|
| §4.5 `pending[keccak(seed, sender)] = keccak(stateHash, nf0, nf1, until)`; part 2 from the same sender, same state and nullifiers, by `until` | holds | Read (`:125-128`, `:145-149`); run: `lockBoundaries`, `part2CannotChangeExtData`, `executorRequiredInBothParts` |
| §4.5 executor is the sender of both parts; no "anyone" mode (`executor == 0` refused) | holds | Read (`_window`, `:247-250`); run: `executorRequiredInBothParts` |
| §4.5 `transact` reverts `SplitOnly`; no other inherited entry point spends | holds | Read (the only state-changing externals: `deposit`, `transact`, `transactPart1/2`, `clearExpired`); run: `transactIsSplitOnly` |
| §4.5 a key locks at most once; `USED` after `clearExpired`; not cleared → still `KeyUsed` | holds | Run: `lockBoundaries` |
| §4.5 a locked nullifier refuses every other part 1 (either position, other sender, other proof) | holds | Run: `lockBoundaries` |
| Lock boundaries: at block `until` part 2 allowed, other part 1 and `clearExpired` refused; at `until + 1` the reverse; `clearExpired` cannot be called early (its `until` is in the entry's hash) | holds | Read (`>=` at `:115`, `>` at `:149`, `<=` at `:189` agree); run: `lockBoundaries` |
| A stale entry cannot finish under a later lock; clearing it leaves the later lock; a nullifier locked by A is not spendable through B while A lives | holds | Run: `staleEntryVersusLaterLock` |
| §4.7 the 58 public values are the call's own arguments, in `pv_t`'s order (root 0, nf 8/16, cm 24/32, asset 40/45, limbs 41/46, ext 50); lane i = bits [32i, 32i+32); limbs 24 bits; outflow < 2^96 | holds | Read against `air.rs:109-117`; run: `testFuzz_..._extHashAndPublicValues` (512 runs) |
| §4.7 `extHash` covers chainid, p00l, recipient, executor, withdraw0/1, fee, feeSlot, gasDrop, validAfter, deadline, both ciphertext hashes; `extHashHead == extHash`; every lane < p; equals `note::bytes_to_digest` (big-endian word i mod p in lane i) | holds | Read (`:349-372`, split `:215-238`, `note.rs:234-295`); run: the fuzz test recomputes the reference |
| §4.7 lanes mod p: how much of keccak survives | holds (no finding) | Run: `audit_fable_pool_lanes.py`, see below |
| Part 2 cannot change recipient, amounts, fee, ciphertexts, commitments, root or nullifiers | holds, given the verifier's `keccak(publicValues)` check in `verifyPart2` (`StarkVerifier5.sol:298`, read) | Run with the mock that keeps that check: `part2CannotChangeExtData` |
| Double spend through two encodings: every lane of nf0, nf1, cm0, cm1 `< p` in part 1; root equals a ring entry (the hasher's output, canonical); assets `1..assetCount` or 0; limbs masked | holds | Read; run: `canonicalBoundaries`, `part1CheapChecks`. Solidity precedence checked (`& M32 >= P` is `(… & M32) >= P`). |
| nf0 == nf1, zero root, empty ring slot, unknown asset, asset named on a slot with no outflow, outflow 2^96, feeSlot 2 | refused | Run: `part1CheapChecks` |
| Front-running part 1 with the same proof bytes from another sender | refused at the p00l (`NotExecutor`); with the attacker's own `ExtHead` the extHash differs, which is the verifier's to refuse (other area) | Read; run for the p00l's side |
| A lock with no valid proof | not possible in the p00l's logic (the lock is written only after `verifyPart1` returns); what `verifyPart1` alone is worth is §6 F1 (known, other area) | Read |
| Locking a victim's nullifiers again and again | not found: needs a part 1 whose public values carry the victim's nullifier, i.e. a proof by someone holding `nk` (`nf = h(nk, cm)`, `air.rs:366-374`); a dummy (zero-value) input has another `cm`, so another nullifier. The relayer the owner chose: one lock of 30 blocks per proof it was given | Read |
| Accounting: `totals` falls by withdraw + fee per slot, tokens move after effects, `nonReentrant` on `deposit`/part 1/part 2, `SafeERC20`, deposit refuses a short receipt, `msg.value == gasDrop` forwarded whole | holds | Read; run: balances and `totals` in `part2CannotChangeExtData` |
| The value balance behind `out0/out1` (limb-wise with carries in [−3, 2], no wrap mod p; one slot per note; same asset in both slots does not double count; public asset bound only when the outflow is not zero, which is why the p00l sends 0 there) | holds | Read (`air.rs:390-450`); bounds worked by hand: \|e_q\| < 3·2^24, plus carries < 2^27 < p/2 |
| Access: no owner, no pause, no upgrade, no sweep; `verifier`, `hasher`, tokens, caps, minimums are immutables | holds | Read |
| DoS: a valid spend whose part 2 cannot land after part 1 | **broken (Low)**: F-POOL-01 | Run: `PoolPart2Doomed.t.sol` |

### extHash lanes (the exact numbers)

`python3 -I docs/records/audit-fable/audit_fable_pool_lanes.py` (run):

```
p = 2013265921, 2^32 = 2p + 268435454
per lane: 268435454 residues with 3 preimages (r < 268435454), 1744830467 with 2; every residue below p is hit
per lane: Shannon 30.8903 bits, collision (Renyi-2) 30.8707 bits, min-entropy 30.4150 bits
8 lanes : Shannon 247.12, collision 246.97, min-entropy 243.32 bits of the 256
keccak values behind one reduced digest: 2^8 = 256 (least) to 3^8 = 6561 (most)
second preimage on one given digest: success per trial 2^-248 (worst digest for the attacker) to 2^-243.32 (best); mean over honest digests 2^-246.97
  with 2^20 target digests: about 2^227.0 hashes;  2^40: 2^207.0;  2^64: 2^183.0
collision between two ExtData the attacker both chooses (birthday): about 2^123.8 hashes
the scope's adversary: 2^60 to 2^80 hashes
```

Reading: a 32-bit word `w` collides with `w + p` (always, for `w < 2^32 − p`) and with `w + 2p` (for `w < 2^28 − 2`); nothing else collides. A front-runner or relayer who wants another `ExtData` (recipient, fee, amounts) under someone else's proof needs a second preimage: 2^243 at the very best, and the multi-target version is weaker than it looks because chain id and p00l address are in the preimage and the attacker's `executor` must be itself. A collision (2^124) would need one party to choose both `ExtData`, and then there is nobody to cheat: only the executor can send either part. Not a finding at 2^60–2^80. The crate's comment "about 247 bits bound" (`note.rs:233`) is right.

Nullifiers, commitments and the root are not reduced: they are refused unless every lane is already `< p` (`_canonical`), so one field digest has exactly one uint256 and one storage key.

## Findings

| Id | Severity | One line | Reproducer | Ran |
|---|---|---|---|---|
| F-POOL-01 | Low | Part 1 lands, locks and burns the proof when part 2 cannot land any more (owner-controlled recipient with a gas drop, the withdraw reserve, ciphertext length): the relayer pays part 1 and is never paid | `contracts/test/audit-fable/PoolPart2Doomed.t.sol` | yes, 3 pass (they assert the issue) |

## Checked, not confirmed (no finding)

- **Part 2 repeats none of part 1's cheap checks** (canonical lanes, `nf0 != nf1`, root in the ring). It does not need to with the real verifier: the entry pins the nullifiers and `verifyPart2` pins `keccak(publicValues)` to part 1's. It does mean the p00l's safety in part 2 rests on that one line of the verifier (`StarkVerifier5.sol:298`); a comment at `transactPart2` saying so would help the next reader. The root is checked in part 1 only: a ring that moves between the parts does not refuse part 2 (good for liveness, and sound: the root was a real one).
- **`block.number` on Arbitrum** is the parent chain's block number: `LOCK_BLOCKS = 30` would be about six minutes there, not one. `PrivatePoolV2Split` is the Base Sepolia p00l; the multichain p00l (`PrivatePoolV2X`, not my area) says it uses seconds for this reason. Only a note for whoever deploys `PrivatePoolV2Split` elsewhere.
- **`KeyUsed` after an expiry** burns an honest proof (congestion past 30 blocks): the owner proves again, nothing is lost. By design (`:39-41`); the cost is in F-POOL-01's last proposal.
- **The 256-root ring and the reserve** (zero-value transactions, deposits at the minimum) as a liveness lever: documented in `PrivatePoolV2.sol:55-66` as open, outside the scope (§2).
- **Deploy wiring.** The verifier is a constructor immutable; the constructor checks only that it has code and `NUM_PUBLIC_VALUES() == 58`, and that the hasher has code. `DeployPoolV2.s.sol` adds the AIR id and `NUM_QUERIES` getters (`q == 46` for a split p00l) on a verifier it did not deploy (`POOLV2_VERIFIER`): getters, not a code hash, so the deployer is trusted to point at the real `PoolStarkVerifierP2`. `DeployPoolStarkVerifierP2.s.sol` deploys the verifier alone and checks one honest proof and three mutations by simulation. Nobody can swap the verifier afterwards.
- **Comment drift** (no behaviour): `note.rs:11-12` says a deposit's rho is "a fresh public nonce the pool refuses twice" while the contract uses the leaf index (`PrivatePoolV2.sol:248`); `air.rs:391` says "8 base-8 digits" while the code uses 12 base-4 digits.

## Not covered

- Anything that needs the real `PoolStarkVerifierP2` (the existing `test/p2split` suites, gas of the parts, whether another executor's `ExtHead` really fails `verifyPart1`): not compiled on this machine by rule; the verifier is another area.
- The real Poseidon2 hasher on chain (mocked here) and the tree's values against the Rust tree.
- `PrivatePoolV2X` / `PrivatePoolV2XF` (multichain), `DepositRelay`, the relayer's and the wallet's off-chain code.
- The AIR beyond what the public values need (S-boxes, phase schedule, blinding rows, the generated constraint program).
- EIP-7702 variant of F-POOL-01 and part 1's real gas: reasoned, not run.

## Tests and scripts added (new files only)

- `contracts/test/audit-fable/PoolAuditBase.sol` (mock split verifier, mock hasher, token, helpers)
- `contracts/test/audit-fable/PoolSplitLifecycle.t.sol` (8 tests, pass: the "holds" rows above)
- `contracts/test/audit-fable/PoolPart2Doomed.t.sol` (3 tests, pass: they assert F-POOL-01)
- `docs/records/audit-fable/audit_fable_pool_lanes.py` (exact lane counts)

Command (compiles 36 files, no STARK verifier; build output in `contracts/out/audit-fable-pool`, `contracts/cache/audit-fable-pool`):

```
cd contracts
FOUNDRY_SRC=test/audit-fable FOUNDRY_TEST=test/audit-fable FOUNDRY_SCRIPT=test/audit-fable \
FOUNDRY_OUT=out/audit-fable-pool FOUNDRY_CACHE_PATH=cache/audit-fable-pool \
../ops/forge-slot.sh forge test -j2 \
  --match-path 'test/audit-fable/Pool*' --skip 'test/audit-fable/wire/**'
```

Result on 2026-12-09: `11 tests passed, 0 failed` (fuzz 512 runs). Note for other reviewers: with `FOUNDRY_SRC=test/audit-fable` every other file in that directory must be skipped (`--skip`) or it is compiled too.
