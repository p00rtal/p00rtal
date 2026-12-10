# Area PROTO: the STARK protocol core of the P2 verifier, Solidity versus Rust

Independent review ("audit-fable"), 2026-12-09, stage: private testnet. Blind: no earlier audit
record, review or commit history was read. Nothing in the repository was edited; three new files
were added (two tests, one model) besides this summary and the finding.

**Result in one line:** no way found to make the on-chain verifier (or the Rust calldata verifier)
accept a false statement or to make the two disagree in the protocol logic; one Medium finding
on the Rust **bincode** verifier, which accepts a forged proof (off-chain only).

## What was reviewed

| File | Functions | How |
|---|---|---|
| `contracts/src/stark/StarkVerifier5.sol` | constructor, `_begin`, `_init`, `_tables`, `_commitPhase`, `_oodCheck`, `_quotientAtZeta`, `_friChallenges`, `_drawIndices`, `_reducePrep`, `_lazySum`, `_alphaPowers`, `_powers`, `_queries`, `_fold`, `_xOf`, `_dotRow`, `_storePacked`, the transcript (`_tNew` … `_tBits`); `_mroot`, `_proofLength`, `verifyPart1/2` only as far as the protocol values pass through them | read line by line; arithmetic modelled |
| `contracts/src/stark/BabyBear5.sol` | all | read; modelled in Python against a schoolbook reference |
| `contracts/src/stark/PoolStarkVerifierP2.sol` | non-blob parts: constants, constructor, `verifyTransact`, `_checkDegree`, the leaf loading of `_evalConstraints` | read |
| `crates/p00r-stark/src/challenger.rs`, `hash.rs`, `pcs.rs`, `lib.rs` | all | read |
| `crates/p00r-stark/src/zk.rs` | `verify_zk_mmcs`, `quotient_at`, `chunk_normalizers`, `masked_quotient_round`, `TraceSplit` | read; forged against |
| `crates/p00r-stark/src/calldata.rs` | `replay`, `read_header`, `Reader`, the fold in `read_calldata_zk` | read (the parser itself is another area) |
| `p3-fri` 0.4.3-succinct | `verifier.rs`, `TwoAdicFriPcs::verify`; `p3-merkle-tree` `verify_batch` | read, as the Rust side's protocol |
| `crates/p00r-pool-stark/src/prover.rs`, `evalgen.rs` | `verify`, `verify_calldata`; where the constructor's parameters come from | read |

## Findings

| Id | Severity | One line | Reproducer | Run |
|---|---|---|---|---|
| [F-PROTO-01](F-PROTO-01-bincode-verifier-accepts-proof-without-queries.md) | Medium (off-chain only) | `zk::verify_zk` / `prover::verify` / `verify_transact` accept a 12 KB forged bincode proof of any statement: `p3-fri` 0.4.3 never counts `query_openings`, so with none no query is checked | `crates/p00r-pool-stark/tests/audit_fable_proto_bincode_forgery.rs` | yes: `prover::verify -> Ok(())` for a proof with every public value changed and all-zero openings |

## Invariants (AUDIT-SCOPE §4)

| # | Invariant | Verdict | How it was checked |
|---|---|---|---|
| 1 | Solidity accepts iff Rust accepts (protocol logic) | **holds**, by reading; not run on the EVM | Step-by-step comparison of `StarkVerifier5` with `verify_zk_mmcs` + `ObservingPcs::verify` + `p3-fri` `verify`: same transcript sequence; same alpha-power order in the reduced opening (read columns at zeta: a^k; at zeta g: a^(R+k); other columns: a^(R+k); quotient round: a^(W+R+j)); same x = 31 g^rev(index); same fold `e0 + (beta - x0)(e1 - e0)/(x1 - x0)` with x0 the even position's point; same final-value comparison; same selectors and Z_H; same chunk recombination. The order of checks differs (Rust: PCS then out-of-domain; Solidity: out-of-domain, grinding, queries) but both refuse if any check fails, so the verdict is the same. A pair with both positions queried is hashed once in Solidity and checked twice in Rust: equivalent. **Note:** invariant 1 is about calldata bytes; the bincode entry point is F-PROTO-01. |
| 6 | Fiat–Shamir binds everything, order of observe/draw | **holds** | Read both sides: header (AIR id, log blowup, queries, grinding bits, n, count, values) → trace root → alpha → quotient root → zeta → all 593 claimed values (canonical check first, then the raw bytes) → batching challenge → per FRI root its beta → final value, witness → 20-bit check → indices. Every proof value is either observed before the challenge that needs it or bound by a Merkle root (rows, salts, sibling values, nodes). By execution on the Rust calldata verifier (`audit_fable_proto_transcript_binding.rs`): 16 header fields and 5 public values changed one at a time and **re-ground**; each one moves the query indices and is refused. |
| 8 | Query indices | **holds** | `_drawIndices`: `NUM_QUERIES` squeezes, low `logMax` bits of the Keccak word each (uniform), insertion-sorted, repeats dropped, drawn only from the transcript after the grinding check; Rust `sample_bits` takes the same low bits. Executed (Rust): 46 draws, all < 2^12, the layout's list strictly ascending and equal to the sorted distinct draws. |
| 10 | Field arithmetic | **holds**, by a model; not run on the EVM | `docs/records/audit-fable/proto_bb5_model.py` (`python3 -I`): a transcription of `BabyBear5` (`mul`, `add`, `sub`, `inv`, `frobenius` k = 1..4, `mulMonomial`, `invBase`) with 256-bit wrap-around agrees with schoolbook arithmetic mod x^5 − 2 on 307 elements including 0, 1, all p − 1; `inv(0)` reverts; Z1..Z4 = 2^((p−1)/5) powers; G27 has order 2^27; 31 generates. `_lazySum` and `_dotRow` transcribed: exact with every power coefficient p − 1 and every word 2^32 − 1 at counts 115, 363, 593, 4,096 and 131,072; a lane first carries past 497,102 terms (`_lazySum`) and 4,473,924 (`_dotRow`); the p00l's largest single sums are 363 and 278. Canonical checks: public values, all claimed openings, final value, witness, FRI sibling values (`NonCanonical`); Rust `Reader::val` the same (executed: witness as w + p refused, opening and final value as v + p refused). W = 2 in `mul`, `inv`, `mulMonomial`, `_powers`, `lazyMul`, and the generated `fmul`. |
| 12 | Parameters are immutables | **holds** | Constructor of `PoolStarkVerifierP2` passes constants (generated by `evalgen.rs` from `config.rs`); `StarkVerifier5` stores them as immutables; no parameter is read from the proof; n is pinned by `_checkDegree` in every entry point (`verify`, `verifyAndLog`, `verifyTransact`, `verifyPart1`, `verifyPart2`). |
| 13 | Out-of-domain identity | **holds** | `_oodCheck`: Z_H = zeta^(2^n) − 1, first = Z_H/(zeta − 1), last = Z_H/(zeta − g^−1), transition = zeta − g^−1, as `selectors_at_point`; refused if Z_H = 0; `folded == quotient · Z_H`. `_quotientAtZeta` derived by hand against `quotient_at`: u = (zeta/31)^m with m = 2^(n−1), V_j = u w^−j − 1, common denominator (−1)^(C−1) C, chunk = Σ x^e q_{i,e}. zeta g uses the generator of the 2^n subgroup. The randomizer's 5 values enter only the batch. A committed chunk may have degree < N (not < m): the identity is then of degree (C−1)m + N, still a polynomial identity at a random point, so sound. |
| 15 | Gas / attacker-controlled loops | **holds** | Every loop bound is an immutable or the pinned n (8), the number of distinct indices (≤ 46) or `logMax` (12); memory use does not depend on the proof; a refusal happens at or before the point an acceptance ends. |

## Checked, not confirmed as findings

- **Zero divisions.** zeta = 1, zeta = g^−1, x = zeta or x = zeta g revert with `ZeroDivision` (Solidity) and panic in Rust (`inverse` of zero) instead of a named error. Probability about 2^−143 or less per proof; both sides refuse. A Rust panic rather than an `Err` matters only to a caller that does not catch it.
- **A comment's bound.** `_lazySum` says "for any count < 2^18"; the real limit is 497,102 (> 2^18), so the comment is conservative, not wrong.
- **`F.sub` with a non-canonical subtrahend** gives a wrong value, not a revert (documented in the code). Every caller in the one-transaction path passes canonical values. `verifyPart2` reads zeta, the batching challenge, c1, c2, the final value and the betas from `state` without a canonical check: safe only because the p00l binds `state` by hash to what `verifyPart1` returned (the split area's invariant 4/5).
- **Transcript domain.** `"p00r-stark/v1"` is shared by the degree-4 and degree-5 configurations, and the widths, the extension degree and the zero-knowledge flag are not observed. No cross-use found: they are fixed per contract, and the configurations differ in observed parameters (21 vs 46 queries).
- **The randomizer** is committed with the quotient round, before zeta and the batching challenge: no freedom for the prover after the challenges.
- **Leaf/node confusion and path lengths** on the bincode path are part of F-PROTO-01's "same root cause" list; on the calldata path the depths are fixed by the verifier.

## Not covered

- Nothing was run on the EVM: the P2 compile is forbidden on this machine, and `BabyBear5` was modelled instead of compiled. Solidity statements above are by reading and by the Python transcription.
- The calldata parser and `_proofLength`, the Merkle multi-proofs, the split (state, lock, p00l), the AIR and the generated constraint program, zero knowledge, the soundness figures: other areas. They were read only where protocol values pass through.
- The "same root cause" variants of F-PROTO-01 were reasoned from the `p3-fri` source, not run; only the empty-`query_openings` forgery was run.
- No fuzzing; the two tests use the committed base `differential-p2/base-0` only.

## Files added

| File | What | Command | Result |
|---|---|---|---|
| `crates/p00r-pool-stark/tests/audit_fable_proto_bincode_forgery.rs` | F-PROTO-01's reproducer (passes while the issue exists) | `cargo test -j2 --locked --features params-p2 --test audit_fable_proto_bincode_forgery -- --nocapture` | 1 passed; forged proofs accepted |
| `crates/p00r-pool-stark/tests/audit_fable_proto_transcript_binding.rs` | invariants 6, 8, 10 on the Rust calldata verifier | `cargo test -j2 --locked --features params-p2 --test audit_fable_proto_transcript_binding -- --nocapture` | 1 passed; every mutation refused |
| `docs/records/audit-fable/proto_bb5_model.py` | Python transcription of `BabyBear5` and the lazy sums | `python3 -I docs/records/audit-fable/proto_bb5_model.py` | all assertions pass |
