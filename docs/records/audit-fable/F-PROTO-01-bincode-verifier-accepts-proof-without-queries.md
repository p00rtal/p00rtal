# F-PROTO-01: the Rust verifier of a bincode proof accepts a forged proof with no query openings

- **Severity:** Medium. Off-chain only: the on-chain verifier (`StarkVerifier5`) and the calldata
  path (`read_calldata_zk` + `verify_zk_raw`, the verdict of invariant 1) are **not** affected.
  It would be Critical for any component that trusted `verify_zk` / `prover::verify` /
  `verify_transact` on bytes it did not make itself. Today the only caller outside tests and
  benches is the wallet's self-check of its own proof (`crates/p00r-pool-wasm/src/lib.rs:520`).
- **Breaks:** AUDIT-SCOPE §3 "Forged spend" for the in-scope Rust verifier
  (`crates/p00r-stark/src/zk.rs`, `verify_zk`); the spirit of invariant 8 (46 queries are checked)
  on that path. Invariant 1 as worded (calldata bytes) still holds.
- **Confidence:** confirmed by a run.
- **Stage:** private testnet; nothing deployed reads bincode proofs.

## Affected code

- `crates/p00r-stark/src/zk.rs:540-598` (`verify_zk_mmcs`): checks the lengths of `trace_local`,
  `trace_next`, `quotient` and the range of `degree_bits`, then hands `proof.opening_proof` to
  the PCS as it is. Nothing checks the shape of `opening_proof`.
- `crates/p00r-pool-stark/src/prover.rs:424-447` (`verify`, used by `verify_transact`,
  `verify_deposit`): pins the height, requires the canonical bincode encoding, then `verify_zk`.
- Root cause in the pinned dependency, `p3-fri` 0.4.3-succinct:
  - `two_adic_pcs.rs`, `TwoAdicFriPcs::verify`: `proof.query_openings.iter().zip(&fri_challenges.query_indices)`
    builds one reduced opening per **query opening present**; their number is never compared
    with `num_queries` (only `fri_proof.query_proofs.len()` is, in `verify_shape_and_sample_challenges`).
  - `verifier.rs`, `verify_challenges`: `izip!(&challenges.query_indices, &proof.query_proofs, reduced_openings)`
    stops at the shortest list. With zero reduced openings no query is verified: no Merkle
    path, no fold, no final-value comparison.
  - `log_max_height = proof.commit_phase_commits.len() + log_blowup`: the number of FRI rounds
    is the proof's, not `degree_bits`.

## What an attacker does

With `query_openings = []` the PCS check is empty, so the only thing left is the out-of-domain
identity `C(zeta) / Z_H(zeta) = sum_i L_i(zeta) q'_i(zeta)`, whose every input is a value the
prover claims. zeta depends only on the header and the two roots (any bytes), so the forger:

1. picks any public values, any two "roots", any claimed trace values (the test uses all zeros);
2. replays the transcript to alpha and zeta, evaluates the folded constraints at zeta, and sets
   one claimed quotient value to `C(zeta) / (Z_H(zeta) L_0(zeta))`;
3. empties `query_openings` (optionally also the FRI roots and the per-query FRI steps);
4. grinds the 20-bit witness (about 2^20 Keccak calls, well under a second).

No trace, no witness, no Merkle tree. The result is a 12,372-byte "proof" of any statement.

## Reproducer (run)

`crates/p00r-pool-stark/tests/audit_fable_proto_bincode_forgery.rs` (new file). It takes the
committed honest base `differential-p2/base-0` only for a well-formed struct, changes **every**
public value, forges as above, and asserts that `prover::verify` returns `Ok`. The test passes
while the issue exists and fails once it is fixed.

```
cd crates/p00r-pool-stark
cargo test -j2 --locked --features params-p2 --test audit_fable_proto_bincode_forgery -- --nocapture
```

Observed (2026-12-09, this tree):

```
running 1 test
forged proof (keep_fri_shape=true): 111252 bytes, query_openings=0, fri commits=8, prover::verify -> Ok(())
  to_calldata of the forged proof: refused: Malformed("shape")
forged proof (keep_fri_shape=false): 12372 bytes, query_openings=0, fri commits=0, prover::verify -> Ok(())
  to_calldata of the forged proof: refused: Malformed("shape")
test a_bincode_proof_without_query_openings_is_accepted_for_a_false_statement ... ok
test result: ok. 1 passed; 0 failed
```

Expected: `Err(Refused(..))` for both. The same test first checks that the honest proof is
refused for the changed public values, and that the calldata encoder refuses the forged proof
(so it cannot reach the contract in this form).

## Same root cause, reasoned, not run

The verifier takes other shapes from the bincode proof too. Each of these is a weaker check on
the bincode path only; the calldata reader builds all of them itself with exact sizes.

- `query_openings[q]` with fewer than two batches: `izip!(query_opening, &rounds)` stops early,
  so a round (trace or quotient) is not opened for that query.
- An opened row narrower than the claimed widths: `izip!(mat_opening, ps_at_z)` stops at the
  row's length, and `SaltedMmcs::verify_batch` (`salted.rs:203`) hashes whatever width is sent
  (it checks the salt and the path length, not the row widths). The claimed values of the
  missing columns are then bound to nothing.
- `commit_phase_openings` shorter than the FRI roots: `izip!` in `verify_query` folds fewer
  rounds and compares an unfolded value with the final value.
- `commit_phase_commits.len() != degree_bits`: the query index width and the number of folds
  follow the proof.
- `FieldMerkleTreeMmcs::verify_batch` (`p3-merkle-tree` 0.4.3, the FRI trees) has no path-length
  check: a FRI opening of any depth that hashes to the root is taken.
- The degree-4 build and the plain `p00r_stark::verify` (`p3_uni_stark::verify` on a bincode
  `StarkProof`) go through the same `p3-fri` code.

## Proposed fix (not applied)

Either of:

1. In `verify_zk_mmcs`, before `Pcs::verify`, require the exact shape:
   `query_openings.len() == num_queries`; each with 2 batches whose `opened_values` have the
   widths `split.parts()` and `[quotient_width]`; `fri_proof.commit_phase_commits.len() == degree_bits`;
   `query_proofs.len() == num_queries`, each with `degree_bits` steps whose paths are
   `degree_bits + log_blowup - 1 - i` long. Return `InvalidProofShape` otherwise.
2. Make `prover::verify` a thin wrapper: `to_calldata` then `verify_calldata`, so that one
   verifier (the strict calldata reader, which fixes every size) judges both encodings.

Then flip the assertion of the reproducer (it should refuse) and keep it as a regression test.
Until fixed, document that `verify_zk` / `verify_transact` are for proofs the caller made.
