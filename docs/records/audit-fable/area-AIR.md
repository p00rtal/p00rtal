# audit-fable, area AIR: the p00l's transact circuit and its generated constraint program

Stage: private testnet. Reviewed blind (no earlier audit material read), 2026-12-09, configuration
P2 (`--features params-p2`). One finding (Low, latent). No forged spend, double spend or drift
found; what was verified by execution and what only by reading is marked in each line.

## What was reviewed

| File | What |
|---|---|
| `crates/p00r-pool-stark/src/air.rs` | `PoolAir::eval` constraint by constraint (transact: 669; deposit read only), `schedule`, `Cols`, `pv_t` |
| `…/src/poseidon2.rs` | `permute_with`, `external_layer`, `internal_layer`, `constants`, `h`, the tags |
| `…/src/note.rs` | `Keys`, `Note`, `commitment`, `LeanImt`, `Path`, `Frontier`, `bytes_to_digest`, `ExtData::hash` |
| `…/src/prover.rs` | `transact_trace`, `Rows::blinded_with`, `prove_proof_with`, `verify`, `verify_calldata`, `transact_public` |
| `…/src/evalgen.rs` | `Tape` (walk, folding), `Plan` (x^7 and fusing), `Encoded::of/blob/run`, `verifier_contract_p2`'s template, the drift tests |
| `…/src/check.rs`, `config.rs`, `tests.rs` | the row checker, parameters, existing tests |
| `contracts/src/stark/PoolStarkVerifierP2.sol` | the Yul interpreter (offsets, op decoding, `fadd/fsub/fmul/fmulb`, the fold), `_deployData`; `DATA0` decoded and run |
| `contracts/src/private/v2/PrivatePoolV2.sol` | `publicValues`, `_limbs`, `_lanes`, `_canonical`, `_av`, `deposit`'s commitment, `transact`'s checks (order and meaning only); the same builders in `PrivatePoolV2X`, `PrivatePoolV2XF` |
| `crates/p00r-stark/src/zk.rs` | only what the AIR relies on: `TraceSplit`, `next_columns`, `random_rows_needed`, how `verify_zk_mmcs` folds and which selectors it uses |

## Findings

| id | severity | one line | reproducer | run |
|---|---|---|---|---|
| [F-AIR-01](F-AIR-01-public-outflow-limbs-not-range-checked.md) | Low (latent) | The AIR does not range-check the public outflow limbs: with limbs ≥ 2^24 the balance holds only mod p (a proof for "100 + p leaves" from notes worth 100 is accepted) and the `pa` check can be switched off. Every p00l builds 24-bit limbs itself, so it is not reachable on chain today. | `crates/p00r-pool-stark/tests/audit_fable_air_witness.rs::accepted_by_design_f_air_01_…` | Rust verifiers (bincode and calldata): run, accepted. Solidity: not run (needs the P2 compile) |

## Invariants and threats: verdicts

| Invariant / threat | Verdict | How it was checked |
|---|---|---|
| §4.3 the constraint program in `DATA0` evaluates exactly the 669 constraints | **holds** | Run: `audit_fable_air_blob` b01, b02, b03. The blob is taken from the committed `.sol`, the loop bounds and slot offsets are parsed from the committed Yul, and an interpreter transcribed from that Yul (not `Encoded::run`) folds it. b01: equal to `PoolAir::eval` through Plonky3's `VerifierConstraintFolder` at 6 random extension points. b03: on a real proof's 508 openings read from the calldata at offset 65, with alpha and zeta from the transcript, `fold / Z_H(zeta) == quotient(zeta)`; changing any of 49 bound public values, an opening or alpha breaks it. b02: every one of the 508 openings, public values 0..50 and the three selectors reach the fold. Reading: `fmul` is multiplication mod x^5 − 2, the slot arithmetic (508/58/3/245/2991 slots, 18803/20141/21121 byte offsets) is consistent, records read only earlier slots (asserted in the interpreter). Not run: the Yul itself in an EVM. |
| §4.3 the committed contract is byte for byte the generator's output | **holds** | Run: the crate's `the_committed_p2_contract_matches_the_generator` (baseline run, passes). Two different AIRs cannot give the same text: the blob carries every constraint, constant, public-value index and the column split. |
| §3 Forged spend through an under-constrained AIR | **holds** (with F-AIR-01's caveat on the public limbs) | Reading: every constraint group. Run: `audit_fable_air_witness` a01–a10: 17 forged traces (asset conversion by a non-boolean slot bit, negative limb, limb ≠ digits, balance mod p with free carries, note outside the tree by VSUM = 0 / pass-up path / NODE register jump, a scheduled row switched off, slot assets switched between rows, free output rho, NODE-tagged hash spent as a note, a phase bit on a blinding row). Each breaks only the intended constraint group and both Rust verifiers refuse the proof. Run: `audit_fable_air_blob` s03: all 25,152 scheduled cells changed by +1; the 3,530 free ones are bits, digits, carries and registers on rows whose role does not read them, nothing else. |
| Gating on real rows versus the 192 blinding rows; wrap at the last row | **holds** | Reading: the phase columns are fully determined (e_0 on row 0, shift, none after row 63), so no selector is free. Run: s02 (with all phase columns 0 no constraint acts, inner row, last row, and the wrap to row 0; with a phase bit set 324 act), a06, a10. |
| The 58 public values are bound | **holds** | 0..50 are in constraints (s01, b02); `root` only when an input has value (by design: the p00l checks the ring; recorded by `accepted_by_design_two_dummies_and_any_root`), `pa` only when its slot's outflow is nonzero (by design, the p00l sets 0). 50..58 (`extHash`) are in no constraint: bound by the transcript only (other reviewers' area). |
| Poseidon2 in the AIR = `poseidon2.rs` | **holds** | Reading: the AIR calls the same `permute_with`; each S-box input is the symbolic expression of the previous columns, so every round is chained; `active · (col − x^7)`. Run: a05d (one S-box output changed: refused), s03 (every IN and SBOX cell bound). Parameters: (8, 21) rounds asserted against Plonky3's 128-bit function (existing test); gcd(7, p − 1) = 1; the external layer equals Plonky3's (existing test); internal matrix J + diag: `audit_fable_air_poseidon2_matrix.py` (run) finds the characteristic polynomial of M^k irreducible for k = 1..48 (the paper's condition), and Plonky3's layer is R^-1 times this matrix (read in the dependency's source). |
| Domain separation (commitment / nullifier / node / keys) | **holds** | Reading: tag in lane 16 fixed per row by the phase, lanes 17..23 zero, seven distinct tags. Run: a09. A tree node cannot pass for a note: leaves are CM-tagged (deposits are hashed by the p00l, outputs by the AIR). |
| Merkle membership | **holds** | Reading: 24 PATH rows, `right`/`empty` boolean, side by `right`, both inputs against public values 0..8; free `empty` bits only skip levels, and a chain of NODE hashes from a CM-tagged value to the root exists only for a real leaf. A dummy input skips the root check only if VSUM = 0, VSUM is the limb sum on the CM_IN row (limbs < 2^24, so 0 only for value 0) and is carried to the NF row. Run: a04a/b/c. |
| §3 Double spend through nullifier derivation | **holds** | Reading: `nf = h(nk, cm, NF)`, `nk = h(sk, 0, NK)`, `pk = h(sk, 0, PK)` with the same `sk` forced on the two rows, `pk` inside `cm`; no leaf index or other free value enters, so one commitment has one nullifier; commitments are unique (deposit rho = leaf index, output rho = the input's nullifier). `nf0 ≠ nf1` is the p00l's check (present in V2, Split, V2X, V2XF). Run: a05a–d, a08. |
| Balance, no wrap mod p | **holds** for notes; **F-AIR-01** for the public limbs | Reading: with all limbs < 2^24 and carries in [−3, 2] every equation's terms are below 6·2^24 < p, so they are integer equations and Σ e_q 2^(24q) = 0 exactly. Run: a02, a03 (an output of 800 + p needs carries outside the range: refused), a01, a07. |
| Canonical representation of digests | **holds** | Reading: the p00l checks nullifiers and commitments lane by lane (`_canonical`), the root by equality with its ring, and the verifier refuses public values ≥ p (`StarkVerifier5.sol:439`). |
| Constraint degree versus quotient chunks | **holds** | Run: s01. True maximum degree 8 with `is_transition` counted (Plonky3's symbolic count ignores it; no transition constraint exceeds 5); log quotient degree 3; histogram deg 2: 267, 3: 111, 4: 16, 5: 56, 7: 6, 8: 213. |
| §4.14 zero knowledge, the AIR's part | **holds as far as checked; the simulator argument was not attempted** | Reading: 192 blinding rows ≥ `random_rows_needed` = 112 (asserted in `prove_proof_with` for every build); all non-phase columns uniform from the OS on those rows; the phase columns are 0 there and are public constants on every row, so their openings carry nothing; there are no periodic or preprocessed columns. Run: z01 (329 non-phase columns: 192 distinct values of 192 on the blinding rows, nothing repeats between two traces; 64 phase columns 0), s02 (no constraint restricts a blinding row), the crate's `privacy` tests (baseline, pass). |

## Checked, not confirmed (no finding)

- **Free `empty` and `right` bits, no leaf index.** A prover may skip any level. I could not turn it
  into membership of a value that is not a leaf (argument above; a04b refused).
- **A second public-value vector for one proof** exists only through F-AIR-01's limbs.
- **Interpreter default branches.** In the Yul, inner ops 0, 3, 7 all mean "negate" and outer ops
  3, 5, 6, 7 all mean "z − r"; the committed blob uses only the defined codes (asserted in b01),
  so nothing follows from it.
- **Yul memory.** `data` and the slots are taken from the free pointer without zeroing; every
  slot is written before it is read and the three 32-byte over-reads stay inside the 63 bytes of
  padding. Read only.
- **Commitment hiding against someone who knows P.** `cm = h(av, h(P, nf, R), CM)` with `nf`
  public has no randomness besides P's blinding; the wallet draws a fresh blinding per note
  (`p00r-pool-wasm`, read briefly), so P is not reused. Outside this area.

## Notes for the maintainers (not findings)

- The drift test compares text and runs only with `--features params-p2`; b01/b03 are a semantic
  check of the committed blob that could join the crate's tests.
- Stale comments: `air.rs:391` says "8 base-8 digits" (the code has 12 base-4 digits per limb);
  the module header of `air.rs` and of `zk.rs` still give the degree-4 numbers (21 queries,
  2 × 4 equations, "the last N/2 rows") beside P2's.

## Not covered

- The Yul run in an EVM, and any forge test: the P2 contract was not compiled (machine rule). The
  Solidity side of F-AIR-01 is therefore reasoned.
- `StarkVerifier5` (selectors at zeta, the quotient recombination, canonical checks of the
  openings, the transcript) and everything of `p00r-stark` beyond the items listed: other areas.
  b03 uses the Rust formulas for the selectors and the quotient.
- The zero-knowledge simulator argument (masked chunks, the randomizer, unsalted FRI trees) and
  the algebraic security of Poseidon2 at these parameters beyond the checks listed.
- `Poseidon2BB24Hasher.sol` against `poseidon2.rs` (its drift test is in the default build).
- The deposit AIR beyond a reading (not deployed; its public limbs are unchecked like F-AIR-01's).
- The degree-4 default configuration.

## Tests and scripts added (new files only)

| File | Contents | Command | Result |
|---|---|---|---|
| `crates/p00r-pool-stark/tests/audit_fable_air_witness.rs` | own raw trace builder; a00 honest; a01–a10 forged statements (refused); two accepted-by-design cases incl. F-AIR-01; z01 blinding rows | `cargo test --locked -j2 --features params-p2 --test audit_fable_air_witness -- --nocapture` | 14 passed, 12 s |
| `crates/p00r-pool-stark/tests/audit_fable_air_blob.rs` | b01–b03 committed blob versus the AIR; s01 degree and public values; s02 gating; s03 free-cell map | `cargo test --locked -j2 --features params-p2 --test audit_fable_air_blob -- --nocapture` | 6 passed, 16 s |
| `docs/records/audit-fable/audit_fable_air_poseidon2_matrix.py` | the internal matrix's minimal-polynomial condition | `python3 -I docs/records/audit-fable/audit_fable_air_poseidon2_matrix.py` | no failing power in 1..48 |

Baseline before any of this: `cargo test --locked -j2 --features params-p2` in
`crates/p00r-pool-stark`: 28 passed, 0 failed, 1 ignored. Both test files are empty without
`params-p2` (file-level `cfg`), so the default build is unaffected. No existing file was edited.
