# audit-fable, area WIRE: byte format, Merkle multi-proofs, the two-transaction split

Date 2026-12-09. Stage: private testnet. Reviewer worked blind (no earlier audit records read).
Scope: AUDIT-SCOPE §4 invariants 1 (parsing and Merkle part), 2, 4, 9, 11, 15.

**Result: no finding.** Every invariant of this area holds as far as I could check; what was
checked by execution and what only by reading is separated below. No `F-WIRE-*` file exists
because nothing I suspected survived a test.

## What was reviewed

| File | Functions |
|---|---|
| `contracts/src/stark/StarkVerifier5.sol` | `_verify`, `_begin`, `verifyPart1`, `verifyPart2`, `_packState`, `_alphaPowers`, `_powers`, `_friChallenges` (seed), `_drawIndices`, `_proofLength`, `_reducePrep`, `_queries`, `_fold`, `_xOf`, `_mroot`, `_hashCd`, `_cdWord`, `_dotRow`, the transcript helpers (`_tNew`, `_tU32`, `_tCd`, `_tSqueeze`, `_tBits`) for memory use |
| `contracts/src/stark/PoolStarkVerifierP2.sol` | `verifyTransact`, `_checkDegree`, the constructor's parameters |
| `contracts/src/private/v2/PrivatePoolV2Split.sol` | `transactPart1`, `transactPart2`, `_entry` (only how the state hash is bound) |
| `crates/p00r-stark/src/calldata.rs` | `layout`, `replay`, `read_header`, `check_degree`, `challenges_of`, `layout_of_zk`, `put_queries`, `try_to_calldata_zk`, `split_calldata_zk(_at)`, `split_lengths`, `Reader`, `read_calldata_zk`, `from_calldata_zk`, `canonical_rows` |
| `crates/p00r-stark/src/multiproof.rs`, `salted.rs`, `hash.rs`, `challenger.rs` | all |
| `crates/p00r-pool-stark/src/prover.rs` | `to_calldata`, `verify_calldata`, `split_calldata` |
| `crates/p00r-pool-stark/src/bin/verdiff.rs` | the header (corpus format), `rust_verify`, `pv_canonical`, `cut`, `split`, `recut` |

## A real EVM run without the big compile

The cached artifact `contracts/out/PoolStarkVerifierP2.sol/PoolStarkVerifierP2.json` is current:
its metadata's source hashes equal keccak256 of today's `StarkVerifier5.sol`, `BabyBear5.sol` and
`PoolStarkVerifierP2.sol` (checked with `cast keccak`; solc 0.8.33, via-IR, 200 runs). Its creation
bytecode (39,692 B) is copied into `contracts/test/audit-fable/wire/AuditFableWireP2Code.sol` as a
hex constant; the test deploys it with `create` (so the constructor runs: the immutables are set
and the data contract is deployed as in production) and calls it through an interface. Nothing
imports the verifier's source; the compile is 21 small files, 33 s (memory not measured; no large solc process was seen).

```sh
cd contracts && FOUNDRY_SRC=test/audit-fable/wire FOUNDRY_TEST=test/audit-fable/wire \
  FOUNDRY_SCRIPT=test/audit-fable/wire FOUNDRY_OUT=out/audit-fable-wire \
  FOUNDRY_CACHE_PATH=cache/audit-fable-wire \
  ../ops/forge-slot.sh forge test -vv --gas-limit 9223372036854775807
```

Observed: `10 tests passed, 0 failed` (19 s). The test lives in its own subdirectory so that the
restricted `FOUNDRY_SRC` never pulls another reviewer's file in. If the verifier's sources change,
`AuditFableWireP2Code.sol` is stale and must be regenerated from a fresh artifact.

## Invariants

| # | Invariant | Verdict | How |
|---|---|---|---|
| 1 | Solidity accepts iff Rust accepts (parsing, Merkle) | **holds** (no counterexample) | Reading: both sides refuse the same shapes (length = header + what the drawn indices imply; canonical header words, final value, grinding witness, FRI sibling values; row and salt words any u32, hashed as sent, reduced). Run, EVM: 14 bases accepted; 1,334 single-bit flips over parts 1 and 2 of bases 0 and 7 and 2,048 consecutive tail bytes of part 2 of base 2, all refused. Run, Rust: the same bases accepted; 2,281 mutations (every height byte, about 96 lengths a base, extensions, moved chunks, single bytes, words + p) all refused. Model (not EVM): a hand port of `_proofLength` equals `calldata::layout` on 20,000 random index sets and on both halves of each; a hand port of `_mroot` equals `multiproof::decode` (same root, same nodes consumed) on all 65,535 non-empty subsets of a depth-4 tree. |
| 2 | Split = one transaction | **holds** | Run, EVM: for 14 bases `verifyTransact`, `verifyPart1`, `verifyPart2` all accept. Run, Rust: `split_calldata` reproduces the committed `.p1`/`.p2` byte for byte; part 1 = header + the first `u/2` row pairs, part 2 = the other row pairs, in order; each part's two input multi-proofs reach the header's roots from its own rows alone (ported walk); part lengths equal the ported Solidity formula for each half. Reading: where a FRI pair's two positions fall in different parts each part takes the other value from calldata and authenticates the same leaf against the same root at the same position and depth, which is the one-transaction check under collision resistance. Known corner, not a finding: a proof whose 46 draws give fewer than 2 distinct indices is accepted in one transaction and refused by the splitter and by `verifyPart1` (probability about 4096^-45; the code says so). |
| 4 | Part 2 bound to part 1's state | **holds** | Run, EVM: state is 26 words; words 1, 2, 3, 4, 9, 10..17 equal n = 8, keccak of the 58 public value words, the header's roots, final value and FRI roots for all 14 bases. Run, Rust against the EVM's bytes for base-0: the 46 indices are the keccak chain of word 0 (so the upper half follows from the stored seed alone), words 5, 6, 18..25 are the transcript's zeta, batching challenge and betas, words 7, 8 are c1 and c2 recomputed from the header. Run, EVM: one bit changed in any of the 26 words with the hash recomputed is refused (low bit, a high coefficient bit, dirty bits above 160 and above n); 27 words refused (`SplitStateMismatch`), an empty state refused; another proof's public values refused (`SplitStateMismatch`); another proof's part 2 refused; part 1's query section as part 2, part 2 behind the header as part 1, the whole query section as either: refused. Reading: `PrivatePoolV2Split` stores `keccak(keccak(state), nf0, nf1, until)`, so every byte of `state` is covered; part 2 re-derives only the indices and the powers of the batching challenge and trusts the rest, all of which part 1 computed or read from the header. Each distinct index is in exactly one part: `c.u = u / 2` from `indices[0]` in part 1, `u - u / 2` from `indices[u / 2]` in part 2, after the same sort and de-duplication (bases with 44, 45 and 46 distinct indices, so both parities and repeated draws, ran on the EVM). |
| 9 | Merkle paths; no leaf/node domain separation | **holds** | Reading: depth is `logMax` (12) for the two input trees and `logMax - 1 - i` (11 down to 4) for FRI round i, fixed by immutables and the pinned height, never by the proof; a multi-proof is walked exactly `depth` levels from digests the verifier computed itself from 1,588-, 356- and 40-byte preimages, so an inner node (64-byte preimage) can stand in for a leaf only through a Keccak collision between preimages of different lengths; the smallest tree has 16 leaves (no depth-0 or depth-1 tree exists under P2). A sibling is read only when the neighbour is not the next entry of the sorted distinct list. Model run: exhaustive depth-4 comparison above, plus: no sent node is one the opened leaves compute, no node is sent twice, a changed node or two swapped unequal nodes change the root (sampled subsets). EVM run: every tail byte of part 2 (the last FRI rounds' siblings and nodes) counts. |
| 11 | Calldata bounds | **holds** | Run, EVM (`test_wire_abiLayoutsAndBounds`, `test_wire_abiOverlap`, `test_wire_part2Abi`): proof tail cut off calldata by 1 byte, 32 bytes, half: refused; length word one past calldatasize: refused; one byte more or less with the bytes present, or taking an ABI padding byte in: `InvalidProofShape`; dirty bits 2^64, 2^128, 2^255 and a wrapping length in the proof's length, the public values' length and the proof's offset: refused; offsets at calldatasize: refused; 57 and 59 public values: `PublicValuesLength`; a public value + p or with a dirty top byte: `NonCanonical`; arguments aliased onto each other: refused; empty and one-byte proofs, parts and states: refused. Two ABI layouts of the same arguments (public values first, unpadded proof last) and trailing bytes after the arguments are accepted: expected, the verdict depends on the argument values only. Reading: every `calldataload` past the header happens after the exact length check; reads that touch bytes past the proof's end (`shr(224, ..)`, `shr(96, ..)`) discard them. |
| 15 | Gas | **holds** | Run, EVM: over the bit-flip sweeps the dearest refusal costs 7,212,962 against an accept of 7,210,239 (part 1) and 2,593,756 against 2,576,343 (part 2, base 7): a refusal never costs more than an accept plus about 17,500 gas. Reading: every loop bound is an immutable, the pinned height or a count derived from the 46 draws; the public values' length is checked before the loop over it; `state`'s length is checked before it is copied. |

## Checked, not confirmed (suspicions that did not survive)

- **An index opened in neither part / duplicates moving the cut.** The cut is taken after
  de-duplication on both sides; bases with repeated draws (u = 44, 45) pass on the EVM and their
  rows partition exactly.
- **A FRI layer or the final value checked in one half only.** `_fold` runs all 8 rounds and the
  final comparison in both parts over that part's own positions.
- **Part 2 accepting a state part 1 did not produce.** Needs a second preimage of the stored entry;
  the bare `verifyPart2` does accept a hand-made self-consistent state (documented in the
  contract and in AI-HARNESS), the p00l does not reach it.
- **Depth or height confusion.** `n` is pinned to 8 in every entry point including the state's n
  word (a dirty n word is refused on the EVM).
- **Trailing or interior bytes not consumed; two encodings.** The length is exact and the walk
  consumes exactly it (formula port); the only second encoding is the documented prover-built
  `v + p` row or salt word. A third party's `+ p` on a row word is refused by the Rust verifier
  (run) and its bit flips by the EVM (run).
- **`RawLeaves` keyed by (root, index) colliding when trace root = quotient root.** A proof valid
  under equal roots needs a 1,588-byte and a 356-byte leaf with one digest: a collision.
- **A Rust panic on hostile calldata** (the relayer runs `split_calldata` on a user's proof): none
  in 2,281 mutations under `catch_unwind`; by reading, the remaining panics (`multiproof::encode`'s
  asserts, an inverse of zero when zeta is a base-field domain point) need a collision or a
  2^-124 event.
- **Transcript scratch overrun / free-pointer mistakes in assembly.** `_tU32` writes 28 bytes past
  the pending end, inside the `cap + 0x20` spare; `_tNew(0)` in part 2 only squeezes; `_fold` and
  `_mroot` write in place behind their read position; the row buffer is sized for the largest leaf.

## Observations (not findings)

- The splitter does not verify: it cuts any calldata the strict reader takes, including one with
  changed query data. A relayer must call `verify_calldata` (or `part1State` / `checkPart2`)
  before it pays for part 1. The code comments say this.
- A single changed byte behind the header costs the Rust path a full verification (about half a
  second in the test profile): fine for a judge, worth a rate limit where a service verifies
  user-supplied proofs.

## Not covered

- Field arithmetic, the constraint program, the transcript's order, zero knowledge and the
  soundness numbers (other areas). `_dotRow` / `_lazySum` lane bounds were read, not tested.
- A prover-built word `v + 2p` (it fits in a u32 for small v): accepted by both sides by reading
  (both reduce any u32); making one needs a modified prover, not done.
- The full committed corpora (`cases.bin`, `split-cases.bin`) were not replayed by me.
- A full 8-bit sweep of every byte (143 KB a base); I sampled about 3,400 positions on the EVM.
- The p00l's lock state machine beyond how it binds the state hash.
- The ported `_proofLength` and `_mroot` are my transcription of the assembly, not the EVM; the
  EVM itself was exercised only on real proofs and their mutations.

## Tests added (new files only)

| File | What | Run |
|---|---|---|
| `contracts/test/audit-fable/wire/WireArtifact.t.sol` | 10 tests on the real verifier bytecode | command above: 10 passed |
| `contracts/test/audit-fable/wire/AuditFableWireP2Code.sol` | the cached creation bytecode as a constant | (used by the test) |
| `crates/p00r-pool-stark/tests/audit_fable_wire.rs` | 5 tests: bases and split, ported length formula and multi-proof walk, EVM state against a Rust derivation, mutations without a panic | `cd crates/p00r-pool-stark && cargo test -j2 --locked --features params-p2 --test audit_fable_wire -- --nocapture`: 5 passed, 38 s |
