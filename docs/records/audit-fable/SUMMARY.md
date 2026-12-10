# audit-fable: summary of the blind review of 2026-12-09

Stage: **private testnet**. Code: main `296f08ee9`. An AI pre-audit pass (Claude Fable 5.2: one lead, six
independent reviewers with no access to earlier reviews), **not an audit**. Test networks only; nothing reviewed
here holds value. Scope: `audit-kit/AUDIT-SCOPE.md` (the P2 STARK verifier and the p00l) plus, as item 4, the
two features that landed on 2026-12-09 (a name transfer voids its payment records; open fronting with signed
quotes). The comparison with the earlier pre-audits is in [COMPARISON.md](COMPARISON.md), written after the
findings.

## Result in one table

| Area | Critical | High | Medium | Low | Info | File |
|---|---:|---:|---:|---:|---:|---|
| PROTO: transcript, FRI, field arithmetic, out-of-domain check | 0 | 0 | 1 (off-chain) | 0 | 0 | [area-PROTO.md](area-PROTO.md) |
| WIRE: byte format, Merkle multi-proofs, the split | 0 | 0 | 0 | 0 | 0 | [area-WIRE.md](area-WIRE.md) |
| AIR: the circuit and the generated constraint program | 0 | 0 | 0 | 1 (latent) | 0 | [area-AIR.md](area-AIR.md) |
| POOL: the p00l's use of the verifier | 0 | 0 | 0 | 1 | 0 | [area-POOL.md](area-POOL.md) |
| SOUND: the soundness claim | 0 | 0 | 1 | 0 | 3 | [area-SOUND.md](area-SOUND.md) |
| NAMES (item 4): transfer voids payment records | 0 | **1** | 1 | 2 | 1 | [area-NAMES.md](area-NAMES.md) |
| FRONT (item 4): open fronting, signed quotes | 0 | 0 | 2 | 2 | 0 | [area-FRONT.md](area-FRONT.md) |
| **Total** | **0** | **1** | **5** | **6** | **4** | |

**No way was found to make the on-chain verifier accept a false statement, to double-spend, or to take
someone's note.** The one High and four of the five Mediums are in the code that landed the same day (item 4)
and in an off-chain helper; none puts value at risk on the test networks.

## Findings

| Id | Sev. | One line | Reproducer | Run? |
|---|---|---|---|---|
| [F-NAMES-01](F-NAMES-01-name-set-signs-the-previous-owners-values-again.md) | **High** | `p00r name set` on a transferred name starts from the previous owner's values and signs them again as the new owner's; every reader then pays the previous owner. CLI only; the app is right. | `crates/p00r-cli/tests/audit_fable_names.rs`, `crates/p00r-sdk/tests/audit_fable_names.rs` (`finding_01_*`) | yes (lead re-ran the SDK test; read `main.rs:930`, `name.rs:552`) |
| [F-NAMES-02](F-NAMES-02-empty-log-answer-reads-as-no-transfer.md) | Medium | The void rule fails open: an empty or one-block-stale `eth_getLogs` answer reads as "not transferred". | same files, `finding_02_*`; `web/app/audit_fable_names.test.mjs` | yes (SDK, CLI, app); worker by reading |
| [F-PROTO-01](F-PROTO-01-bincode-verifier-accepts-proof-without-queries.md) | Medium, off-chain | The Rust verifier of the internal (bincode) proof format accepts a forged proof of any statement: `p3-fri` 0.4.3 does not count `query_openings`. The on-chain verifier and the calldata path are not affected. | `crates/p00r-pool-stark/tests/audit_fable_proto_bincode_forgery.rs` | yes |
| [S-2](area-SOUND.md) | Medium, claim | The only proven figure (62 bits, 20 of them grinding) is inside the scope's own adversary (2^60–2^80 hashes). Not a break: no known attack is near it. No value before the cryptographer's check. | `soundness_rederive.py` | yes |
| [F-FRONT-01](F-FRONT-01-cheapest-quote-captures-the-offer.md) | Medium | The lowest quote takes the visitor's offer for itself alone; a quote is free and commits to nothing, so a fronter that quotes low and never pays turns the fast payout into the slow claim. Real once outside fronters are admitted. | `web/app/audit_fable_front_pick.mjs`; `repro/FRONT/` | partly (pick, store, replay); on-chain exclusivity read |
| [F-FRONT-02](F-FRONT-02-quote-store-unbounded-under-any.md) | Medium, only with `any` | One stored quote file per fresh key, never pruned; each GET re-verifies all (3,000 quotes: 572 ms, 1 MB). | `repro/FRONT/` | yes, private copy |
| [F-AIR-01](F-AIR-01-public-outflow-limbs-not-range-checked.md) | Low, latent | The circuit does not range-check the public outflow limbs; with limbs ≥ 2^24 the balance holds only mod p. Every p00l contract builds the limbs in range today, so not reachable on chain. | `crates/p00r-pool-stark/tests/audit_fable_air_witness.rs` | yes in Rust; Solidity reasoned |
| [F-POOL-01](F-POOL-01-part1-lands-when-part2-cannot.md) | Low | Part 1 can land (lock, proof used) when part 2 can no longer land: gas drop refused by the recipient, the reserve floor, a wrong-length ciphertext. The relayer pays part 1 for nothing. | `contracts/test/audit-fable/PoolPart2Doomed.t.sol` | yes (mock verifier) |
| [F-NAMES-03](F-NAMES-03-pending-resolution-carries-the-values.md) | Low | A voided name's resolution still carries the old addresses in its public fields (only the pay functions refuse). | SDK / CLI tests `finding_03_*` | yes |
| [F-NAMES-04](F-NAMES-04-one-time-receivers-outlive-the-record.md) | Low | The worker's resolver hands out one-time receivers for a void or changed record (payee: the current owner's earlier address). | `repro/audit_fable_names_worker_resolver.rs` | yes, private copy |
| [F-FRONT-03](F-FRONT-03-clients-take-quotes-unverified.md) | Low | The tab and the CLI check no quote signature; bounded by Cap A (500 bps). | `web/app/audit_fable_front_pick.mjs` | yes (tab, worker); CLI read |
| [F-FRONT-04](F-FRONT-04-quote-ttl-range-ends-unusable.md) | Low | `FRONT_QUOTE_TTL` 60 and 900 are refused by the endpoint; below 90 s the quote has gaps. 300 s (live) is fine. | `repro/FRONT/` | yes |
| [F-NAMES-05](F-NAMES-05-transfer-invariant-misses-partial-clears.md) | Info | `invariant_transferClearsRecords` passes on a mutant that clears only some fields. | `repro/audit_fable_names_transfer_mutant.md` | yes, private copy |
| [S-1](area-SOUND.md) | Info | Wording: at m = 3 the Johnson figure is limited by the query term (2^−101.8), capped by the batching term (2^−104.3). | `soundness_rederive.py` | yes |
| [S-3](area-SOUND.md) | Info | What the 101.5 estimate assumes: the list for the cryptographer. | — | — |
| [S-4](area-SOUND.md) | Info | No quantum soundness statement is made; what one would need. | — | — |

## The soundness verdict

"62 bits proven under unique decoding and an estimated 101.5 under the Johnson-bound analysis, conditional on a
cryptographer's check" is **arithmetically right** (re-derived independently: 61.98 and 101.53) and fair as a
sentence. Add two things wherever it is quoted: the proven figure is below the top of the kit's threat model
(S-2), and the figure is limited by the query term, not the batching term (S-1). The list for the cryptographer
is in area-SOUND.md.

## What was verified by execution, and what was not

- **On the real verifier bytecode in an EVM** (the cached `308f9baa`-source artifact, deployed with `create`,
  21 small files compiled): all 14 committed bases accepted through `verifyTransact`, `verifyPart1` and
  `verifyPart2`; about 3,400 bit and byte mutations, state-word changes, splices and ABI games refused; the
  dearest refusal costs about 17,500 gas more than an accept (`contracts/test/audit-fable/wire/`).
- **In Rust:** 17 forged traces refused; the constraint blob of the committed contract equals the Rust AIR at 6
  random points and on a real proof; transcript binding of 21 header fields and public values; 2,281 calldata
  mutations refused; the crate's 28 tests pass.
- **By reading or by a model only:** the transcript order and FRI folding of `StarkVerifier5` against Rust
  (step by step, not differential-fuzzed here); `BabyBear5` through a Python transcription; `_proofLength` and
  the multi-proof walk through ports; the contract's Yul interpreter (the blob was run by a transcription, not
  in the EVM); the p00l with a mock verifier.
- **Not done:** the full committed corpora (`cases.bin`, `split-cases.bin`) were not replayed; no P2 compile
  (needs 12 GB); the zero-knowledge simulator argument; `Poseidon2BB24Hasher.sol` against `poseidon2.rs`;
  `PrivatePoolV2X` / `XF`; the executor's and fronter's send paths against a chain; anything on a live network.

## What to fix, and when

**Now (private testnet, before any more names or fronter testing):**
1. F-NAMES-01: `name set` starts from empty fields when the records are void; `name show` stops printing void
   values. (`alice-e6a486.p00r` on 84532 was transferred the old way: do not run `name set` on it from the
   current CLI.)
2. F-NAMES-02: positive evidence in the void rule (every nonce between the set and the record accounted for,
   else void), one pinned head for the record read and the log scan, in SDK, WASM, worker, CLI and app.
3. F-PROTO-01: make `prover::verify` / `verify_transact` go through the calldata path, or add exact shape
   checks before `Pcs::verify`; flip the reproducer's assertion.

**Before the public testnet:**
4. F-FRONT-01: keep a posted-claim offer open to any fronter (a preferred fronter, not an exclusive one), or
   re-offer after a short timeout; bind a quote to an executor. F-FRONT-02: one stored quote per admitted
   fronter, pruned at expiry, a per-signer limit. F-FRONT-03: verify quote signatures in the tab and the CLI.
   F-FRONT-04: accept the documented TTL range or narrow the documentation.
5. F-POOL-01: a gas drop that fails must not revert part 2; check the reserve floor in part 1 too.
6. F-AIR-01: range-check the eight public outflow limbs in the verifier (generated Solidity entry points and
   the Rust `verify*`), add the three vectors to the differential corpus as refused. This changes the verifier
   build (a new pin after `308f9baa`): do it together with any other verifier change.
7. F-NAMES-03, -04, -05; the stale comments (`air.rs:391`, the headers of `air.rs` and `zk.rs`, `note.rs:11`).
8. Add the reviewers' tests to the regular suites: the semantic blob-versus-AIR check, the real-bytecode EVM
   harness (it makes most verifier tests run without the 12 GB compile), the transcript-binding test.

**Before any real value:**
9. The cryptographer's answer on the Johnson-regime analysis (S-2, S-3); if it is slow or negative, raise the
   queries so that the unique-decoding figure alone meets the target (66 queries for 80 bits, 88 for 100).
10. An external audit of the verifier and the circuit; replay of the full differential corpora on the final
    build; the known issues of AUDIT-SCOPE §6 (F1 the part-1 cut, F2 the lock and the deadline).
11. The escrow changes C-1 and C-3 before `any` fronter gets early consent.

