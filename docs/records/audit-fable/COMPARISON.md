# audit-fable against the earlier pre-audits and reviews

Date 2026-12-09. Stage: private testnet. This is a comparison of documents, written after the blind
review ended. Nothing was built or run for it, and no existing file was edited.

**Read in full:** every `F-*.md` and `area-*.md` in this directory;
`an internal record`; `audit-kit/AUDIT-SCOPE.md`;
`an internal record`; `an internal record`;
`an internal record`; `an internal record` §6–§9.

**Read in part (findings tables, the sections a keyword search pointed at):**
`an internal record`;
`an internal record`;
`an internal record…-fixes,r3,root-fronting,root-fronting-…-fixes,root-fronting-review2,v0.07,v0.11}-*.md`;
`an internal record`, `an internal record` (headers);
`audit-kit/docs/records/RECORD-{p2-split,p2-verifier,pq13-verifier-differential,pq13-stark-pool-prover,pq13-stark-pool-contracts,pq13-zk-masking}-*.md`;
`audit-kit/LETTER-cryptographer.md` (Q-P2.1 to Q-P2.7); `audit-kit/AI-HARNESS.md`;
`an internal record`.

**Searched by keyword only:** `an internal record`,
`an internal record`, `an internal record`,
`an internal record`, `an internal record, R-2*`,
`an internal record`, the three `RECORD-pq13-gas-savings-*` and
`RECORD-pq9-stark-verifier-*` kit records. Nothing in scope was found in them beyond what is cited below.

Limits: "not found in the earlier material" means not found in the files above by reading or by the
keyword search (bincode, verify_zk, query_openings, limb, range, outflow, gasDrop, ReserveFloor, KeyUsed,
part 1, lock, Transferred, RecordSet, name set, quote, fronter, Johnson, unique decoding, 62, void,
getLogs, delegat, FRONT_QUOTE_TTL, pickQuote, INTENT_FRONTERS, 2^60). `Transferred`, `RecordSet`,
`name set`, `getLogs`, `query_openings` and `invariant_transferClearsRecords` have no hit at all there.

## 1. Every audit-fable finding: found earlier, or new

| audit-fable id | Severity (audit-fable) | Also found earlier? |
|---|---|---|
| F-PROTO-01 (the bincode verifier accepts a proof with no query openings) | Medium, off-chain | **New.** Not found in the earlier material. Nearest: `audit-kit/docs/records/RECORD-pq13-verifier-differential-2026-12-05.md` §8 F1 and F2 (both low, fixed) hardened the same function (`prover::verify`) against a `value + p` word and trailing bytes, and did not look at the shape of `opening_proof` |
| F-AIR-01 (public outflow limbs not range-checked) | Low, latent | **New.** Not found in the earlier material. Earlier texts state the balance as exact without the condition (§4 below) |
| F-POOL-01 (part 1 lands when part 2 cannot) | Low | **Partly.** Case 1 (gas-drop recipient): `an internal record` R2-06 (info, inherited; "Unchanged from the deployed split p00l"), verdict "confirmed … no (relayer policy)" in `an internal record`. The burnt proof (`KeyUsed`): `an internal record` VP-04 (Info, on `PrivatePoolV2X`). Case 4 (deadline): `an internal record` F2 and `audit-kit/AUDIT-SCOPE.md` §6, which F-POOL-01 itself cites as known. **New:** case 2 (`ReserveFloor` not checked in part 1, and the crossing of `DEPOSIT_LEAVES` between the parts), case 3 (ciphertext length), the ERC-777 / blocked-receiver token variant. Same class on another contract: R1-06 in the multichain audit (`checkExit` omits `TreeFull`; fixed there) |
| F-NAMES-01 (`p00r name set` signs the previous owner's values again) | High | **New.** Not found in the earlier material |
| F-NAMES-02 (an empty log answer reads as "no transfer") | Medium | **New.** Not found in the earlier material |
| F-NAMES-03 (a `Pending` resolution carries the values) | Low | **New.** Not found in the earlier material |
| F-NAMES-04 (one-time receivers outlive the record) | Low | **New.** Not found in the earlier material (`an internal record`, `F-02` are about `OneTimeReceiverFactory.recover` and `sweep`, not the worker's resolver) |
| F-NAMES-05 (`invariant_transferClearsRecords` misses partial clears) | Info | **New.** Not found in the earlier material. Nearest: `an internal record`, "Observation on the existing tests" (the names invariant handler barely exercises the sunrise and recoveries): the same kind of gap, another handler path |
| F-FRONT-01 (the cheapest quote captures the offer) | Medium | **Partly.** Point 2 (an outside fronter wins offers it cannot read): `an internal record` §6.1 last row and §6.2 point 6, decision F-6 (not built). **New:** point 1 (a free quote under `any` locks every posted-claim offer), point 3 (a quote is not bound to an executor), point 4 (no revocation), and the fact that the clients sign one exclusive offer |
| F-FRONT-02 (quote store unbounded under `any`) | Medium under `any` | **New.** Not found in the earlier material (the model §6.2 point 3 describes "stores the latest quote per fronter … re-verified on every read" as the design) |
| F-FRONT-03 (clients take quotes unverified) | Low | **New.** Not found in the earlier material |
| F-FRONT-04 (the ends of the `FRONT_QUOTE_TTL` range are unusable) | Low | **New.** Not found in the earlier material. Its consequence (a visitor with no quote pays the Cap A floor, 500 bps) is the reason the model gives for C-3 (§8), which F-FRONT-04 cites |
| SOUND S-1 (at m = 3 the query term binds, not the batching term) | Info, wording | **New as a finding.** The two numbers are in `an internal record` §1.2 (2^−104.26 batching, 2^−101.77 queries), but the earlier texts draw the opposite conclusion (§4 below) |
| SOUND S-2 (the proven figure is inside the scope's adversary) | Medium, claim vs threat model | **Partly.** That only 62 bits are proven and no value should move before the cryptographer answers: REVIEW §0 "Recommendation", §1.3, §9; AUDIT-SCOPE §6 first item; `an internal record` §5 ("the provable figures are well below the conjectured one; this matters before real value"). More queries as the remedy: REVIEW §2 (P1′, U100), `an internal record` "Levers". **New:** the comparison with AUDIT-SCOPE §3's own "2^60–2^80 hash evaluations", the split of 62 into 42 bits of probability and 20 of work, and the sentence that no value should rest on the verifier whichever figure is quoted |
| SOUND S-3 (what the 101.5 estimate assumes) | Info | **Yes.** REVIEW §1.3 (table of what is covered and what is open; the 2026 results), §1.5 ("Repeated attempts"), §1.2 (ALI and DEEP terms, list size 14); `audit-kit/LETTER-cryptographer.md` Q-P2.1 to Q-P2.3; RECORD-soundcalc (ePrint 2025/2055, "about 108.5") |
| SOUND S-4 (no quantum statement) | Info | **Yes.** REVIEW F3 (§0) and §2 "Post-quantum soundness"; AUDIT-SCOPE §5; letter Q-P2.6. S-4's remark that grinding gives a quantum attacker a square-root speed-up is not found in the earlier material |

## 2. Only in the earlier reviews

In scope (P2 verifier, AIR and crates, the split p00l and the `PrivatePoolV2` it inherits, the soundness
claim, p00rnames transfer and records, fronting), reported earlier, and not an audit-fable finding. Most
severe first. Status is the source's own. Last column: whether audit-fable mentions the same thing
without filing it.

| # | Id | One line | Source | Status in the source | In audit-fable? |
|---|---|---|---|---|---|
| 1 | R-B-M1 (Medium) | Zero-value transactions that need no note fill the 2^20-leaf withdraw reserve and freeze every note | `an internal record`; `FIXES-batch1.md` | "contract floor in; Medium residual stays open (the circuit exit)" | `area-POOL.md`, "Checked, not confirmed": named as documented and open, outside the scope |
| 2 | v0.07 M-1 (Med) | A no-consent `front` leaves the sponsor's bonds backing the new holder's claim | `an internal record` | "Fixed v0.08" (the no-consent front is dropped) | no (`area-FRONT.md` Q3 reviews today's early-front consent and says it holds) |
| 3 | N-01 (Medium) | A nonce of 2^32 − 1 locks a label for good; the owner can no longer renew, update, transfer or release | `an internal record` | fixed (sequential nonces), `…names-and-hub-2026-12-08-fixes.md` | `area-NAMES.md` N3 relies on the fix ("exactly `nonce + 1` per call") |
| 4 | C-1 (no severity; contract change) | At an early front the sponsor's bonds stay behind the fronter's claim: a fronter that never claims burns them, a sybil false claim pays half to a challenger (sybil profit $13.56 / $10.27 / $6.98) | `an internal record` §8 | open: "the next escrow; not now"; consent stays a list (F-5) | `area-FRONT.md`: "the C-1 risk for the listed ones is the list's stated trust, not a new finding" |
| 5 | F1 (review finding) | Part 1 alone is weaker than half the queries (the sorted cut): about 50 Johnson bits, heuristic | `an internal record` §3.4; AUDIT-SCOPE §6 | open: draw-order cut proposed, not built | `area-SOUND.md` list item 5 and "Not covered"; `area-POOL.md` ("known, other area") |
| 6 | C-3 (no severity; contract change) | Cap A is 500 bps: a visitor whose tab offers at 90 % with no quote pays up to 500; lower it to about 150 | MODEL §8 | open: next deploy | cited by F-FRONT-04 and by `area-FRONT.md` Q2 ("known C-3") |
| 7 | R-C-L1 (Low) | Row and salt words are not range-checked on chain: a prover-built `v + p` encoding is accepted on chain and was refused in Rust | `an internal record` | "fixed, option (a)" (`FIXES-batch1.md`); listed in AUDIT-SCOPE §6 | `area-WIRE.md`: "the only second encoding is the documented prover-built `v + p`" |
| 8 | R-B-L1 (Low) | `PrivatePoolV2.transact` ignored the bool `verifyTransact` returns | `R-B-p00ls.md` | fixed | no |
| 9 | R-B-L2 (Low) | No minimum deposit: 256 one-unit deposits rotate the root ring and void in-flight proofs | `R-B-p00ls.md` | fixed (per-asset minimum) | `area-POOL.md`: the ring as a liveness lever, "documented … as open, outside the scope" |
| 10 | R-B-L3 (Low, privacy) | A relayed partial transfer reveals the asset it moves (the fee comes from a slot with a public outflow) | `R-B-p00ls.md`; `VERIFY-R-A-R-B.md` | "Confirmed … Partly intended"; no contract change, a wallet rule and a README line | no |
| 11 | N-04 (Low) | An unsent intent revives when the same key owns the name again ("or a transfer comes back") | `an internal record` | fixed (`generation` in the signed types) | `area-NAMES.md` N4 confirms it: "a transfer signed under an earlier claim is dead" |
| 12 | v0.11 L-10 (Low) | The front-spread share is avoided by fronting to a sybil first | `an internal record`; `an internal record` Q08 | Q08: "settled 2026-12-01 as recommended" (fix); whether it is in the code: not found in the earlier material | no |
| 13 | F1 (differential, low) | The Rust bincode path accepted a field word written as `value + p` | `audit-kit/docs/records/RECORD-pq13-verifier-differential-2026-12-05.md` §8 | "fixed here" | F-PROTO-01 names the fix ("requires the canonical bincode encoding") as present |
| 14 | F2 (differential, low) | The same path accepted bytes after the proof | same | "fixed here" | as above |
| 15 | "Privacy finding" (no id) | An unblinded proof gave away the spent commitments and the asset | `audit-kit/docs/records/RECORD-pq13-stark-pool-contracts-2026-12-04.md`; `RECORD-pq13-zk-masking-2026-12-04.md` | fixed (blinding rows; later masked chunks, randomizer, salted leaves) | `area-AIR.md` §4.14: "holds as far as checked" |
| 16 | R-3 I-1 (Info) | `verify` / `verifyAndLog` accepted any height 1..8 on P2 | `an internal record`; `AUDIT-ethskills-r3-2026-12-07.md` | "yes (generator)" | `area-PROTO.md` inv. 12 confirms the fix: n pinned "in every entry point" |
| 17 | R-3 I-2 (Info) | A forged proof is refused only after about 99.9 % of an honest verification's gas: a cost for whoever sponsors it | same | documented | `area-WIRE.md` inv. 15 measures the same and calls it "holds"; its observation on the Rust path asks for a rate limit |
| 18 | R-3 I-3 (Info) | Leaves and inner nodes share keccak256 with no tag | same | documented beside `_mroot`; AUDIT-SCOPE §4.9 | `area-WIRE.md` inv. 9: holds, same argument |
| 19 | R-3 I-4 (Info) | `BabyBear5.sub` assumes canonical inputs; `frobenius(k)` outside 1..4 | same | documented | `area-PROTO.md`, "Checked, not confirmed", which adds that `verifyPart2` reads ζ, the challenges and the betas from `state` with no canonical check |
| 20 | R-3 I-5 (Info) | `ProofVerified.proofHash` is not an identifier | same | documented | no |
| 21 | R-C-I2 (Info) | The header binds the AIR id, not the constraint program, the widths or the zero-knowledge mode | `R-C-stark-verifiers.md` | not found in the earlier material (`FIXES-batch1.md` lists R-C-L1, R-C-I1, R-C-I3 only) | `area-PROTO.md`, "Transcript domain": the same facts, "No cross-use found"; so still as R-C-I2 described |
| 22 | R-C-I5 (Info) | The blob's structural invariants hold only by construction; nothing checks the committed blob | same | not found in the earlier material | `area-AIR.md`: tests b01–b03 decode the committed blob; "could join the crate's tests" |
| 23 | R-C-I4 (Info) | The out-of-domain check runs before grinding, so refusing garbage costs the constraint program | same (degree-4 verifier) | not found in the earlier material | `area-PROTO.md` inv. 1 gives the Solidity order as "out-of-domain, grinding, queries": unchanged |
| 24 | REVIEW §4, proposal 1 (no id) | `LOCK_BLOCKS = 30` counts `block.number`, which is L1's on Arbitrum: about 360 s, six times the hold for one part 1 | `an internal record` §4 | open (proposal: time, not blocks) | `area-POOL.md`, "Checked, not confirmed": the same note |
| 25 | AUDIT-SCOPE §6 (no id) | FRI trees unsalted, one randomizer, Keccak-PRF salts of about 124 bits: open zero-knowledge questions | `audit-kit/AUDIT-SCOPE.md` §6; letter question 4 | open | `area-SOUND.md` list item 6; `area-AIR.md` "Not covered" |

**Skipped: 37 more.** R-C-I1, R-C-I3 (2); R-B-I1 to R-B-I5 (5, all fixed); REVIEW §4 proposal 3, the
executor's early release (1, open; F-POOL-01's last proposal is close to it); AUDIT-SCOPE §6's proof
size, generated code and differential limits (3); the differential record's residual, a debug-assert
panic on a word ≥ p (1, "noted not fixed"); v0.11 I-4, v0.07 I-12, v0.07 I-2 on the escrow's `front` (3);
N-02, N-03, N-05 (3, claims and vouchers, fixed); F-01, F-02 of `OneTimeReceiverFactory` (2, fixed); the
names audit's ERC-7739 residual, one signature serving two accounts "only after a transfer between them"
(1); R2-04, R1-06, VP-02 on the multichain p00l and its deploy check (3, fixed there); and the 13
root-fronting findings RF-01 to RF-07 and RF2-01 to RF2-06 (`an internal record`,
`AUDIT-ethskills-root-fronting-*.md`). The last 16 are a judgement call: root-level fronting and
`PrivatePoolV2X` / `PrivatePoolV2XF` are another mechanism and other contracts than the open fronting and
the split p00l that audit-fable reviewed, and audit-fable lists them as not covered.

## 3. Counts

| | Count | Which |
|---|---:|---|
| audit-fable findings | 16 | 12 `F-*` and S-1 to S-4 |
| Found by both | 5 | fully: S-3, S-4; partly: F-POOL-01, F-FRONT-01, S-2 |
| Only audit-fable | 11 | F-PROTO-01, F-AIR-01, F-NAMES-01 to F-NAMES-05, F-FRONT-02, F-FRONT-03, F-FRONT-04, S-1 |
| Only earlier (in scope) | 62 | 25 in §2 and 37 skipped; 46 without the 16 multichain and root-fronting ones |

By area, audit-fable's findings that are new: NAMES 5 of 5, FRONT 3 of 4 (and most of the fourth),
PROTO 1 of 1, AIR 1 of 1, POOL 0 of 1 whole (two of its four cases), SOUND 1 of 4. Area WIRE has no
finding on either side beyond R-C-L1 and R-3 I-2, I-3, which it confirms.

Of the 11 new ones, one is High (F-NAMES-01) and three are Medium (F-PROTO-01, F-NAMES-02, F-FRONT-02).
All five NAMES findings and all four FRONT findings concern the two changes audit-fable names
(`2638e71e7`, the transfer change of 2026-12-09, and `4f1ac6a7b`, open fronting). The earlier audits are
dated 2026-12-08 or before: of the earlier material only the model document (2026-12-09) covers open
fronting, and none covers the transfer change.

## 4. Contradictions

**An earlier text says it holds, and audit-fable broke it.**

1. **The Rust bincode verifier mirrors the contract.**
   `audit-kit/docs/records/RECORD-pq13-verifier-differential-2026-12-05.md` §8, after its fix: "one
   encoding per proof, as on chain"; and "Neither changes what is proved". §9: the count, the range, the
   height pin and the exact length "are written in `verdiff.rs` and `from_calldata_zk` to match the
   contract (as `prover::verify` does for bincode)". F-PROTO-01: `prover::verify` returns `Ok` for a
   12,372-byte proof of any statement with `query_openings = []`. The record's risk statement for that
   path ("proof-byte malleability in Rust") is too weak: it is a forgery on that path. The on-chain and
   calldata verdicts are not touched, on which both sides agree.
2. **The balance is an exact integer equality.**
   `audit-kit/docs/records/RECORD-pq13-stark-pool-prover-2026-12-04.md`: "per slot: the inputs add up
   exactly to the outputs plus `out_s`". `an internal record`, checked and fine:
   "per-slot limb balance with carries in [-3, 2] is an integer identity, since |e| < 3·2^24 ≪ p".
   F-AIR-01: true only while the public limbs are below 2^24, which the AIR and both verifiers do not
   check; a proof for "100 + p leaves" from notes worth 100 is accepted by both Rust verifiers. R-B's
   sentence holds for the p00l, which builds the limbs itself (audit-fable agrees: not reachable on chain
   today). The prover record's sentence, as a statement about the AIR alone, does not.
3. **An honest relayer never locks a note it cannot spend.**
   `audit-kit/docs/records/RECORD-p2-split-2026-12-07.md`, "Lock griefing, bounded": "the relayer checks
   both halves before sending part 1, so an honest relayer never locks a note it cannot spend".
   F-POOL-01: `part1State`, `checkPart2` and a simulated part 2 all pass, and part 2 still reverts
   (`GasDropFailed`, `ReserveFloor` after a crossing). R2-06 had already shown the first case on
   2026-12-08.
4. **The first valid buy wins.** `an internal record` §6.2 point 4: the tab addresses
   the offer to the lowest quote and "The first valid buy wins on chain, as before"; §6.1: "Posted claim
   (final tier) … any fronter may buy; the tab already offers to fronter 0"; "Method and limits" counts
   "several fronters racing one offer" as the only thing not modelled. F-FRONT-01: once a quote exists
   the posted-claim offer names one fronter, the escrow refuses every other buyer
   (`P00rtalEscrowExt2.sol:84`), and the clients sign no second offer. With quotes on, the posted claim
   is no longer open to anyone.
5. **`FRONT_QUOTE_TTL` 60–900 s.** MODEL §6.2 point 2 gives the range as the setting's range.
   F-FRONT-04: 60 is refused by the endpoint and never pickable, 61–89 has gaps, 900 is refused when the
   endpoint is one block behind. The model's recommended 300 s is not affected.
6. **The Johnson figure is bound by the batching term.** `audit-kit/AUDIT-SCOPE.md` §5; REVIEW §0 row
   "The binding term" and §1.2 point 3 ("That term, not the queries, caps P2"); letter Q-P2.1 ("the
   batching term (2^−104.3) binding"). S-1: at m = 3 the query term is the larger error (2^−101.8 against
   2^−104.3). REVIEW's own §1.2 table has both numbers and the rule "the largest term dominates", so the
   wording contradicts its table. `RECORD-soundcalc-p2-2026-12-08.md` ("the Johnson figure is held by the
   batching round") is not contradicted: in soundcalc's default gap the batching round is 99 and the
   query phase 111, another proximity parameter.

**An earlier text is weaker than audit-fable, without being false.**

7. **What may rest on 62 bits.** AUDIT-SCOPE §6: "No value should rely on the 101.5 figure"; REVIEW §9:
   "the proven 62.0 bits plus a conditional 101.5 is an honest position for a test network"; REVIEW
   §1.3: "62.0 bits is the figure we can defend today". S-2: 62 is below the top of the scope's own
   adversary (2^80) and 20 of the 62 are work, so no value should rest on the verifier until the
   cryptographer's check, whichever figure is quoted. The earlier texts do not say the opposite; they
   stop at the 101.5 figure.
8. **The relayer policy for gas drops.** `AUDIT-ethskills-multichain-2026-12-08.md` on R2-06: no gas drop
   to a recipient with code or a delegation, "and re-simulate part 2 just before sending it"; it rejects
   sending the gas drop back to the relayer because that "drop[s] the user's gas drop silently".
   F-POOL-01 proposes exactly that (return the ether to `msg.sender` or leave it claimable) and shows
   the simulation passes when the recipient switches after part 1. Both agree an EIP-7702 delegation
   defeats a no-code check. A disagreement on the remedy, not on the facts.
9. **The names registry was reviewed with no finding on transfers.**
   `an internal record` (code at `c5f3a209`), "Checked, no
   finding", covers stale fields only for a lapse: "A lapsed record's old fields stay readable through
   `recordOf`, but every field is rewritten by the next claim, and `ownerOf` (what a resolver trusts) is
   0 meanwhile". After a transfer `ownerOf` is the new owner and nothing is rewritten; that case is not
   in the earlier audit. audit-fable's N1 ("no payment to a previous owner") is broken four ways on the
   change that came after. Not a contradiction of a sentence; a case the earlier audit did not consider.

**The reverse (earlier broke it, audit-fable says it holds): none found that is not explained by a fix.**
R-3 I-1 (height not pinned) and `area-PROTO.md` invariant 12 ("n is pinned … in every entry point") differ
because the generator was changed in between (`AUDIT-ethskills-r3-2026-12-07.md`, "yes (generator)").
R-C-L1 and `area-WIRE.md` invariant 1 differ because of `FIXES-batch1.md` option (a). `RECORD-p2-split`
says "Part 1 alone is sound for half the queries" and REVIEW F1 says it is weaker; that is between two
earlier texts, and audit-fable did not review the part-1-only figure.

**Smaller differences in numbers.** S-3 item 7 puts the possible gain from newer Johnson-regime bounds at
"up to 12 bits" (from memory, unchecked, as it says); RECORD-soundcalc reads about 108.5 to 109 for
ePrint 2025/2055, that is about 7 bits over 101.5. S-2's "80 proven bits needs 66 queries, 100 needs 88"
agrees with REVIEW §2 (P1: 88 queries, 100.3 unique-decoding bits) and is close to RECORD-soundcalc's
levers (60 queries 74, 80 queries 93, on its base of 61).
