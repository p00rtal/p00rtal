# audit-fable, area SOUND: the soundness claim of configuration P2

Stage: private testnet. Reviewer: Claude Fable 5.2 (an AI pre-audit pass, not an audit), 2026-12-09.
Written before reading any earlier review (`an internal record`, `an internal record`).

**The claim under review** (AUDIT-SCOPE §5): "62 bits proven under unique decoding and an estimated 101.5 under
the Johnson-bound analysis, conditional on a cryptographer's check."

## Verdict

**The arithmetic is right and the sentence is fair, with three corrections to how it is explained.**
Re-derived from the parameters alone (`soundness_rederive.py` in this directory, no import of
`scripts/pq9/params.py`), then compared with `python3 -I scripts/pq9/params.py --p2`:

| Quantity | Mine | `params.py --p2` |
|---|---:|---:|
| log2 of the challenge field (BabyBear^5) | 154.53 | 154.5 |
| Unique decoding, query phase: 46 × 0.9125 + 20 grinding | 61.98 | 62.0 |
| Unique decoding, commit phase cap | 133.3 | (133.3) |
| Johnson, m = 3: batching term | 2^−104.3 | 2^−104.3 |
| Johnson, m = 3: query term, 46 × 1.778 + 20 | 2^−101.8 | (same formula) |
| Johnson, m = 3: total | 101.53 | 101.5 |

Parameters in the code match the ones the arithmetic uses: `PARAMS_P2 = { log_blowup 4, num_queries 46,
pow_bits 20 }` (`crates/p00r-stark/src/lib.rs:85`), `DEGREE_BITS = 8`, widths 393 / 115, 669 constraints
(`PoolStarkVerifierP2.sol:25–47`); 593 = 393 + 115 + 85 batched functions.

## Findings

### S-1 (Info, wording): at m = 3 the Johnson figure is bound by the query term, not the batching term
AUDIT-SCOPE §5 says "The Johnson figure is bound by the batching term (2^−104.3)". At the script's m = 3 the query
term is the larger error (2^−101.8 against 2^−104.3); the sum gives 101.53. The batching term is what stops a
larger m from helping (m = 4: batching 2^−101.7, query 2^−104.2, total 101.48; m ≥ 5 is worse). So 101.5 is the
optimum over m, limited by *both* terms within 2.5 bits. Consequence for design: more queries alone buy at most
about 2.8 bits; more than that needs a larger field or fewer batched columns. Proposed wording: "limited by the
query term at m = 3 (2^−101.8) and capped by the batching term (2^−104.3)".

### S-2 (Medium, claim versus threat model): the proven figure is inside the adversary the scope assumes
AUDIT-SCOPE §3 gives the attacker "2^60–2^80 hash evaluations". The only *proven* figure is 62 bits, and 20 of
those are grinding, which is work, not probability: the proven query-phase error is 2^−41.98 per attempt, each
attempt costing 2^20 hashes. So the theorem that is actually proven does not exclude the scope's own adversary.
No attack near that cost is known (the known attack strategies on FRI need agreement far beyond the
unique-decoding radius, where the cost is the Johnson or the conjectured reading), so this is not a break; it is
a statement about what is proven. Everything above 62 bits rests on the Johnson-regime analysis applying to this
protocol (S-3). The kit says "No value should rely on the 101.5 figure"; it should also say in one line that the
62-bit proven figure is below the top of its threat model, so that **no value should rest on this verifier until
the cryptographer's check**, whichever figure is quoted. Options if the check is slow: raise queries so the
unique-decoding figure alone clears the target (each query adds 0.9125 bits: 80 proven bits needs 66 queries,
100 needs 88; proof size grows about linearly, and the split already exists because of size).

### S-3 (Info, for the cryptographer): what the 101.5 estimate assumes
The formula is the BCIKS20 correlated-agreement bound for powers-batching plus Haböck's folding and query terms,
for plain batched FRI. Applying it here assumes, and the cryptographer must check:
1. **Batched DEEP quotients at two points.** The 593 functions are quotients `(f − f(ζ))/(x − ζ)` (393 trace +
   85 quotient-round columns) and `(f − f(ζg))/(x − ζg)` (115 columns), combined with powers of one challenge.
   Correlated agreement is used on the *quotients*; the step from "the batch is close" to "each f is close and
   its claimed evaluations are the true ones" is the DEEP argument, whose Johnson-regime form multiplies by the
   list size (≤ (m + ½)/√ρ = 14). The DEEP and ALI terms the script leaves out are about 2^−140 and 2^−141
   (my estimate, degree-7 constraints), so they do not move the figure, *if* that argument applies.
2. **One challenge for 593 functions** (factor L − 1 = 592, 9.2 bits). Correct for powers-batching; independent
   challenges would remove the factor but are not what is built.
3. **The masked quotient and the randomizer.** 16 quotient chunks are masked and one randomizer polynomial is
   added before FRI. Soundness needs the randomizer to be committed before the batching challenge and to enter
   the batch with its own power (or equivalently): if it is added with coefficient 1 outside the powers, the
   batch is "L functions with powers plus one free function", which is still covered (it only shifts the
   affine space), but the area PROTO review must confirm the order of commitment and observation.
4. **Rate.** ρ = 1/16 requires every committed polynomial to have degree < 256 on a 4,096-point domain, and FRI
   to test exactly that bound (8 folds of arity 2 to one constant). Blinding by 192 random *rows inside* the
   256-row trace keeps the degree; any masking that raised a degree to ≥ 256 would silently change ρ.
5. **Field.** The bound's n² / |F| term uses |F| = p^5; all of α, ζ, the batching challenge and every β must be
   sampled from the full extension (5 independent base elements each, rejection-free bias small). Area PROTO checks
   the sampling.
6. **Fiat–Shamir.** The bits are round-by-round soundness figures. In the random-oracle model the forging
   probability of an attacker with T hash calls is about T × (commit-phase error) + T × 2^−(query bits without
   grinding) / 2^20. This is the usual reading (ethSTARK §5.10), stated here so that nobody reads "101.5 bits"
   as "needs 2^101.5 *proofs*".
7. **Newer results (from my memory of the 2025 literature, not checked against the papers in this offline
   session; the cryptographer should confirm).** The proximity-gaps conjecture "up to capacity" behind the
   ethSTARK reading (the 154.5 "conjectured" column the script still prints) was reported not to hold in general
   near capacity; the kit rightly makes no conjectured claim, and the script's first column should be labelled
   "not claimed" or dropped from public text. The same line of work reported tighter Johnson-regime bounds
   (about n instead of n² in the batching term), which, if applicable here, would raise the cap by up to 12
   bits: possible upside for the cryptographer to confirm, not something to claim.

### S-4 (Info): no quantum statement, and what one would need
The kit makes no quantum soundness claim, which is the right call. For the record: grinding gives a quantum
attacker a square-root speed-up (20 bits → 10), and the query phase's Fiat–Shamir is in the QROM, where the
known lifting results for FRI-based arguments are looser than the classical round-by-round ones. "Post-quantum"
here means "no pairing or elliptic-curve assumption"; a quantitative quantum figure is a separate analysis.

## What the cryptographer must check (short list)

1. Does the Johnson-regime correlated-agreement bound apply to this batched DEEP-FRI with two opening points
   (Q-P2.1)? If not, which figure between 62 and 101.5 is proven?
2. The order of commitment and challenge for the randomizer and the masked quotient chunks, and that the mask
   does not change any degree bound (items 3–4 above).
3. The DEEP / ALI terms with the Johnson list size, for 669 constraints of degree ≤ 7 folded with one α.
4. Extension-field challenge sampling (bias, independence) and that grinding precedes the index draw.
5. Part 1 alone (known issue F1): the lowest-half cut, about 50 heuristic bits for a lock.
6. Zero knowledge: unsalted FRI trees with one randomizer, Keccak-derived salts of about 124 bits (letter Q4).

## Method

Independent arithmetic first (the script in this directory), then a line-by-line read of
`scripts/pq9/params.py::bits` and `p2_readings`: the formulas are the cited ones, `batched` is forced to 593
through `width = (593 − 4)/2`, `lde = 2^(8+4)`, `n = 8`. No discrepancy. Not covered here: soundcalc's pinned
run (61 / 99), read only as a consistency check from the scope text; the part-1-only figure.
