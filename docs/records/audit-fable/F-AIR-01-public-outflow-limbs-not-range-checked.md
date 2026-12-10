# F-AIR-01: the transact AIR does not range-check the public outflow limbs

- **Severity:** Low (latent; not reachable through any p00l contract in the tree today)
- **Breaks:** AUDIT-SCOPE §3 "Forged spend" (a withdrawal larger than the inputs) at the level of
  the verifier taken alone; §4.7 is what currently closes it (the p00l builds the limbs itself).
- **Confidence:** confirmed by a run for both Rust verifiers (`prover::verify`, and
  `prover::verify_calldata`, the path that judges the on-chain calldata). For
  `PoolStarkVerifierP2.verifyTransact`: reasoned, not run (the P2 compile needs about 9 GB).
- **Affected:**
  - `crates/p00r-pool-stark/src/air.rs:418-422` (`osum`, the `pa = slot asset` check),
    `:430-437` (the balance equations read `pv[OUT[s] + q]` as given),
  - `crates/p00r-pool-stark/src/air.rs:309-311` (deposit AIR, the same shape; not deployed),
  - `crates/p00r-pool-stark/src/prover.rs:412` (`verify_calldata`) and `:424` (`verify`): no check on the public values beyond their count,
  - `contracts/src/stark/StarkVerifier5.sol:439`: public values are only required to be `< p`,
  - `crates/p00r-pool-stark/src/lib.rs` (the statement, "sum(inputs) = sum(outputs) + outflow (exact integer equality …)").

## What happens

Public values 41..44 and 46..49 are the two slots' outflows as four limbs. The AIR range-checks
every *note's* limbs (12 base-4 digits each, `< 2^24`) and the three carries (`[-3, 2]`), and then
asserts, on row 63, `acc_q + delta_q − OUT_q (+ carry) = carry' · 2^24` in the field. Nothing
bounds `OUT_q`. With `OUT_q < 2^24` every term is far below p and the equations are integer
equations, which is what the statement claims. With `OUT_q` any field element they hold modulo
p only, and a verifier accepts, for a witness whose notes release exactly 100 units:

| public outflow limbs (slot 0) | recomposed `Σ OUT_q · 2^(24q)` | verdict |
|---|---|---|
| `(100, 0, 0, 0)` | 100 | accepted (the canonical statement) |
| `(100 + 2^24, p − 1, 0, 0)` | `100 + p · 2^24` (a second public-value vector for the same notes) | **accepted** |
| `(p + 100 − 2^24, 1, 0, 0)` | `100 + p` = 2,013,266,021 | **accepted** |

The third row is a proof for "100 + p leaves the p00l" made from notes worth 100: a consumer that
recomposed the limbs it was given would pay out p ≈ 2·10^9 base units too many, per proof.

The `pa` check has the same dependency. It is gated by the *field* sum of the four limbs
(`osum · (pa − sa) = 0` on the first row). For an outflow of `2^24 − 1` the limbs
`(p − 1, 1, 0, 0)` satisfy the balance (carry 1) and sum to 0 mod p, so the gate is off and the
proof is accepted with `pa = 4` for a slot whose notes are of asset 1: the asset named by the
public values is not the asset spent.

## Why it is not exploitable today

All three builders of the 58 public values derive the limbs from an amount they bounded
themselves, never from the caller:

- `contracts/src/private/v2/PrivatePoolV2.sol:286-289` (`out < 2^96`), `:339-342`, `_limbs` `:411-415` (`& 0xffffff`); `PrivatePoolV2Split` inherits it,
- `contracts/src/multichain/PrivatePoolV2X.sol:459-475`, `:719`, `:813-817`,
- `contracts/src/multichain/next/PrivatePoolV2XF.sol:539-555`, `:825`, `:919-923`.

So the balance statement is sound only as "AIR + the caller's `_limbs`". That convention now
lives in three contracts and in `TransactPublic::to_vec`; the verifier, the generated contract
and the AIR's documentation do not state it, and `verifyTransact` / `verify_calldata` accept the
other encodings. A fourth consumer (a new p00l version, an off-chain service that checks proofs
with public values taken from an event or a request) that passes limbs through is a mint.

## Reproducer (run)

`crates/p00r-pool-stark/tests/audit_fable_air_witness.rs`, test
`accepted_by_design_f_air_01_public_outflow_limbs_are_not_range_checked` (the test asserts the
acceptances, so it passes on current code and fails once the limbs are checked).

```
cd crates/p00r-pool-stark
cargo test --locked -j2 --features params-p2 --test audit_fable_air_witness \
  accepted_by_design_f_air_01 -- --nocapture
```

Observed (2026-12-09, this tree):

```
audit-fable AIR F-AIR-01 canonical outflow 100: 0 broken constraint(s) []; bincode verifier ACCEPTS; calldata verifier ACCEPTS
audit-fable AIR F-AIR-01 (a) limbs (100 + 2^24, -1, 0, 0): 0 broken constraint(s) []; bincode verifier ACCEPTS; calldata verifier ACCEPTS
audit-fable AIR F-AIR-01 (b) limbs recomposing to 100 + p: 0 broken constraint(s) []; bincode verifier ACCEPTS; calldata verifier ACCEPTS
audit-fable AIR F-AIR-01 (c) limbs (p - 1, 1, 0, 0), pa = 4 for a slot of asset 1: 0 broken constraint(s) []; bincode verifier ACCEPTS; calldata verifier ACCEPTS
audit-fable AIR F-AIR-01 (c) control: canonical limbs, pa = 4: 1 broken constraint(s) [(0, "pa=sa")]; bincode verifier refuses; calldata verifier refuses
test accepted_by_design_f_air_01_public_outflow_limbs_are_not_range_checked ... ok
```

"0 broken constraints" is the crate's own row checker (`check::failures`) on the full 256-row
trace; the two verdicts are real proofs (`prove`, then `verify` and `to_calldata` +
`verify_calldata`). Expected for a verifier that owns its statement: (a), (b), (c) refused.

Not run: the same calldata and public values against the deployed-shape
`PoolStarkVerifierP2.verifyTransact`. By the committed-program check (`audit_fable_air_blob`,
b01 and b03) the contract's constraint program is the AIR's, and `StarkVerifier5._init` only
requires each public value `< p`, so the contract is expected to accept them as well.

## Proposed fix (not applied)

Make the verifier own the range, on both sides so that Solidity and Rust keep agreeing:

1. Generated contract (`evalgen.rs`, then regenerate): in `verifyTransact` and the split entry
   points, revert unless `publicValues[41..45]` and `[46..50]` are `< 2^24` (eight comparisons).
2. Rust: the same check in `prover::verify` and `prover::verify_calldata` for `Kind::Transact`
   (and limbs 1..5 for `Kind::Deposit`), refused as `Malformed`.
3. Say in `lib.rs` / `air.rs` that the outflow limbs are public inputs the verifier bounds, not
   the AIR. (Bounding them inside the AIR would cost 96 digit columns; not worth it.)
4. Add the three vectors above to the differential corpus as refused cases.
