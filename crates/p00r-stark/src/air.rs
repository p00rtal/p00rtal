//! The AIR PQ9 proves: Fibonacci in `lanes` parallel lanes (a stand-in AIR, as the roadmap says,
//! until the dispute's recursion AIR exists). Lane 0 alone is the textbook Fibonacci AIR; more
//! lanes make the trace wider with the same constraint degree, so gas and calldata can be measured
//! against the trace width. Mirrored, constraint by constraint, by
//! `contracts/src/stark/FibStarkVerifier.sol`.
//!
//! Columns: `[l_0, r_0, l_1, r_1, ...]`. Public values `[a, b, x]`. Constraints, in this order
//! (the order matters: the verifier folds them with powers of `alpha` in the same order):
//!
//! for each lane j:
//!   first row:   l_j = a,             r_j = b + j
//!   transition:  l_j' = r_j,          r_j' = l_j + r_j
//! then, lane 0 only:
//!   last row:    r_0 = x
//!
//! Every constraint has degree 2 (a selector times a degree-1 term), so the quotient has one chunk.

use p3_air::{Air, AirBuilder, AirBuilderWithPublicValues, BaseAir};
use p3_baby_bear::BabyBear;
use p3_field::AbstractField;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;

/// Identifies the AIR in the transcript (observed first), so a proof for one AIR is never replayed
/// against another verifier. ASCII "fib1".
pub const FIB_AIR_ID: u32 = 0x6669_6231 % 0x7800_0001;

#[derive(Clone, Copy, Debug)]
pub struct FibLanesAir {
    pub lanes: usize,
}

impl<F> BaseAir<F> for FibLanesAir {
    fn width(&self) -> usize {
        2 * self.lanes
    }
}

impl<AB: AirBuilderWithPublicValues> Air<AB> for FibLanesAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let (local, next) = (main.row_slice(0), main.row_slice(1));
        let pis = builder.public_values();
        let (a, b, x) = (pis[0], pis[1], pis[2]);

        for j in 0..self.lanes {
            let (l, r) = (local[2 * j], local[2 * j + 1]);
            let (ln, rn) = (next[2 * j], next[2 * j + 1]);
            let mut first = builder.when_first_row();
            first.assert_eq(l, a);
            first.assert_eq(r, b.into() + AB::Expr::from_canonical_usize(j));
            let mut transition = builder.when_transition();
            transition.assert_eq(ln, r);
            transition.assert_eq(rn, l.into() + r);
        }
        builder.when_last_row().assert_eq(local[1], x);
    }
}

/// The trace for `2^log_n` rows from `(a, b)`, and the public values `[a, b, x]`.
pub fn fib_trace(lanes: usize, log_n: usize, a: u32, b: u32) -> (RowMajorMatrix<BabyBear>, Vec<BabyBear>) {
    assert!(lanes >= 1, "at least one lane");
    let n = 1usize << log_n;
    let w = 2 * lanes;
    let mut values = Vec::with_capacity(n * w);
    let mut row: Vec<BabyBear> = (0..lanes)
        .flat_map(|j| [BabyBear::from_canonical_u32(a), BabyBear::from_canonical_u32(b) + BabyBear::from_canonical_usize(j)])
        .collect();
    for _ in 0..n {
        values.extend_from_slice(&row);
        for j in 0..lanes {
            let (l, r) = (row[2 * j], row[2 * j + 1]);
            row[2 * j] = r;
            row[2 * j + 1] = l + r;
        }
    }
    let trace = RowMajorMatrix::new(values, w);
    let x = trace.get(n - 1, 1);
    let pis = vec![BabyBear::from_canonical_u32(a), BabyBear::from_canonical_u32(b), x];
    (trace, pis)
}
