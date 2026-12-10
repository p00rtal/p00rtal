//! A row-by-row constraint checker (the AIR evaluated on concrete rows): which constraints a
//! trace breaks, and how many constraints the AIR has. Tests and the bench use it; the prover
//! and the verifier do not.

use crate::poseidon2::F;
use p3_air::{Air, AirBuilder, AirBuilderWithPublicValues};
use p3_field::AbstractField;
use p3_matrix::dense::{RowMajorMatrix, RowMajorMatrixView};
use p3_matrix::stack::VerticalPair;
use p3_matrix::Matrix;

pub struct RowChecker<'a> {
    main: VerticalPair<RowMajorMatrixView<'a, F>, RowMajorMatrixView<'a, F>>,
    public: &'a [F],
    first: F,
    last: F,
    transition: F,
    index: usize,
    /// Indices (in evaluation order) of the constraints that are not zero on this row.
    pub failed: Vec<usize>,
}

impl<'a> AirBuilder for RowChecker<'a> {
    type F = F;
    type Expr = F;
    type Var = F;
    type M = VerticalPair<RowMajorMatrixView<'a, F>, RowMajorMatrixView<'a, F>>;

    fn main(&self) -> Self::M {
        self.main
    }
    fn is_first_row(&self) -> F {
        self.first
    }
    fn is_last_row(&self) -> F {
        self.last
    }
    fn is_transition_window(&self, size: usize) -> F {
        assert_eq!(size, 2);
        self.transition
    }
    fn assert_zero<I: Into<F>>(&mut self, x: I) {
        if x.into() != F::zero() {
            self.failed.push(self.index);
        }
        self.index += 1;
    }
}

impl<'a> AirBuilderWithPublicValues for RowChecker<'a> {
    type PublicVar = F;
    fn public_values(&self) -> &[F] {
        self.public
    }
}

/// (row, constraint index) of every broken constraint.
pub fn failures<A>(air: &A, trace: &RowMajorMatrix<F>, public: &[F]) -> Vec<(usize, usize)>
where
    A: for<'a> Air<RowChecker<'a>>,
{
    let h = trace.height();
    let mut out = vec![];
    for i in 0..h {
        let local = trace.row_slice(i).to_vec();
        let next = trace.row_slice((i + 1) % h).to_vec();
        let main = VerticalPair::new(RowMajorMatrixView::new_row(&local), RowMajorMatrixView::new_row(&next));
        let mut b = RowChecker {
            main,
            public,
            first: F::from_bool(i == 0),
            last: F::from_bool(i == h - 1),
            transition: F::from_bool(i != h - 1),
            index: 0,
            failed: vec![],
        };
        air.eval(&mut b);
        out.extend(b.failed.into_iter().map(|c| (i, c)));
    }
    out
}

/// How many constraints one row evaluates.
pub fn count<A>(air: &A, width: usize, n_public: usize) -> usize
where
    A: for<'a> Air<RowChecker<'a>>,
{
    let zero = vec![F::zero(); width];
    let public = vec![F::zero(); n_public];
    let main = VerticalPair::new(RowMajorMatrixView::new_row(&zero), RowMajorMatrixView::new_row(&zero));
    let mut b = RowChecker { main, public: &public, first: F::zero(), last: F::zero(), transition: F::zero(), index: 0, failed: vec![] };
    air.eval(&mut b);
    b.index
}
