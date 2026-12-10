//! The pool's statements as one AIR family: one Poseidon2 permutation per row, a fixed schedule
//! of rows pinned by a one-hot phase, and a few carried registers.
//!
//! Row layout (columns):
//!
//! | columns | what |
//! |---|---|
//! | `IN` 24 | the permutation's input |
//! | `SBOX` 213 | every S-box output (8 full rounds x 24 + 21 partial); the output is linear in them |
//! | `PHASE` H | one-hot row index of the H scheduled rows: row r < H has `phase[r] = 1` (first row e_0, shifted each row); the blinding rows have none |
//! | `NK` 8, `CM` 8 | the current input's nullifier key and commitment, constant through its block |
//! | `NODE` 8 | the Merkle path's running node |
//! | `VSUM` 1 | the current input's value-limb sum (0 only for a dummy input: no root check) |
//! | `SA` 2 | the two slots' assets (private, constant on every row) |
//! | `SEL` 1, `RIGHT` 1, `EMPTY` 1 | a note's slot bit; a path level's direction and pass-up bits |
//! | `DIG` 48 | base-4 digits of the four 24-bit value limbs of the row's note (range check) |
//! | `ACC` 8 | per slot and limb: inputs minus outputs so far |
//! | `CARRY` 6 | per slot: the three carries of the final limb-wise balance (last row) |
//!
//! Transact schedule (depth D = 24, 64 rows, no padding): for each input i,
//! `NK, PK, P, R, CM_IN, PATH x D, NF(i)`; then `OUT_R(0), OUT_CM(0), OUT_R(1), OUT_CM(1)`.
//! Deposit schedule (4 rows): `DEP_R, DEP_CM, PAD, PAD`.
//!
//! **Blinding (zero knowledge for the openings).** The trace has 2H rows: the H scheduled rows,
//! then H rows of uniformly random field elements with every phase column 0. Every constraint is
//! gated by a flag of the scheduled rows (`active`, the sum of the phase columns, or a role's
//! flag), so the random rows satisfy all of them. Each trace column is then a polynomial with H
//! random degrees of freedom, against the 2 x 4 base-field equations the out-of-domain openings
//! give and one per FRI query (21): an observer who solves for a column's secret values gets a
//! uniformly random answer. Without it the openings give the spent commitments, the slot assets
//! and the nullifier key away (`src/privacy.rs`; measured on 2026-12-04 before this change).
//! The quotient's chunks are masked too (`p00r_stark::zk`: twice as many chunks, each committed
//! masked, a 4-column randomizer in the FRI batch, salted leaves; RECORD-pq13-zk-masking): what
//! the masked chunks' openings leak is the zk-masking record's open question, a cryptographer's
//! before real value.
//! The last row has no phase bit set, which pins the trace to at least H + 1 rows (so 2H, a
//! power of two); the verifiers pin it to exactly 2H.
//!
//! Maximum constraint degree 8 (the gated S-boxes, `active * (s - x^7)`), so the quotient has 8
//! chunks and the configuration's blowup must be at least 8 (`config::LOG_BLOWUP >= 3`).

use crate::note::LIMBS;
use crate::poseidon2::{permute_with, pow7, F, SBOX_COLS, TAG_CM, TAG_NF, TAG_NK, TAG_NODE, TAG_P, TAG_PK, TAG_R, WIDTH};
use p3_air::{Air, AirBuilder, AirBuilderWithPublicValues, BaseAir};
use p3_field::AbstractField;
use p3_matrix::Matrix;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Transact,
    Deposit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Nk,
    Pk,
    P,
    R,
    CmIn,
    Path,
    Nf(usize),
    OutR(usize),
    OutCm(usize),
    DepR,
    DepCm,
    Pad,
}

impl Role {
    pub fn tag(self) -> u32 {
        match self {
            Role::Nk => TAG_NK,
            Role::Pk => TAG_PK,
            Role::P => TAG_P,
            Role::R | Role::OutR(_) | Role::DepR => TAG_R,
            Role::CmIn | Role::OutCm(_) | Role::DepCm => TAG_CM,
            Role::Path => TAG_NODE,
            Role::Nf(_) => TAG_NF,
            Role::Pad => 0,
        }
    }
    /// The next row belongs to the same input block (registers carry).
    fn carries(self) -> bool {
        matches!(self, Role::Nk | Role::Pk | Role::P | Role::R | Role::CmIn | Role::Path)
    }
}

pub fn schedule(kind: Kind, depth: usize) -> Vec<Role> {
    let mut rows = vec![];
    match kind {
        Kind::Transact => {
            for i in 0..2 {
                rows.extend([Role::Nk, Role::Pk, Role::P, Role::R, Role::CmIn]);
                rows.extend(std::iter::repeat(Role::Path).take(depth));
                rows.push(Role::Nf(i));
            }
            rows.extend([Role::OutR(0), Role::OutCm(0), Role::OutR(1), Role::OutCm(1)]);
        }
        Kind::Deposit => rows.extend([Role::DepR, Role::DepCm]),
    }
    let h = rows.len().next_power_of_two().max(4);
    rows.resize(h, Role::Pad);
    rows
}

/// Public values, transact (58): root, nf0, nf1, cm0, cm1 (8 each); per slot pa and the
/// outflow's four limbs; extHash (8).
pub mod pv_t {
    pub const ROOT: usize = 0;
    pub const NF: [usize; 2] = [8, 16];
    pub const CM: [usize; 2] = [24, 32];
    pub const PA: [usize; 2] = [40, 45];
    pub const OUT: [usize; 2] = [41, 46];
    pub const EXT: usize = 50;
    pub const LEN: usize = 58;
}

/// Public values, deposit (29): asset, the amount's four limbs, rho (8), cm (8), extHash (8).
pub mod pv_d {
    pub const ASSET: usize = 0;
    pub const LIMBS: usize = 1;
    pub const RHO: usize = 5;
    pub const CM: usize = 13;
    pub const EXT: usize = 21;
    pub const LEN: usize = 29;
}

/// Column offsets for a trace of height `h`.
#[derive(Clone, Copy, Debug)]
pub struct Cols {
    pub h: usize,
    pub inp: usize,
    pub sbox: usize,
    pub phase: usize,
    pub nk: usize,
    pub cm: usize,
    pub node: usize,
    pub vsum: usize,
    pub sa: usize,
    pub sel: usize,
    pub right: usize,
    pub empty: usize,
    pub dig: usize,
    pub acc: usize,
    pub carry: usize,
    pub width: usize,
}

/// Base-4 digits per 24-bit limb: a digit check `d (d-1) (d-2) (d-3)` has degree 4, 5 when gated.
pub const DIGITS_PER_LIMB: usize = 12;
pub const DIGIT_BITS: usize = 2;
pub const DIG_COLS: usize = LIMBS * DIGITS_PER_LIMB;

impl Cols {
    pub fn new(h: usize) -> Self {
        let inp = 0;
        let sbox = inp + WIDTH;
        let phase = sbox + SBOX_COLS;
        let nk = phase + h;
        let cm = nk + 8;
        let node = cm + 8;
        let vsum = node + 8;
        let sa = vsum + 1;
        let sel = sa + 2;
        let right = sel + 1;
        let empty = right + 1;
        let dig = empty + 1;
        let acc = dig + DIG_COLS;
        let carry = acc + 2 * LIMBS;
        let width = carry + 2 * (LIMBS - 1);
        Cols { h, inp, sbox, phase, nk, cm, node, vsum, sa, sel, right, empty, dig, acc, carry, width }
    }
}

pub struct PoolAir {
    pub kind: Kind,
    pub depth: usize,
    pub roles: Vec<Role>,
    pub c: Cols,
}

impl PoolAir {
    pub fn new(kind: Kind, depth: usize) -> Self {
        let roles = schedule(kind, depth);
        let c = Cols::new(roles.len());
        PoolAir { kind, depth, roles, c }
    }
    /// The trace's rows: the scheduled rows, then the blinding rows (as many in PQ9's
    /// configuration, three times as many under P2: `config::HEIGHT_FACTOR`).
    pub fn height(&self) -> usize {
        crate::config::HEIGHT_FACTOR * self.roles.len()
    }
    /// The blinding rows (uniformly random, every constraint off).
    pub fn blinding_rows(&self) -> usize {
        self.height() - self.roles.len()
    }
    /// The scheduled rows (the phase columns' count).
    pub fn active_rows(&self) -> usize {
        self.roles.len()
    }
    pub fn num_public(&self) -> usize {
        match self.kind {
            Kind::Transact => pv_t::LEN,
            Kind::Deposit => pv_d::LEN,
        }
    }
}

impl<Fx> BaseAir<Fx> for PoolAir {
    fn width(&self) -> usize {
        self.c.width
    }
}

impl<AB: AirBuilderWithPublicValues<F = F>> Air<AB> for PoolAir {
    fn eval(&self, b: &mut AB) {
        let c = self.c;
        let main = b.main();
        let local: Vec<AB::Var> = main.row_slice(0).to_vec();
        let next: Vec<AB::Var> = main.row_slice(1).to_vec();
        let pv: Vec<AB::Expr> = b.public_values().iter().map(|x| (*x).into()).collect();
        let l = |i: usize| -> AB::Expr { local[i].into() };
        let n = |i: usize| -> AB::Expr { next[i].into() };
        let one = AB::Expr::one();
        let k = |x: u32| -> AB::Expr { AB::Expr::from_canonical_u32(x) };

        // Flag of a set of rows: the sum of their phase columns (degree 1).
        let flag = |pred: &dyn Fn(Role) -> bool| -> AB::Expr {
            let mut f = AB::Expr::zero();
            for (r, role) in self.roles.iter().enumerate() {
                if pred(*role) {
                    f = f + l(c.phase + r);
                }
            }
            f
        };

        // ---- the permutation (unconditional, every row).
        let input: [AB::Expr; WIDTH] = core::array::from_fn(|i| l(c.inp + i));
        let mut sbox_cs: Vec<(AB::Expr, AB::Expr)> = Vec::with_capacity(SBOX_COLS);
        let out = permute_with(input, |col, x| {
            let v = l(c.sbox + col);
            sbox_cs.push((v.clone(), pow7(x)));
            v
        });
        // `active`: 1 on the scheduled rows, 0 on the blinding rows (degree 1).
        let mut active = AB::Expr::zero();
        let mut active_next = AB::Expr::zero();
        for r in 0..c.h {
            active = active + l(c.phase + r);
            active_next = active_next + n(c.phase + r);
        }
        for (v, x7) in sbox_cs {
            b.assert_zero(active.clone() * (v - x7));
        }
        let inn = |i: usize| l(c.inp + i);

        // ---- tag lane and zero lanes.
        let mut tag = AB::Expr::zero();
        for (r, role) in self.roles.iter().enumerate() {
            let t = role.tag();
            if t != 0 {
                tag = tag + l(c.phase + r) * F::from_canonical_u32(t);
            }
        }
        b.assert_zero(active.clone() * inn(16) - tag);
        for i in 17..WIDTH {
            b.assert_zero(active.clone() * inn(i));
        }

        // ---- the phase: e_0 on the first row, shifted each row (out after row H-1), none on
        // the last row (so the trace has more than H rows: the blinding rows).
        b.when_first_row().assert_one(l(c.phase));
        for r in 1..c.h {
            b.when_first_row().assert_zero(l(c.phase + r));
        }
        b.when_transition().assert_zero(n(c.phase));
        for r in 1..c.h {
            b.when_transition().assert_eq(n(c.phase + r), l(c.phase + r - 1));
        }
        b.when_last_row().assert_zero(active.clone());

        // ---- bits and digits (every scheduled row; free where unused, so the prover sets 0).
        for col in [c.sel, c.right, c.empty] {
            b.assert_zero(active.clone() * l(col) * (l(col) - one.clone()));
        }
        for d in 0..DIG_COLS {
            let x = l(c.dig + d);
            let mut p = x.clone();
            for v in 1..(1u32 << DIGIT_BITS) {
                p = p * (x.clone() - k(v));
            }
            b.assert_zero(active.clone() * p);
        }

        let lo = |i: usize| inn(i);
        let hi = |i: usize| inn(8 + i);

        // ---- deposit.
        if self.kind == Kind::Deposit {
            let f = flag(&|r| r == Role::DepR);
            for j in 0..8 {
                b.assert_zero(f.clone() * (hi(j) - pv[pv_d::RHO + j].clone()));
                b.when_transition().assert_zero(f.clone() * (n(c.inp + 8 + j) - out[j].clone()));
            }
            let f = flag(&|r| r == Role::DepCm);
            b.assert_zero(f.clone() * (lo(0) - pv[pv_d::ASSET].clone()));
            for q in 0..LIMBS {
                b.assert_zero(f.clone() * (lo(1 + q) - pv[pv_d::LIMBS + q].clone()));
            }
            for j in 5..8 {
                b.assert_zero(f.clone() * lo(j));
            }
            for j in 0..8 {
                b.assert_zero(f.clone() * (out[j].clone() - pv[pv_d::CM + j].clone()));
            }
            return;
        }

        // ---- transact: the input blocks.
        let f_nk = flag(&|r| r == Role::Nk);
        let f_pk = flag(&|r| r == Role::Pk);
        let f_p = flag(&|r| r == Role::P);
        let f_r = flag(&|r| r == Role::R);
        let f_cmin = flag(&|r| r == Role::CmIn);
        let f_path = flag(&|r| r == Role::Path);
        let f_carry = flag(&|r| r.carries());
        let f_outcm_any = flag(&|r| matches!(r, Role::OutCm(_)));
        let f_cm_any = f_cmin.clone() + f_outcm_any.clone();
        for j in 0..8 {
            // NK: h(sk, 0, NK); the next row (PK) hashes the same sk; NK register = out.
            b.assert_zero(f_nk.clone() * hi(j));
            b.when_transition().assert_zero(f_nk.clone() * (n(c.inp + j) - lo(j)));
            b.assert_zero(f_nk.clone() * (l(c.nk + j) - out[j].clone()));
            // PK: h(sk, 0, PK); P's first half is pk.
            b.assert_zero(f_pk.clone() * hi(j));
            b.when_transition().assert_zero(f_pk.clone() * (n(c.inp + j) - out[j].clone()));
            // P: h(pk, blinding, P); R's first half is P.
            b.when_transition().assert_zero(f_p.clone() * (n(c.inp + j) - out[j].clone()));
            // R: h(P, rho, R); CM_IN's second half is R.
            b.when_transition().assert_zero(f_r.clone() * (n(c.inp + 8 + j) - out[j].clone()));
            // CM_IN: h(av, R, CM) = cm; CM register = cm; the path starts at cm.
            b.assert_zero(f_cmin.clone() * (l(c.cm + j) - out[j].clone()));
            b.when_transition().assert_zero(f_cmin.clone() * (n(c.node + j) - out[j].clone()));
            // PATH: the running node is the left or right half; the next node is the hash, or
            // the node itself on a level with no sibling (LeanIMT pass-up).
            let node = l(c.node + j);
            b.assert_zero(f_path.clone() * (one.clone() - l(c.right)) * (lo(j) - node.clone()));
            b.assert_zero(f_path.clone() * l(c.right) * (hi(j) - node.clone()));
            b.when_transition().assert_zero(
                f_path.clone()
                    * (n(c.node + j) - node.clone() - (one.clone() - l(c.empty)) * (out[j].clone() - node.clone())),
            );
            // Registers carry through a block.
            b.when_transition().assert_zero(f_carry.clone() * (n(c.nk + j) - l(c.nk + j)));
            b.when_transition().assert_zero(f_carry.clone() * (n(c.cm + j) - l(c.cm + j)));
        }
        b.when_transition().assert_zero(f_carry.clone() * (n(c.vsum) - l(c.vsum)));
        // CM_IN: VSUM is the limb sum.
        let mut limb_sum = AB::Expr::zero();
        for q in 0..LIMBS {
            limb_sum = limb_sum + lo(1 + q);
        }
        b.assert_zero(f_cmin.clone() * (l(c.vsum) - limb_sum));
        for i in 0..2 {
            // NF(i): h(nk, cm, NF) = nf_i (public); a non-dummy input's path ends at the root.
            let f = flag(&|r| r == Role::Nf(i));
            for j in 0..8 {
                b.assert_zero(f.clone() * (lo(j) - l(c.nk + j)));
                b.assert_zero(f.clone() * (hi(j) - l(c.cm + j)));
                b.assert_zero(f.clone() * (out[j].clone() - pv[pv_t::NF[i] + j].clone()));
                b.assert_zero(f.clone() * l(c.vsum) * (l(c.node + j) - pv[pv_t::ROOT + j].clone()));
            }
        }

        // ---- the outputs: h(P_j, nf_j, R) then h(av_j, R_j, CM) = cm_j (public).
        for jo in 0..2 {
            let f = flag(&|r| r == Role::OutR(jo));
            for j in 0..8 {
                b.assert_zero(f.clone() * (hi(j) - pv[pv_t::NF[jo] + j].clone()));
                b.when_transition().assert_zero(f.clone() * (n(c.inp + 8 + j) - out[j].clone()));
            }
            let f = flag(&|r| r == Role::OutCm(jo));
            for j in 0..8 {
                b.assert_zero(f.clone() * (out[j].clone() - pv[pv_t::CM[jo] + j].clone()));
            }
        }

        // ---- every note (CM_IN and OUT_CM rows): av = [asset, 4 limbs, 0, 0, 0], the asset is
        // its slot's, each limb is 8 base-8 digits (< 2^24).
        for j in 5..8 {
            b.assert_zero(f_cm_any.clone() * lo(j));
        }
        let sa0 = l(c.sa);
        let sa1 = l(c.sa + 1);
        b.assert_zero(f_cm_any.clone() * (lo(0) - sa0.clone() - l(c.sel) * (sa1.clone() - sa0.clone())));
        for q in 0..LIMBS {
            let mut v = AB::Expr::zero();
            let mut w = 1u32;
            for d in 0..DIGITS_PER_LIMB {
                v = v + l(c.dig + q * DIGITS_PER_LIMB + d) * F::from_canonical_u32(w);
                w <<= DIGIT_BITS;
            }
            b.assert_zero(f_cm_any.clone() * (lo(1 + q) - v));
        }
        b.when_transition().assert_zero(active_next.clone() * (n(c.sa) - sa0.clone()));
        b.when_transition().assert_zero(active_next.clone() * (n(c.sa + 1) - sa1.clone()));

        // ---- value balance: ACC[s][q] accumulates +limb on CM_IN, -limb on OUT_CM, in the
        // note's slot; the last scheduled row (H-1) adds its own row and checks against the
        // public outflow with carries in [-3, 2].
        let signed = f_cmin.clone() - f_outcm_any.clone();
        let w = [one.clone() - l(c.sel), l(c.sel)];
        let two24 = F::from_canonical_u32(1 << 24);
        for s in 0..2 {
            // pa_s = sa_s when the slot has an outflow (the pool sets pa = 0 otherwise).
            let mut osum = AB::Expr::zero();
            for q in 0..LIMBS {
                osum = osum + pv[pv_t::OUT[s] + q].clone();
            }
            b.when_first_row().assert_zero(osum * (pv[pv_t::PA[s]].clone() - l(c.sa + s)));
            let mut e = Vec::with_capacity(LIMBS);
            for q in 0..LIMBS {
                let acc = l(c.acc + s * LIMBS + q);
                let delta = signed.clone() * w[s].clone() * lo(1 + q);
                b.when_first_row().assert_zero(acc.clone());
                b.when_transition()
                    .assert_zero(active_next.clone() * (n(c.acc + s * LIMBS + q) - acc.clone() - delta.clone()));
                e.push(acc + delta - pv[pv_t::OUT[s] + q].clone());
            }
            let cs: Vec<AB::Expr> = (0..LIMBS - 1).map(|q| l(c.carry + s * (LIMBS - 1) + q)).collect();
            let f_last = l(c.phase + c.h - 1);
            b.assert_zero(f_last.clone() * (e[0].clone() - cs[0].clone() * two24));
            b.assert_zero(f_last.clone() * (e[1].clone() + cs[0].clone() - cs[1].clone() * two24));
            b.assert_zero(f_last.clone() * (e[2].clone() + cs[1].clone() - cs[2].clone() * two24));
            b.assert_zero(f_last.clone() * (e[3].clone() + cs[2].clone()));
            for cq in &cs {
                // cq in {-3, ..., 2}.
                let mut p = cq.clone() + k(3);
                for v in [2u32, 1] {
                    p = p * (cq.clone() + k(v));
                }
                p = p * cq.clone();
                for v in [1u32, 2] {
                    p = p * (cq.clone() - k(v));
                }
                b.assert_zero(f_last.clone() * p);
            }
        }
    }
}
