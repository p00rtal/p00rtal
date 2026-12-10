//! What a proof reveals about its witness, read the way an observer of the chain reads it (test
//! only). Record: an internal record.
//!
//! A STARK opens every trace column at the out-of-domain point `zeta` and at `zeta * g`, opens
//! whole rows of the trace's and the quotient's low-degree extensions at each FRI query, and FRI
//! opens its folded codewords. Three observers are tried here, each against the pool's proofs as
//! they were (PQ13: blinding rows, quotient chunks unmasked, unsalted leaves; made with
//! `p00r_stark::prove`) and as they are now (`p00r_stark::zk`):
//!
//! 1. [`recover_spent_commitments`]: solve the opened `CM` columns for the two spent notes'
//!    commitments, assuming the honest row layout (the attack that found the PQ13 leak).
//! 2. [`read_slot_asset`]: read slot 0's asset off the `SA` column at `zeta`.
//! 3. Linking: compare two proofs that spend the same note with two that do not, position by
//!    position over every opened word (equal low bytes).
//!
//! and a distribution test: the opened words of N proofs of one witness against N proofs of
//! another, byte by byte (chi-square, two samples), per group of openings.

use crate::air::{Kind, PoolAir};
use crate::config::{self, Challenge, Val};
use crate::poseidon2::{zero_digest, Digest};
use p3_field::{AbstractExtensionField, AbstractField, Field, PrimeField32, TwoAdicField};

/// sum over `rows` of the Lagrange basis of the trace domain (size 2^bits) at `z`.
fn lagrange_sum(bits: usize, rows: core::ops::Range<usize>, z: Challenge) -> Challenge {
    (rows).map(|r| lagrange(bits, r, z)).sum()
}

/// L_r(z) for the subgroup of size 2^bits: (z^N - 1) g^r / (N (z - g^r)).
fn lagrange(bits: usize, r: usize, z: Challenge) -> Challenge {
    let n = 1usize << bits;
    let g = Val::two_adic_generator(bits);
    let zn = z.exp_power_of_2(bits) - Challenge::one();
    let n_inv = Val::from_canonical_usize(n).inverse();
    let gr = g.exp_u64(r as u64);
    (zn * n_inv * gr) * (z - Challenge::from_base(gr)).inverse()
}

/// The observer's guess of the two spent notes' commitments from the opened `CM` columns at
/// `z` and `z g`, assuming the honest layout: `cm0` on input block 0's rows, `cm1` on block 1's,
/// zero elsewhere. `None` if a lane's solution is not a base-field element (the guess fails).
pub fn recover_spent_commitments(air: &PoolAir, local: &[Challenge], next: &[Challenge], z: Challenge, bits: usize) -> Option<[Digest; 2]> {
    let g = Val::two_adic_generator(bits);
    let zg = z * g;
    let block = air.roles.iter().position(|r| *r == crate::air::Role::Nf(0)).unwrap() + 1;
    let (a0, b0) = (lagrange_sum(bits, 0..block, z), lagrange_sum(bits, block..2 * block, z));
    let (a1, b1) = (lagrange_sum(bits, 0..block, zg), lagrange_sum(bits, block..2 * block, zg));
    let det = a0 * b1 - b0 * a1;
    let mut out = [zero_digest(); 2];
    for j in 0..8 {
        let (f0, f1) = (local[air.c.cm + j], next[air.c.cm + j]);
        let x0 = (f0 * b1 - b0 * f1) * det.inverse();
        let x1 = (a0 * f1 - f0 * a1) * det.inverse();
        for (k, x) in [x0, x1].into_iter().enumerate() {
            let c: &[Val] = x.as_base_slice();
            if c[1..].iter().any(|v| !v.is_zero()) {
                return None;
            }
            out[k][j] = c[0];
        }
    }
    Some(out)
}

/// The observer's reading of slot 0's asset: the `SA` column is the asset on every scheduled
/// row, so an unblinded proof's opening at zeta is the asset itself.
pub fn read_slot_asset(air: &PoolAir, local: &[Challenge]) -> Challenge {
    local[air.c.sa]
}

/// The groups of opened words in a calldata (both formats), as canonical u32s.
#[derive(Default, Clone)]
pub struct Groups {
    pub ood_trace: Vec<u32>,
    pub ood_quotient: Vec<u32>,
    pub query_trace: Vec<u32>,
    pub query_quotient: Vec<u32>,
    pub fri: Vec<u32>,
}

impl Groups {
    pub fn named(&self) -> [(&'static str, &Vec<u32>); 5] {
        [
            ("trace at zeta, zeta g", &self.ood_trace),
            ("quotient round at zeta", &self.ood_quotient),
            ("trace rows at the queries", &self.query_trace),
            ("quotient rows at the queries", &self.query_quotient),
            ("FRI siblings", &self.fri),
        ]
    }
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(b[o..o + 4].try_into().unwrap())
}

/// Splits a calldata into [`Groups`]: `qw` quotient-round columns, `salt` words a leaf (0 for
/// PQ9's format, 4 for the zero-knowledge one), `indices` the transcript's query indices (the
/// calldata's layout follows from them: format v2, one row per distinct index, FRI sibling values
/// only where the pair's other position is not queried).
pub fn parse(cd: &[u8], w: usize, nr: usize, qw: usize, salt: usize, indices: &[usize]) -> Groups {
    let p = config::PARAMS;
    let n = cd[0] as usize;
    let lay = config::calldata::layout(p, w, nr, qw, salt, n, indices);
    let mut g = Groups::default();
    let mut o = 65;
    let e = config::EXT_DEGREE;
    for _ in 0..(w + nr) * e {
        g.ood_trace.push(u32_at(cd, o));
        o += 4;
    }
    for _ in 0..qw * e {
        g.ood_quotient.push(u32_at(cd, o));
        o += 4;
    }
    assert_eq!(o + 32 * n + 4 * e + 4, lay.rows);
    for k in 0..lay.unique.len() {
        for c in 0..w {
            g.query_trace.push(u32_at(cd, lay.row(k, 0) + 4 * c));
        }
        for c in 0..qw {
            g.query_quotient.push(u32_at(cd, lay.row(k, 1) + 4 * c));
        }
    }
    for l in &lay.fri {
        for k in 0..e * l.sibling_count {
            g.fri.push(u32_at(cd, l.siblings + 4 * k));
        }
    }
    assert_eq!(lay.len, cd.len());
    g
}

/// Two-sample chi-square over the 256 values of byte `k` (0 = most significant) of the words.
/// Returns (statistic, degrees of freedom, p-value by the Wilson-Hilferty approximation).
pub fn chi2_two_sample(a: &[u32], b: &[u32], k: usize) -> (f64, usize, f64) {
    let mut ha = [0f64; 256];
    let mut hb = [0f64; 256];
    for x in a {
        ha[((x >> (8 * (3 - k))) & 0xff) as usize] += 1.0;
    }
    for x in b {
        hb[((x >> (8 * (3 - k))) & 0xff) as usize] += 1.0;
    }
    let (na, nb) = (a.len() as f64, b.len() as f64);
    let mut stat = 0.0;
    let mut bins = 0usize;
    for i in 0..256 {
        let t = ha[i] + hb[i];
        if t == 0.0 {
            continue;
        }
        bins += 1;
        let ea = t * na / (na + nb);
        let eb = t * nb / (na + nb);
        stat += (ha[i] - ea).powi(2) / ea + (hb[i] - eb).powi(2) / eb;
    }
    let df = bins.saturating_sub(1).max(1);
    (stat, df, chi2_sf(stat, df))
}

/// P(X >= x) for chi-square with `k` degrees of freedom (Wilson-Hilferty).
pub fn chi2_sf(x: f64, k: usize) -> f64 {
    let k = k as f64;
    let z = ((x / k).powf(1.0 / 3.0) - (1.0 - 2.0 / (9.0 * k))) / (2.0 / (9.0 * k)).sqrt();
    0.5 * erfc(z / std::f64::consts::SQRT_2)
}

fn erfc(x: f64) -> f64 {
    // Numerical Recipes' erfcc (fractional error < 1.2e-7).
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.5 * z);
    let r = t
        * (-z * z - 1.26551223
            + t * (1.00002368
                + t * (0.37409196
                    + t * (0.09678418 + t * (-0.18628806 + t * (0.27886807 + t * (-1.13520398 + t * (1.48851587 + t * (-0.82215223 + t * 0.17087277)))))))))
            .exp();
    if x >= 0.0 {
        r
    } else {
        2.0 - r
    }
}

/// Rank over BabyBear (Gaussian elimination).
pub fn rank(mut m: Vec<Vec<Val>>) -> usize {
    let rows = m.len();
    if rows == 0 {
        return 0;
    }
    let cols = m[0].len();
    let mut r = 0;
    for c in 0..cols {
        let Some(piv) = (r..rows).find(|&i| !m[i][c].is_zero()) else { continue };
        m.swap(r, piv);
        let inv = m[r][c].inverse();
        for j in c..cols {
            m[r][j] *= inv;
        }
        for i in 0..rows {
            if i != r && !m[i][c].is_zero() {
                let f = m[i][c];
                for j in c..cols {
                    let v = m[r][j];
                    m[i][j] -= f * v;
                }
            }
        }
        r += 1;
        if r == rows {
            break;
        }
    }
    r
}

/// The base-field functionals "evaluate a trace column at y", restricted to the blinding rows
/// (rows h..2h of a 2h-row trace), for `ys` (extension points give 4 rows each).
pub fn blinding_functionals(bits: usize, ys: &[Challenge]) -> Vec<Vec<Val>> {
    let n = 1usize << bits;
    let mut out = vec![];
    for &y in ys {
        let row: Vec<Challenge> = (n / config::HEIGHT_FACTOR..n).map(|r| lagrange(bits, r, y)).collect();
        let ys: &[Val] = <Challenge as AbstractExtensionField<Val>>::as_base_slice(&y);
        let is_base = ys[1..].iter().all(|v| v.is_zero());
        for e in 0..if is_base { 1 } else { config::EXT_DEGREE } {
            out.push(row.iter().map(|l| <Challenge as AbstractExtensionField<Val>>::as_base_slice(l)[e]).collect());
        }
    }
    out
}

/// Low-byte matches at equal positions between two word lists (the linking statistic).
pub fn equal_low_bytes(a: &[u32], b: &[u32]) -> (usize, usize) {
    let m = a.iter().zip(b).filter(|(x, y)| (*x & 0xff) == (*y & 0xff)).count();
    (m, a.len().min(b.len()))
}

#[allow(dead_code)]
pub fn canon(x: Val) -> u32 {
    x.as_canonical_u32()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::note::{digest_from_u64, ExtData, Keys, LeanImt, Note};
    use crate::poseidon2::{h, TAG_P};
    use crate::prover::{air_id, prove_proof, transact_public, transact_trace, InputWitness, OutputWitness, TransactPublic, TransactWitness};
    use crate::DEPTH;
    use p00r_stark::calldata;
    use p3_challenger::{CanObserve, CanSample};
    use p3_symmetric::Hash;
    use rand::{Rng, SeedableRng};

    /// A transfer of `values` (two notes of `asset`, one owner) to two outputs: witness families
    /// of the same shape.
    fn transfer_with(sk: u64, asset: u32, values: [u128; 2], to: [u128; 2], salt: u64) -> (TransactWitness, TransactPublic) {
        let owner = Keys::from_sk(digest_from_u64(sk));
        let other = Keys::from_sk(digest_from_u64(sk + 100));
        let mut tree = LeanImt::default();
        let notes: Vec<Note> = values
            .iter()
            .enumerate()
            .map(|(i, v)| Note { asset, value: *v, pk: owner.pk, blinding: digest_from_u64(10 + i as u64 + salt), rho: digest_from_u64(20 + i as u64 + salt) })
            .collect();
        for n in &notes {
            tree.insert(n.cm());
        }
        for i in 2..40 {
            tree.insert(digest_from_u64(1000 + i as u64));
        }
        let input = |k: usize| InputWitness { sk: owner.sk, value: notes[k].value, blinding: notes[k].blinding, rho: notes[k].rho, slot: false, path: tree.path(k, DEPTH) };
        let w = TransactWitness {
            slot_asset: [asset, asset + 1],
            ins: [input(0), input(1)],
            outs: [
                OutputWitness { p: h(&other.pk, &digest_from_u64(31 + salt), TAG_P), value: to[0], slot: false },
                OutputWitness { p: h(&owner.pk, &digest_from_u64(32 + salt), TAG_P), value: to[1], slot: false },
            ],
        };
        let e = ExtData { deadline: 1 << 40, ciphertext: [vec![1; 1185], vec![2; 1185]], ..Default::default() };
        let p = transact_public(&w, tree.root(), [0, 0], e.hash(crate::demo::CHAIN, &crate::demo::POOL));
        (w, p)
    }

    fn spent(w: &TransactWitness) -> [Digest; 2] {
        core::array::from_fn(|i| {
            let wi = &w.ins[i];
            let keys = Keys::from_sk(wi.sk);
            Note { asset: w.slot_asset[wi.slot as usize], value: wi.value, pk: keys.pk, blinding: wi.blinding, rho: wi.rho }.cm()
        })
    }

    /// PQ13's proof as it was: blinding rows, PQ9's (non-zk) prover. Returns calldata, opened
    /// trace values and zeta.
    fn prove_old(air: &PoolAir, w: &TransactWitness, p: &TransactPublic) -> (Vec<u8>, Vec<Challenge>, Vec<Challenge>, Challenge, Vec<usize>) {
        let public = p.to_vec();
        let proof = p00r_stark::prove(config::PARAMS, air_id(air.kind), air, transact_trace(air, w, p), &public);
        let (tr, qr) = calldata::commitments(&proof);
        let mut ch = config::Challenger::new();
        p00r_stark::observe_header(&mut ch, air_id(air.kind), config::PARAMS, calldata::degree_bits(&proof), &public);
        ch.observe(Hash::<Val, u8, 32>::from(tr));
        let _a: Challenge = ch.sample();
        ch.observe(Hash::<Val, u8, 32>::from(qr));
        let z: Challenge = ch.sample();
        let (l, n, _) = calldata::opened_values(&proof);
        let cd = calldata::to_calldata(&proof, config::PARAMS, air_id(air.kind), air.c.width, &public);
        let idx = calldata::challenges_of(&cd, config::PARAMS, air_id(air.kind), &public, air.c.width, air.c.width, config::EXT_DEGREE * 8).expect("header").indices;
        (cd, l, n, z, idx)
    }

    fn prove_new(air: &PoolAir, w: &TransactWitness, p: &TransactPublic) -> (Vec<u8>, Vec<Challenge>, Vec<Challenge>, Challenge, Vec<usize>) {
        let public = p.to_vec();
        let proof = prove_proof(air, transact_trace(air, w, p), &public);
        let z = p00r_stark::zk::observer_zeta(config::PARAMS, air_id(air.kind), &proof, &public);
        let cd = config::calldata::to_calldata_zk(&proof, config::PARAMS, air_id(air.kind), air.c.width, &public);
        let split = crate::prover::trace_split(air);
        let idx = calldata::challenges_of(&cd, config::PARAMS, air_id(air.kind), &public, air.c.width, split.next.len(), crate::prover::quotient_width(air)).expect("header").indices;
        // The observers read columns by their AIR index; a column not opened at zeta * g reads 0.
        let (local, next) = split.air_order(&proof.trace_local, &proof.trace_next);
        (cd, local, next, z, idx)
    }

    #[test]
    fn an_observer_learns_nothing_from_the_openings() {
        let (w, p) = crate::demo::transfer(40, 0);
        let air = PoolAir::new(Kind::Transact, DEPTH);
        let (_, local, next, z, _) = prove_new(&air, &w, &p);
        let got = recover_spent_commitments(&air, &local, &next, z, air.height().trailing_zeros() as usize);
        let asset = read_slot_asset(&air, &local);
        assert_ne!(got, Some(spent(&w)), "the opened CM columns give away the spent notes");
        assert_ne!(asset, Challenge::from_base(Val::from_canonical_u32(w.slot_asset[0])), "the SA column gives away the asset");
    }

    #[test]
    fn the_blinding_rows_cover_every_opening_the_simulator_needs() {
        // Per column: zeta, zeta g (4 base functionals each), and for each of 21 queries x and
        // g x: 50 functionals on 64 blinding rows. Full rank means those openings are uniform
        // whatever the scheduled rows hold. 200 random draws of the points.
        let air = PoolAir::new(Kind::Transact, DEPTH);
        let bits = air.height().trailing_zeros() as usize;
        let blinding = air.blinding_rows();
        let e = config::EXT_DEGREE;
        let g = Val::two_adic_generator(bits);
        let lde = Val::two_adic_generator(bits + config::LOG_BLOWUP);
        let mut rng = rand::rngs::StdRng::seed_from_u64(5);
        let mut worst = usize::MAX;
        for _ in 0..200 {
            let z = Challenge::from_base_slice(&(0..e).map(|_| Val::from_canonical_u32(rng.gen_range(0..Val::ORDER_U32))).collect::<Vec<_>>());
            let mut ys = vec![z, z * g];
            for _ in 0..config::NUM_QUERIES {
                let x = Val::generator() * lde.exp_u64(rng.gen_range(0..(1u64 << (bits + config::LOG_BLOWUP))));
                ys.push(Challenge::from_base(x));
                ys.push(Challenge::from_base(x * g));
            }
            let f = blinding_functionals(bits, &ys);
            assert_eq!(f.len(), 2 * e + 2 * config::NUM_QUERIES);
            // Repeated points (a query drawn twice, or g x = another query) lower the count;
            // the rank must equal the number of distinct functionals.
            let distinct = {
                let mut s: Vec<Vec<u32>> = f.iter().map(|r| r.iter().map(|v| v.as_canonical_u32()).collect()).collect();
                s.sort();
                s.dedup();
                s.len()
            };
            let r = rank(f);
            assert_eq!(r, distinct, "the blinding rows do not cover the openings");
            worst = worst.min(blinding - r);
        }
        let nf = 2 * e + 2 * config::NUM_QUERIES;
        eprintln!("privacy: {nf} functionals per column on {blinding} blinding rows: full rank in 200/200 draws; spare rows at least {worst}");
        assert!(p00r_stark::zk::random_rows_needed(config::PARAMS) <= blinding);
    }

    /// Prove time, PQ13 as merged against the masked prover, interleaved (release build:
    /// `cargo test --release -- --ignored --nocapture prove_time`).
    #[test]
    #[ignore]
    fn prove_time_before_and_after() {
        let air = PoolAir::new(Kind::Transact, DEPTH);
        let (w, p) = crate::demo::transfer(40, 0);
        let public = p.to_vec();
        let (mut old, mut new) = (vec![], vec![]);
        for _ in 0..21 {
            let t = transact_trace(&air, &w, &p);
            let t0 = std::time::Instant::now();
            let _ = p00r_stark::prove(config::PARAMS, air_id(air.kind), &air, t, &public);
            old.push(t0.elapsed().as_secs_f64() * 1e3);
            let t = transact_trace(&air, &w, &p);
            let t0 = std::time::Instant::now();
            let _ = prove_proof(&air, t, &public);
            new.push(t0.elapsed().as_secs_f64() * 1e3);
        }
        old.sort_by(|a, b| a.partial_cmp(b).unwrap());
        new.sort_by(|a, b| a.partial_cmp(b).unwrap());
        eprintln!("prove ms, 21 each, interleaved: before median {:.1} (min {:.1}), after median {:.1} (min {:.1})", old[10], old[0], new[10], new[0]);
    }

    /// Attacks 1-3 and the distribution test, before (PQ13 as merged) and after the masking.
    /// Prints the numbers the record quotes. `N_PROOFS` proofs per witness and design.
    #[test]
    fn observers_before_and_after_the_masking() {
        const N_PROOFS: usize = 48;
        let air = PoolAir::new(Kind::Transact, DEPTH);
        let (wa, pa) = transfer_with(1, 1, [500, 300], [700, 100], 0);
        let (wb, pb) = transfer_with(7, 3, [9_000_000, 12], [5, 9_000_007], 50);
        let w = air.c.width;
        let qw_old = config::EXT_DEGREE * 8;
        let qw_new = crate::prover::quotient_width(&air);
        for (name, zk) in [("before (PQ13 as merged)", false), ("after (zk masking)", true)] {
            let mut cm_hits = 0;
            let mut sa_hits = 0;
            let mut ga: Vec<Groups> = vec![];
            let mut gb: Vec<Groups> = vec![];
            let t0 = std::time::Instant::now();
            for i in 0..N_PROOFS {
                for (wit, pubs, out) in [(&wa, &pa, &mut ga), (&wb, &pb, &mut gb)] {
                    let (cd, l, n, z, idx) = if zk { prove_new(&air, wit, pubs) } else { prove_old(&air, wit, pubs) };
                    if i < 8 {
                        if recover_spent_commitments(&air, &l, &n, z, air.height().trailing_zeros() as usize) == Some(spent(wit)) {
                            cm_hits += 1;
                        }
                        if read_slot_asset(&air, &l) == Challenge::from_base(Val::from_canonical_u32(wit.slot_asset[0])) {
                            sa_hits += 1;
                        }
                    }
                    out.push(parse(&cd, w, if zk { crate::prover::next_width(&air) } else { w }, if zk { qw_new } else { qw_old }, if zk { 4 } else { 0 }, &idx));
                }
            }
            eprintln!("privacy {name}: {} proofs in {:.1} s", 2 * N_PROOFS, t0.elapsed().as_secs_f64());
            eprintln!("privacy {name}: spent commitments recovered {cm_hits}/16, slot asset read {sa_hits}/16");
            // Linking: same-note pairs (a_i, a_{i+1}) against different-note pairs (a_i, b_i),
            // over the trace and quotient openings (FRI's last layers repeat values within a proof).
            let flat = |g: &Groups| -> Vec<u32> { g.named()[..4].iter().flat_map(|(_, v)| v.iter().copied()).collect() };
            let (mut same, mut same_n, mut diff, mut diff_n) = (0usize, 0usize, 0usize, 0usize);
            for i in 0..N_PROOFS - 1 {
                let (m, n) = equal_low_bytes(&flat(&ga[i]), &flat(&ga[i + 1]));
                same += m;
                same_n += n;
                let (m, n) = equal_low_bytes(&flat(&ga[i]), &flat(&gb[i]));
                diff += m;
                diff_n += n;
            }
            let (rs, rd) = (same as f64 / same_n as f64, diff as f64 / diff_n as f64);
            let se = (1.0 / 256.0 * (1.0 - 1.0 / 256.0) / same_n as f64).sqrt();
            let link_z = (rs - rd) / (se * 2f64.sqrt());
            eprintln!(
                "privacy {name}: linking, equal low bytes at equal positions: same note {rs:.5}, different notes {rd:.5} (1/256 = {:.5}; z = {link_z:.2})",
                1.0 / 256.0
            );
            // Distribution: witness A against witness B, per group and byte: the two-sample
            // chi-square, its p-value from 1,000 random relabellings of the proofs (the words of one
            // proof are not independent, so the asymptotic p-value would overstate), and an omnibus
            // test on the sum of the 20 statistics.
            let hist = |g: &Groups| -> Vec<[u32; 256]> {
                let mut out = vec![[0u32; 256]; 20];
                for gi in 0..5 {
                    for x in g.named()[gi].1.iter() {
                        for k in 0..4 {
                            out[4 * gi + k][((x >> (8 * (3 - k))) & 0xff) as usize] += 1;
                        }
                    }
                }
                out
            };
            let hs: Vec<Vec<[u32; 256]>> = ga.iter().chain(gb.iter()).map(hist).collect();
            let stats = |labels: &[bool]| -> Vec<f64> {
                (0..20)
                    .map(|t| {
                        let (mut ha, mut hb) = ([0f64; 256], [0f64; 256]);
                        for (h, &l) in hs.iter().zip(labels) {
                            let dst = if l { &mut ha } else { &mut hb };
                            for v in 0..256 {
                                dst[v] += h[t][v] as f64;
                            }
                        }
                        let (na, nb): (f64, f64) = (ha.iter().sum(), hb.iter().sum());
                        let mut st = 0.0;
                        for v in 0..256 {
                            let tot = ha[v] + hb[v];
                            if tot > 0.0 {
                                let (ea, eb) = (tot * na / (na + nb), tot * nb / (na + nb));
                                st += (ha[v] - ea).powi(2) / ea + (hb[v] - eb).powi(2) / eb;
                            }
                        }
                        st
                    })
                    .collect()
            };
            let truth: Vec<bool> = (0..2 * N_PROOFS).map(|i| i < N_PROOFS).collect();
            let obs = stats(&truth);
            let obs_sum: f64 = obs.iter().sum();
            let mut ge = vec![0usize; 20];
            let mut ge_sum = 0usize;
            let mut prng = rand::rngs::StdRng::seed_from_u64(if zk { 11 } else { 10 });
            const PERMS: usize = 1000;
            for _ in 0..PERMS {
                let mut l = truth.clone();
                for i in (1..l.len()).rev() {
                    let j = prng.gen_range(0..=i);
                    l.swap(i, j);
                }
                let st = stats(&l);
                for t in 0..20 {
                    if st[t] >= obs[t] {
                        ge[t] += 1;
                    }
                }
                if st.iter().sum::<f64>() >= obs_sum {
                    ge_sum += 1;
                }
            }
            let pv = |c: usize| (c + 1) as f64 / (PERMS + 1) as f64;
            let mut min_p = 1.0f64;
            for gi in 0..5 {
                let words: usize = ga.iter().map(|g| g.named()[gi].1.len()).sum();
                let mut line = format!("privacy {name}: {} ({words} words a witness):", ga[0].named()[gi].0);
                for k in 0..4 {
                    let t = 4 * gi + k;
                    min_p = min_p.min(pv(ge[t]));
                    line += &format!(" byte{k} chi2 {:.0} p {:.3};", obs[t], pv(ge[t]));
                }
                eprintln!("{line}");
            }
            let omni = pv(ge_sum);
            eprintln!("privacy {name}: smallest of 20 permutation p-values {min_p:.4}; omnibus (sum of the 20) p {omni:.3}");
            if zk {
                assert_eq!(cm_hits, 0);
                assert_eq!(sa_hits, 0);
                assert!(omni > 0.001, "the opened words' bytes depend on the witness");
                assert!(link_z.abs() < 6.0, "two proofs of one note are linkable");
            }
        }
    }
}
