//! audit-fable, area AIR: the committed constraint program (`DATA0` of
//! `contracts/src/stark/PoolStarkVerifierP2.sol`) against the AIR, semantically (§4.3), and the
//! AIR's shape (public values, gating, degree).
//!
//! The crate's drift test compares source text. Here the blob is taken from the committed .sol
//! file, the loop bounds and offsets are read from the committed Yul, and the program is run by
//! an interpreter written from that Yul (not `evalgen::Encoded::run`). Its fold is compared with
//!   - `PoolAir::eval` through Plonky3's `VerifierConstraintFolder` at random extension points,
//!   - the out-of-domain identity of a real proof: the 508 openings read from the calldata bytes
//!     at offset 65, alpha and zeta from the transcript, `fold / Z_H(zeta) == quotient(zeta)`.
//!
//! Run: `cargo test --locked -j2 --features params-p2 --test audit_fable_air_blob -- --nocapture`
#![cfg(feature = "params-p2")]

use p00r_pool_stark::air::{pv_t, Kind, PoolAir};
use p00r_pool_stark::config::{self, Challenge, Config, PoolProof, Val};
use p00r_pool_stark::note::{digest_from_u64, ExtData, Keys, LeanImt, Note};
use p00r_pool_stark::poseidon2::{h, TAG_P};
use p00r_pool_stark::prover::{self, InputWitness, OutputWitness, TransactWitness};
use p00r_pool_stark::DEPTH;
use p3_field::{AbstractExtensionField, AbstractField, Field, PrimeField32, TwoAdicField};
use p3_matrix::dense::RowMajorMatrixView;
use p3_matrix::stack::VerticalPair;
use p3_uni_stark::{get_symbolic_constraints, Entry, SymbolicExpression, VerifierConstraintFolder};
use rand::{Rng, SeedableRng};
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

type Sym = SymbolicExpression<Val>;

const SOL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/src/stark/PoolStarkVerifierP2.sol");

/// The number after `pat` in the committed contract (decimal).
fn num_after(src: &str, pat: &str) -> usize {
    let at = src.find(pat).unwrap_or_else(|| panic!("the contract has no `{pat}`")) + pat.len();
    let digits: String = src[at..].chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().unwrap_or_else(|_| panic!("no number after `{pat}`"))
}

/// What the committed Yul interpreter is told: the blob and its loop bounds and offsets.
struct Program {
    blob: Vec<u8>,
    leaves: usize,
    publics: usize,
    consts: usize,
    consts_off: usize,
    records_end: usize,
    outputs: usize,
    pv_slot: usize,
    const_slot: usize,
    record_slot: usize,
}

fn committed() -> Program {
    let src = std::fs::read_to_string(SOL).expect("PoolStarkVerifierP2.sol");
    let pat = "bytes internal constant DATA0 = hex\"";
    let at = src.find(pat).expect("DATA0") + pat.len();
    let hex: &str = &src[at..at + src[at..].find('"').unwrap()];
    let blob: Vec<u8> = (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
    assert_eq!(src.matches("bytes internal constant DATA").count(), 1, "one data chunk");
    let p = Program {
        leaves: num_after(&src, "for { let i := 0 } lt(i, "),
        publics: num_after(&src, "let pv := add(slots, 16256)\n            for { let i := 0 } lt(i, "),
        consts: num_after(&src, "for { let k := 0 } lt(k, "),
        consts_off: num_after(&src, "let cs := add(data, "),
        records_end: num_after(&src, "let end := add(data, "),
        outputs: num_after(&src, "let os := end\n            for { let k := 0 } lt(k, "),
        pv_slot: num_after(&src, "let pv := add(slots, ") / 32,
        const_slot: num_after(&src, "let cdst := add(slots, ") / 32,
        record_slot: num_after(&src, "let out := add(slots, ") / 32,
        blob,
    };
    assert_eq!(p.blob.len(), num_after(&src, "extcodecopy(d0, add(data, 0), 1, "));
    assert_eq!(p.blob.len(), num_after(&src, "uint256 internal constant BLOB_LEN = "));
    // The three selector slots follow the public values, the constants follow them.
    for (k, name) in ["isFirstRow", "isLastRow", "isTransition"].iter().enumerate() {
        assert!(src.contains(&format!("mstore(add(pv, {}), {name})", 32 * (p.publics + k))), "the slot of {name}");
    }
    assert_eq!(p.pv_slot, p.leaves);
    assert_eq!(p.const_slot, p.leaves + p.publics + 3);
    assert_eq!(p.record_slot, p.const_slot + p.consts);
    assert_eq!(p.blob.len(), p.consts_off + 4 * p.consts);
    assert_eq!(p.consts_off, p.records_end + 2 * p.outputs);
    p
}

/// The Yul loop of `_evalConstraints`, transcribed: `leaves` are the openings in calldata order.
fn run(p: &Program, leaves: &[Challenge], public: &[Val], sel: [Challenge; 3], alpha: Challenge) -> (Challenge, usize) {
    assert_eq!(leaves.len(), p.leaves);
    assert_eq!(public.len(), p.publics);
    let mut s: Vec<Challenge> = leaves.to_vec();
    s.extend(public.iter().map(|x| Challenge::from_base(*x)));
    s.extend_from_slice(&sel);
    for k in 0..p.consts {
        let o = p.consts_off + 4 * k;
        let c = u32::from_be_bytes(p.blob[o..o + 4].try_into().unwrap());
        assert!(c < Val::ORDER_U32, "a constant of the blob is not canonical");
        s.push(Challenge::from_base(Val::from_canonical_u32(c)));
    }
    assert_eq!(s.len(), p.record_slot);
    let u16at = |i: usize| u16::from_be_bytes([p.blob[i], p.blob[i + 1]]) as usize;
    let mut ip = 0;
    let mut records = 0;
    while ip < p.records_end {
        let op = p.blob[ip];
        // A record reads only slots already written (the Yul would read zeroed or stale memory).
        let (ia, ib) = (u16at(ip + 1), u16at(ip + 3));
        assert!(ia < s.len() && ib < s.len(), "record {records} reads a slot not yet written");
        let (x, y) = (s[ia], s[ib]);
        let mut r = match op & 7 {
            4 => x * y,
            1 => x + y,
            5 => {
                // fmulb(x, shr(128, y)): y must be a base constant.
                assert!(ib >= p.const_slot && ib < p.record_slot, "mulb by a slot that is not a constant");
                x * <Challenge as AbstractExtensionField<Val>>::as_base_slice(&y)[0]
            }
            2 => x - y,
            6 => {
                let x3 = x * x * x;
                x3 * x3 * x
            }
            3 => -x,
            other => panic!("record {records}: inner op {other} falls in the Yul default branch"),
        };
        let k = op >> 3;
        if k == 0 {
            ip += 5;
        } else {
            let iz = u16at(ip + 5);
            assert!(iz < s.len(), "record {records} reads a slot not yet written");
            let z = s[iz];
            r = match k {
                1 => r + z,
                4 => r * z,
                2 => r - z,
                3 => z - r,
                other => panic!("record {records}: outer op {other} falls in the Yul default branch"),
            };
            ip += 7;
        }
        s.push(r);
        records += 1;
    }
    assert_eq!(ip, p.records_end, "the last record ends at the outputs");
    let mut acc = Challenge::zero();
    for k in 0..p.outputs {
        let o = u16at(p.records_end + 2 * k);
        assert!(o < s.len());
        acc = acc * alpha + s[o];
    }
    (acc, records)
}

fn rand_ext(rng: &mut impl Rng) -> Challenge {
    Challenge::from_base_fn(|_| Val::from_canonical_u32(rng.gen_range(0..Val::ORDER_U32)))
}

fn air() -> PoolAir {
    PoolAir::new(Kind::Transact, DEPTH)
}

/// `PoolAir::eval` folded as the Rust verifier folds it.
fn air_fold(local: &[Challenge], next: &[Challenge], public: &Vec<Val>, sel: [Challenge; 3], alpha: Challenge) -> Challenge {
    use p3_air::Air;
    let main = VerticalPair::new(RowMajorMatrixView::new_row(local), RowMajorMatrixView::new_row(next));
    let mut folder = VerifierConstraintFolder::<Config> {
        main,
        public_values: public,
        is_first_row: sel[0],
        is_last_row: sel[1],
        is_transition: sel[2],
        alpha,
        accumulator: Challenge::zero(),
    };
    air().eval(&mut folder);
    folder.accumulator
}

#[test]
fn b01_the_committed_program_folds_like_the_air_at_random_points() {
    let p = committed();
    let a = air();
    let split = prover::trace_split(&a);
    assert_eq!((p.leaves, p.publics, p.outputs), (a.c.width + split.next.len(), pv_t::LEN, 669));
    let mut rng = rand::rngs::StdRng::seed_from_u64(0xa1d17);
    let mut records = 0;
    for round in 0..6 {
        let w = a.c.width;
        let local: Vec<Challenge> = (0..w).map(|_| rand_ext(&mut rng)).collect();
        // The contract gets the next row only for the read columns; the others are never read.
        let mut next: Vec<Challenge> = (0..w).map(|_| rand_ext(&mut rng)).collect();
        if round % 2 == 1 {
            for c in &split.rest {
                next[*c] = Challenge::zero();
            }
        }
        let public: Vec<Val> = (0..p.publics).map(|_| Val::from_canonical_u32(rng.gen_range(0..Val::ORDER_U32))).collect();
        let sel = [rand_ext(&mut rng), rand_ext(&mut rng), rand_ext(&mut rng)];
        let alpha = rand_ext(&mut rng);
        let mut leaves: Vec<Challenge> = split.next.iter().map(|&c| local[c]).collect();
        leaves.extend(split.next.iter().map(|&c| next[c]));
        leaves.extend(split.rest.iter().map(|&c| local[c]));
        let (got, n) = run(&p, &leaves, &public, sel, alpha);
        records = n;
        assert_eq!(got, air_fold(&local, &next, &public, sel, alpha), "round {round}: the committed program is not the AIR");
        // Sensitivity: one changed opening, one changed public value (each in a constraint) change the fold.
        let mut l2 = leaves.clone();
        let k = rng.gen_range(0..l2.len());
        l2[k] += Challenge::one();
        assert_ne!(run(&p, &l2, &public, sel, alpha).0, got, "opening {k} does not reach the fold");
    }
    let src = std::fs::read_to_string(SOL).unwrap();
    assert_eq!(records, num_after(&src, "uint256 internal constant NUM_RECORDS = "));
    eprintln!("audit-fable AIR b01: committed DATA0 ({} bytes, {records} records, {} outputs) folds like PoolAir::eval at 6 random points", p.blob.len(), p.outputs);
}

#[test]
fn b02_every_opening_and_every_bound_public_value_reaches_the_fold() {
    let p = committed();
    let mut rng = rand::rngs::StdRng::seed_from_u64(77);
    let leaves: Vec<Challenge> = (0..p.leaves).map(|_| rand_ext(&mut rng)).collect();
    let public: Vec<Val> = (0..p.publics).map(|_| Val::from_canonical_u32(rng.gen_range(0..Val::ORDER_U32))).collect();
    let sel = [rand_ext(&mut rng), rand_ext(&mut rng), rand_ext(&mut rng)];
    let alpha = rand_ext(&mut rng);
    let base = run(&p, &leaves, &public, sel, alpha).0;
    let mut dead = vec![];
    for k in 0..p.leaves {
        let mut l = leaves.clone();
        l[k] += Challenge::one();
        if run(&p, &l, &public, sel, alpha).0 == base {
            dead.push(k);
        }
    }
    assert!(dead.is_empty(), "openings the committed program never reads: {dead:?}");
    let mut unread = vec![];
    for k in 0..p.publics {
        let mut q = public.clone();
        q[k] += Val::one();
        if run(&p, &leaves, &q, sel, alpha).0 == base {
            unread.push(k);
        }
    }
    // extHash (50..58) is in no constraint: it is bound by the transcript only (by design).
    assert_eq!(unread, (pv_t::EXT..pv_t::LEN).collect::<Vec<_>>());
    for (k, name) in ["is_first_row", "is_last_row", "is_transition"].iter().enumerate() {
        let mut s2 = sel;
        s2[k] += Challenge::one();
        assert_ne!(run(&p, &leaves, &public, s2, alpha).0, base, "{name} does not reach the fold");
    }
    eprintln!("audit-fable AIR b02: all {} openings, public values 0..50 and the 3 selectors reach the fold; public values {unread:?} (extHash) are in no constraint", p.leaves);
}

struct Fx {
    w: TransactWitness,
    p: prover::TransactPublic,
}

fn withdrawal() -> Fx {
    let alice = Keys::from_sk(digest_from_u64(1));
    let mut tree = LeanImt::default();
    let mut notes = vec![];
    for (i, (asset, value)) in [(1u32, 500u128), (1, 300), (2, 10_000)].into_iter().enumerate() {
        let n = Note { asset, value, pk: alice.pk, blinding: digest_from_u64(100 + i as u64), rho: digest_from_u64(200 + i as u64) };
        tree.insert(n.cm());
        notes.push(n);
    }
    for i in 0..4 {
        tree.insert(digest_from_u64(900 + i));
    }
    let inp = |k: usize| InputWitness { sk: alice.sk, value: notes[k].value, blinding: notes[k].blinding, rho: notes[k].rho, slot: false, path: tree.path(k, DEPTH) };
    let w = TransactWitness {
        slot_asset: [1, 2],
        ins: [inp(0), inp(1)],
        outs: [
            OutputWitness { p: h(&alice.pk, &digest_from_u64(1), TAG_P), value: 650, slot: false },
            OutputWitness { p: h(&alice.pk, &digest_from_u64(2), TAG_P), value: 0, slot: true },
        ],
    };
    let e = ExtData { withdraw: [140, 0], fee: 10, deadline: 1 << 40, ciphertext: [vec![1; 1185], vec![2; 1185]], ..Default::default() };
    let p = prover::transact_public(&w, tree.root(), [150, 0], e.hash(84532, &[0x11; 20]));
    Fx { w, p }
}

/// A real proof: the committed program, run on the openings as the calldata holds them, satisfies
/// the out-of-domain identity with the proof's own quotient openings; and stops satisfying it when
/// a public value, an opening or alpha changes.
#[test]
fn b03_the_committed_program_satisfies_the_ood_identity_of_a_real_proof() {
    let prog = committed();
    let a = air();
    let fx = withdrawal();
    let public = fx.p.to_vec();
    let bytes = prover::prove_transact(DEPTH, &fx.w, &fx.p);
    let cd = prover::to_calldata(&a, &public, &bytes).expect("calldata");
    prover::verify_calldata(&a, &public, &cd).expect("the proof verifies");
    let proof: PoolProof = bincode::deserialize(&bytes).unwrap();
    let (nw, qw) = (prover::next_width(&a), prover::quotient_width(&a));
    let ch = config::calldata::challenges_of(&cd, config::PARAMS, config::AIR_ID_TRANSACT, &public, a.c.width, nw, qw).expect("challenges");
    // The openings, read from the calldata bytes: 1 + 32 + 32 header bytes, then 20 bytes each.
    let e = config::EXT_DEGREE;
    assert_eq!(e, 5);
    let ext_at = |k: usize| -> Challenge {
        let o = 65 + 4 * e * k;
        Challenge::from_base_fn(|i| Val::from_canonical_u32(u32::from_be_bytes(cd[o + 4 * i..o + 4 * i + 4].try_into().unwrap())))
    };
    let leaves: Vec<Challenge> = (0..prog.leaves).map(ext_at).collect();
    assert_eq!(leaves[..nw], proof.trace_local[..nw]);
    assert_eq!(leaves[nw..2 * nw], proof.trace_next[..]);
    assert_eq!(leaves[2 * nw..], proof.trace_local[nw..]);
    let quotient: Vec<Challenge> = (0..qw).map(|k| ext_at(prog.leaves + k)).collect();
    assert_eq!(quotient, proof.quotient);

    let log_n = 8;
    assert_eq!(cd[0] as usize, log_n);
    let zeta = ch.zeta;
    let g_inv = Val::two_adic_generator(log_n).inverse();
    let z_h = zeta.exp_power_of_2(log_n) - Challenge::one();
    let sel = [z_h * (zeta - Challenge::one()).inverse(), z_h * (zeta - Challenge::from_base(g_inv)).inverse(), zeta - Challenge::from_base(g_inv)];
    let domain = p3_commit::TwoAdicMultiplicativeCoset { log_n, shift: Val::one() };
    let q = p00r_stark::zk::quotient_at(domain, 3, &quotient, zeta);
    let fold = |leaves: &[Challenge], public: &[Val], alpha: Challenge| run(&prog, leaves, public, sel, alpha).0 * z_h.inverse();
    assert_eq!(fold(&leaves, &public, ch.alpha), q, "the committed program does not satisfy the identity of an honest proof");
    // Each public value that is in a constraint, changed by one: the identity fails.
    for k in 0..pv_t::EXT {
        let mut pv = public.clone();
        pv[k] += Val::one();
        // pa of a slot with no outflow is multiplied by 0 (the outflow's limb sum).
        let expect_bound = k != pv_t::PA[1];
        assert_eq!(fold(&leaves, &pv, ch.alpha) != q, expect_bound, "public value {k}");
    }
    for k in [0, nw - 1, nw, 2 * nw - 1, 2 * nw, prog.leaves - 1] {
        let mut l = leaves.clone();
        l[k] += Challenge::one();
        assert_ne!(fold(&l, &public, ch.alpha), q, "opening {k}");
    }
    assert_ne!(fold(&leaves, &public, ch.alpha + Challenge::one()), q);
    eprintln!("audit-fable AIR b03: committed DATA0 on a real proof's 508 calldata openings: fold / Z_H(zeta) == quotient(zeta); 49 of the 50 constrained public values, 6 sampled openings and alpha each break it when changed (pa of the slot with no outflow is free, by design)");
}

// ------------------------------------------------------------------ the AIR's shape

struct Walk {
    /// True degree: IsTransition counts 1 (Plonky3's symbolic degree counts it 0).
    deg: HashMap<*const Sym, usize>,
}

impl Walk {
    fn degree(&mut self, e: &Sym) -> usize {
        match e {
            Sym::Variable(v) => match v.entry {
                Entry::Main { .. } => 1,
                _ => 0,
            },
            Sym::IsFirstRow | Sym::IsLastRow | Sym::IsTransition => 1,
            Sym::Constant(_) => 0,
            Sym::Add { x, y, .. } | Sym::Sub { x, y, .. } => self.rc(x).max(self.rc(y)),
            Sym::Neg { x, .. } => self.rc(x),
            Sym::Mul { x, y, .. } => self.rc(x) + self.rc(y),
        }
    }
    fn rc(&mut self, e: &Rc<Sym>) -> usize {
        let p = Rc::as_ptr(e);
        if let Some(d) = self.deg.get(&p) {
            return *d;
        }
        let d = self.degree(e);
        self.deg.insert(p, d);
        d
    }
}

fn eval_sym(e: &Sym, local: &[Val], next: &[Val], public: &[Val], sel: [Val; 3], memo: &mut HashMap<*const Sym, Val>) -> Val {
    let rc = |x: &Rc<Sym>, memo: &mut HashMap<*const Sym, Val>| -> Val {
        let p = Rc::as_ptr(x);
        if let Some(v) = memo.get(&p) {
            return *v;
        }
        let v = eval_sym(x, local, next, public, sel, memo);
        memo.insert(p, v);
        v
    };
    match e {
        Sym::Variable(v) => match v.entry {
            Entry::Main { offset: 0 } => local[v.index],
            Entry::Main { .. } => next[v.index],
            Entry::Public => public[v.index],
            _ => panic!("unexpected variable"),
        },
        Sym::IsFirstRow => sel[0],
        Sym::IsLastRow => sel[1],
        Sym::IsTransition => sel[2],
        Sym::Constant(c) => *c,
        Sym::Add { x, y, .. } => rc(x, memo) + rc(y, memo),
        Sym::Sub { x, y, .. } => rc(x, memo) - rc(y, memo),
        Sym::Neg { x, .. } => -rc(x, memo),
        Sym::Mul { x, y, .. } => rc(x, memo) * rc(y, memo),
    }
}

fn collect(e: &Sym, seen: &mut BTreeSet<*const Sym>, local: &mut BTreeSet<usize>, next: &mut BTreeSet<usize>, public: &mut BTreeSet<usize>) {
    match e {
        Sym::Variable(v) => {
            match v.entry {
                Entry::Main { offset: 0 } => local.insert(v.index),
                Entry::Main { .. } => next.insert(v.index),
                Entry::Public => public.insert(v.index),
                _ => panic!("unexpected variable"),
            };
        }
        Sym::Add { x, y, .. } | Sym::Sub { x, y, .. } | Sym::Mul { x, y, .. } => {
            for c in [x, y] {
                if seen.insert(Rc::as_ptr(c)) {
                    collect(c, seen, local, next, public);
                }
            }
        }
        Sym::Neg { x, .. } => {
            if seen.insert(Rc::as_ptr(x)) {
                collect(x, seen, local, next, public);
            }
        }
        _ => {}
    }
}

/// 669 constraints; the true degree (with `is_transition` counted) is at most 8, which is what the
/// 8 quotient chunks (16 masked) carry; public values 0..50 are in constraints, 50..58 are not.
#[test]
fn s01_shape_degree_and_public_values() {
    let a = air();
    let cs = get_symbolic_constraints::<Val, _>(&a, 0, a.num_public());
    assert_eq!(cs.len(), 669);
    let mut wk = Walk { deg: HashMap::new() };
    let degs: Vec<usize> = cs.iter().map(|c| wk.degree(c)).collect();
    let max = *degs.iter().max().unwrap();
    let p3max = cs.iter().map(|c| c.degree_multiple()).max().unwrap();
    assert!(max <= 8, "a constraint of true degree {max} does not fit a quotient of 8 chunks");
    assert_eq!(p3_uni_stark::get_log_quotient_degree::<Val, _>(&a, 0, a.num_public()), 3);
    let (mut seen, mut local, mut next, mut public) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for c in &cs {
        collect(c, &mut seen, &mut local, &mut next, &mut public);
    }
    assert_eq!(local.len(), a.c.width, "a trace column that no constraint reads");
    assert_eq!(next.into_iter().collect::<Vec<_>>(), prover::trace_split(&a).next);
    assert_eq!(public.into_iter().collect::<Vec<_>>(), (0..pv_t::EXT).collect::<Vec<_>>());
    let mut hist = [0usize; 9];
    for d in &degs {
        hist[*d] += 1;
    }
    eprintln!("audit-fable AIR s01: 669 constraints, true max degree {max} (Plonky3's symbolic max {p3max}), degree histogram {hist:?}");
}

/// Gating: with every phase column 0 on the local and the next row (a blinding row followed by a
/// blinding row, or by the wrap to... any row with no phase), every constraint that is not
/// multiplied by `is_first_row` vanishes at random values of all other columns, public values and
/// selectors. So the blinding rows are free in every non-phase column (zero knowledge needs it),
/// and no constraint acts on a row without a phase bit. Conversely, with a phase bit set the
/// constraints do not vanish (a blinding row cannot host computation unseen).
#[test]
fn s02_constraints_are_off_exactly_where_no_phase_bit_is_set() {
    let a = air();
    let c = a.c;
    let cs = get_symbolic_constraints::<Val, _>(&a, 0, a.num_public());
    let mut rng = rand::rngs::StdRng::seed_from_u64(5);
    let mut r = || Val::from_canonical_u32(rng.gen_range(0..Val::ORDER_U32));
    for last in [false, true] {
        let mut local: Vec<Val> = (0..c.width).map(|_| r()).collect();
        let mut next: Vec<Val> = (0..c.width).map(|_| r()).collect();
        for k in 0..c.h {
            local[c.phase + k] = Val::zero();
            next[c.phase + k] = Val::zero();
        }
        let public: Vec<Val> = (0..a.num_public()).map(|_| r()).collect();
        // A blinding row is never the first row; it may be the last (then is_transition = 0).
        let sel = if last { [Val::zero(), r(), Val::zero()] } else { [Val::zero(), Val::zero(), r()] };
        let mut memo = HashMap::new();
        let live: Vec<usize> = (0..cs.len()).filter(|k| eval_sym(&cs[*k], &local, &next, &public, sel, &mut memo) != Val::zero()).collect();
        assert!(live.is_empty(), "constraints acting on a row with no phase bit: {live:?}");
        // The last blinding row wraps to row 0 (phase e_0 on the next row): still nothing.
        if last {
            next[c.phase] = Val::one();
            let mut memo = HashMap::new();
            let live: Vec<usize> = (0..cs.len()).filter(|k| eval_sym(&cs[*k], &local, &next, &public, sel, &mut memo) != Val::zero()).collect();
            assert!(live.is_empty(), "the wrap from the last row to row 0 is constrained: {live:?}");
        }
    }
    // A blinding row with one phase bit set: constraints fire.
    let mut local: Vec<Val> = (0..c.width).map(|_| r()).collect();
    let mut next: Vec<Val> = (0..c.width).map(|_| r()).collect();
    for k in 0..c.h {
        local[c.phase + k] = Val::zero();
        next[c.phase + k] = Val::zero();
    }
    local[c.phase + 4] = Val::one();
    next[c.phase + 5] = Val::one();
    let public: Vec<Val> = (0..a.num_public()).map(|_| r()).collect();
    let mut memo = HashMap::new();
    let sel = [Val::zero(), Val::zero(), r()];
    let live = (0..cs.len()).filter(|k| eval_sym(&cs[*k], &local, &next, &public, sel, &mut memo) != Val::zero()).count();
    assert!(live > 250, "{live}");
    eprintln!("audit-fable AIR s02: 0 of 669 constraints act on a row with no phase bit (inner, last, wrap); {live} act on a random row with phase bit 4");
}

/// "What stops a prover from putting an arbitrary value here?", cell by cell: in an honest trace
/// (two real inputs, a withdrawal), each of the 64 x 393 scheduled cells is changed by +1 and the
/// constraints of the two row windows that see it are evaluated. A cell whose change breaks
/// nothing is free. The free cells must all be of the kinds listed in `allowed` (a bit, a digit or
/// a register on a row whose role does not read it); any other free cell fails the test.
#[test]
fn s03_map_of_the_free_cells_of_the_scheduled_rows() {
    use p00r_pool_stark::air::Role;
    let a = air();
    let c = a.c;
    let w = c.width;
    let fx = withdrawal();
    let public = fx.p.to_vec();
    let trace = prover::transact_trace(&a, &fx.w, &fx.p);
    let cs = get_symbolic_constraints::<Val, _>(&a, 0, a.num_public());
    let row = |v: &[Val], r: usize| v[r * w..(r + 1) * w].to_vec();
    let violated = |v: &[Val], r: usize| -> bool {
        // The window (r, r + 1); r < 255 here.
        let (local, next) = (row(v, r), row(v, r + 1));
        let sel = [Val::from_bool(r == 0), Val::zero(), Val::one()];
        let mut memo = HashMap::new();
        cs.iter().any(|k| eval_sym(k, &local, &next, &public, sel, &mut memo) != Val::zero())
    };
    for r in 0..65 {
        assert!(!violated(&trace.values, r), "the honest trace breaks a constraint on row {r}");
    }
    let colgroup = |col: usize| -> &'static str {
        match col {
            x if x < c.sbox => "IN",
            x if x < c.phase => "SBOX",
            x if x < c.nk => "PHASE",
            x if x < c.cm => "NK",
            x if x < c.node => "CM",
            x if x < c.vsum => "NODE",
            x if x < c.sa => "VSUM",
            x if x < c.sel => "SA",
            x if x == c.sel => "SEL",
            x if x == c.right => "RIGHT",
            x if x == c.empty => "EMPTY",
            x if x < c.acc => "DIG",
            x if x < c.carry => "ACC",
            _ => "CARRY",
        }
    };
    let allowed = |r: usize, g: &str| -> bool {
        let role = a.roles[r];
        let note_row = matches!(role, Role::CmIn | Role::OutCm(_));
        let out_row = matches!(role, Role::OutR(_) | Role::OutCm(_));
        match g {
            "SEL" | "DIG" => !note_row,
            "RIGHT" | "EMPTY" => role != Role::Path,
            "CARRY" => r != 63,
            // The running node is read from the first PATH row to the NF row of a block.
            "NODE" => out_row || matches!(role, Role::Nk | Role::Pk | Role::P | Role::R | Role::CmIn),
            "NK" | "CM" | "VSUM" => out_row,
            _ => false,
        }
    };
    let mut v = trace.values.clone();
    let mut free: std::collections::BTreeMap<&'static str, usize> = Default::default();
    let mut bad = vec![];
    for r in 0..64 {
        for col in 0..w {
            let old = v[r * w + col];
            v[r * w + col] = old + Val::one();
            let hit = violated(&v, r) || (r > 0 && violated(&v, r - 1));
            v[r * w + col] = old;
            if !hit {
                let g = colgroup(col);
                *free.entry(g).or_default() += 1;
                if !allowed(r, g) {
                    bad.push((r, col, g));
                }
            }
        }
    }
    assert!(bad.is_empty(), "free cells of a kind that should be constrained: {:?}", &bad[..bad.len().min(20)]);
    let total: usize = free.values().sum();
    eprintln!("audit-fable AIR s03: of 64 x 393 = {} scheduled cells, {total} are free under a +1 change, all on rows whose role does not read them: {free:?}", 64 * w);
}
