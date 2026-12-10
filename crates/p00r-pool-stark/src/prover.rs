//! Witnesses, traces, and the prove/verify entry points.
//!
//! The trace builder fills the columns from the witness as given and never checks it: a wrong
//! witness gives a trace that breaks some constraint, and the verifier refuses the proof made
//! from it (the tests do exactly that).

use crate::air::{pv_d, pv_t, Cols, Kind, PoolAir, Role, DIGITS_PER_LIMB, DIGIT_BITS};
use crate::config::{self, PoolProof, Val};
use crate::note::{av, limbs, limbs_f, Path, LIMBS};
use crate::poseidon2::{h, h_input, permute_trace, zero_digest, Digest, F, TAG_CM, TAG_NF, TAG_NK, TAG_NODE, TAG_P, TAG_PK, TAG_R, WIDTH};
use p3_field::{AbstractField, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;

/// One spent note.
#[derive(Clone, Debug)]
pub struct InputWitness {
    pub sk: Digest,
    pub value: u128,
    pub blinding: Digest,
    pub rho: Digest,
    pub slot: bool,
    pub path: Path,
}

/// One created note: the recipient's part `p = h(pk, blinding)` is all the sender needs.
#[derive(Clone, Debug)]
pub struct OutputWitness {
    pub p: Digest,
    pub value: u128,
    pub slot: bool,
}

#[derive(Clone, Debug)]
pub struct TransactWitness {
    pub slot_asset: [u32; 2],
    pub ins: [InputWitness; 2],
    pub outs: [OutputWitness; 2],
}

#[derive(Clone, Debug, PartialEq)]
pub struct TransactPublic {
    pub root: Digest,
    pub nf: [Digest; 2],
    pub cm: [Digest; 2],
    /// The asset leaving through each slot (0 when nothing leaves: the slot's asset stays private).
    pub pa: [u32; 2],
    /// What leaves each slot (withdrawal + fee), < 2^96.
    pub out: [u128; 2],
    pub ext: Digest,
}

impl TransactPublic {
    pub fn to_vec(&self) -> Vec<Val> {
        let mut v = Vec::with_capacity(pv_t::LEN);
        v.extend(self.root);
        v.extend(self.nf[0]);
        v.extend(self.nf[1]);
        v.extend(self.cm[0]);
        v.extend(self.cm[1]);
        for s in 0..2 {
            v.push(F::from_canonical_u32(self.pa[s]));
            v.extend(limbs_f(self.out[s]));
        }
        v.extend(self.ext);
        debug_assert_eq!(v.len(), pv_t::LEN);
        v
    }
}

#[derive(Clone, Debug)]
pub struct DepositWitness {
    pub p: Digest,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DepositPublic {
    pub asset: u32,
    pub amount: u128,
    pub rho: Digest,
    pub cm: Digest,
    pub ext: Digest,
}

impl DepositPublic {
    pub fn to_vec(&self) -> Vec<Val> {
        let mut v = Vec::with_capacity(pv_d::LEN);
        v.push(F::from_canonical_u32(self.asset));
        v.extend(limbs_f(self.amount));
        v.extend(self.rho);
        v.extend(self.cm);
        v.extend(self.ext);
        debug_assert_eq!(v.len(), pv_d::LEN);
        v
    }
}

struct Rows {
    c: Cols,
    data: Vec<F>,
}

impl Rows {
    fn new(c: Cols) -> Self {
        let mut data = vec![F::zero(); c.h * c.width];
        for r in 0..c.h {
            data[r * c.width + c.phase + r] = F::one();
        }
        Rows { c, data }
    }
    fn set(&mut self, r: usize, col: usize, v: F) {
        self.data[r * self.c.width + col] = v;
    }
    fn set_d(&mut self, r: usize, col: usize, d: &Digest) {
        for j in 0..8 {
            self.set(r, col + j, d[j]);
        }
    }
    /// Writes the permutation of `input` on row `r`; returns the digest (lanes 0..8).
    fn perm(&mut self, r: usize, input: [F; WIDTH]) -> Digest {
        let (out, cols) = permute_trace(input);
        for i in 0..WIDTH {
            self.set(r, self.c.inp + i, input[i]);
        }
        for (i, v) in cols.into_iter().enumerate() {
            self.set(r, self.c.sbox + i, v);
        }
        core::array::from_fn(|i| out[i])
    }
    fn note_cols(&mut self, r: usize, value: u128, slot: bool) {
        // Digits of each limb (the witness as given: a value over 2^96 panics in `limbs`).
        let l = limbs(value);
        for q in 0..LIMBS {
            let mut x = l[q];
            for d in 0..DIGITS_PER_LIMB {
                self.set(r, self.c.dig + q * DIGITS_PER_LIMB + d, F::from_canonical_u32(x & ((1 << DIGIT_BITS) - 1)));
                x >>= DIGIT_BITS;
            }
        }
        self.set(r, self.c.sel, F::from_bool(slot));
    }
}

impl Rows {
    /// The scheduled rows, then `HEIGHT_FACTOR - 1` times as many rows of uniformly random field
    /// elements with no phase bit (the AIR's blinding rows, `air.rs`). The randomness is the
    /// operating system's.
    fn blinded(self) -> RowMajorMatrix<Val> {
        self.blinded_with(&mut rand::rngs::OsRng)
    }

    fn blinded_with<R: rand::RngCore>(mut self, rng: &mut R) -> RowMajorMatrix<Val> {
        let (h, w) = (self.c.h, self.c.width);
        let blinding = (config::HEIGHT_FACTOR - 1) * h;
        self.data.reserve(blinding * w);
        for _ in 0..blinding {
            for col in 0..w {
                let v = if col >= self.c.phase && col < self.c.phase + h { F::zero() } else { random_element(rng) };
                self.data.push(v);
            }
        }
        RowMajorMatrix::new(self.data, w)
    }
}

/// A uniform BabyBear element (rejection sampling on 31 bits).
fn random_element<R: rand::RngCore>(rng: &mut R) -> F {
    loop {
        let v = rng.next_u32() & 0x7fff_ffff;
        if v < F::ORDER_U32 {
            return F::from_canonical_u32(v);
        }
    }
}

fn signed(x: i64) -> F {
    if x >= 0 {
        F::from_canonical_u64(x as u64)
    } else {
        -F::from_canonical_u64((-x) as u64)
    }
}

pub fn transact_trace(air: &PoolAir, w: &TransactWitness, publics: &TransactPublic) -> RowMajorMatrix<Val> {
    assert_eq!(air.kind, Kind::Transact);
    let c = air.c;
    let mut t = Rows::new(c);
    let roles = &air.roles;
    let mut r = 0;
    let mut nfs = [zero_digest(); 2];
    // Signed limb sums per slot: inputs minus outputs.
    let mut acc = [[0i64; LIMBS]; 2];
    let mut acc_rows: Vec<[[i64; LIMBS]; 2]> = vec![];
    let push_acc = |acc: &[[i64; LIMBS]; 2], n: usize, rows: &mut Vec<[[i64; LIMBS]; 2]>| {
        for _ in 0..n {
            rows.push(*acc);
        }
    };
    for i in 0..2 {
        let wi = &w.ins[i];
        let start = r;
        assert_eq!(roles[r], Role::Nk);
        let nk = t.perm(r, h_input(&wi.sk, &zero_digest(), TAG_NK));
        r += 1;
        let pk = t.perm(r, h_input(&wi.sk, &zero_digest(), TAG_PK));
        r += 1;
        let pp = t.perm(r, h_input(&pk, &wi.blinding, TAG_P));
        r += 1;
        let rr = t.perm(r, h_input(&pp, &wi.rho, TAG_R));
        r += 1;
        let asset = w.slot_asset[wi.slot as usize];
        let cm = t.perm(r, h_input(&av(asset, wi.value), &rr, TAG_CM));
        t.note_cols(r, wi.value, wi.slot);
        let cm_row = r;
        r += 1;
        let mut node = cm;
        for lvl in 0..air.depth {
            assert_eq!(roles[r], Role::Path);
            let sib = wi.path.siblings[lvl];
            t.set_d(r, c.node, &node);
            let input = if wi.path.right[lvl] { h_input(&sib, &node, TAG_NODE) } else { h_input(&node, &sib, TAG_NODE) };
            let o = t.perm(r, input);
            t.set(r, c.right, F::from_bool(wi.path.right[lvl]));
            t.set(r, c.empty, F::from_bool(wi.path.empty[lvl]));
            if !wi.path.empty[lvl] {
                node = o;
            }
            r += 1;
        }
        assert_eq!(roles[r], Role::Nf(i));
        t.set_d(r, c.node, &node);
        nfs[i] = t.perm(r, h_input(&nk, &cm, TAG_NF));
        r += 1;
        let vsum: u32 = limbs(wi.value).iter().sum();
        for row in start..r {
            t.set_d(row, c.nk, &nk);
            t.set_d(row, c.cm, &cm);
            t.set(row, c.vsum, F::from_canonical_u32(vsum));
        }
        // Accumulator: rows up to and including CM_IN hold the value before it.
        push_acc(&acc, cm_row - start + 1, &mut acc_rows);
        let l = limbs(wi.value);
        for q in 0..LIMBS {
            acc[wi.slot as usize][q] += l[q] as i64;
        }
        push_acc(&acc, r - cm_row - 1, &mut acc_rows);
    }
    for j in 0..2 {
        let wo = &w.outs[j];
        assert_eq!(roles[r], Role::OutR(j));
        let rr = t.perm(r, h_input(&wo.p, &nfs[j], TAG_R));
        push_acc(&acc, 1, &mut acc_rows);
        r += 1;
        let asset = w.slot_asset[wo.slot as usize];
        t.perm(r, h_input(&av(asset, wo.value), &rr, TAG_CM));
        t.note_cols(r, wo.value, wo.slot);
        push_acc(&acc, 1, &mut acc_rows);
        let l = limbs(wo.value);
        for q in 0..LIMBS {
            acc[wo.slot as usize][q] -= l[q] as i64;
        }
        r += 1;
    }
    // Padding rows: a permutation of zeros (tag 0).
    while r < c.h {
        t.perm(r, [F::zero(); WIDTH]);
        push_acc(&acc, 1, &mut acc_rows);
        r += 1;
    }
    assert_eq!(acc_rows.len(), c.h);
    for (row, a) in acc_rows.iter().enumerate() {
        for s in 0..2 {
            for q in 0..LIMBS {
                t.set(row, c.acc + s * LIMBS + q, signed(a[s][q]));
            }
        }
    }
    // Final carries (`acc` now includes every row): E_q = acc_q - out_q, E_0 = c0 2^24, ...
    for s in 0..2 {
        let o = limbs(publics.out[s]);
        let mut carry = 0i64;
        for q in 0..LIMBS - 1 {
            let e = acc[s][q] - o[q] as i64 + carry;
            carry = e.div_euclid(1 << 24);
            t.set(c.h - 1, c.carry + s * (LIMBS - 1) + q, signed(carry));
        }
    }
    for row in 0..c.h {
        t.set(row, c.sa, F::from_canonical_u32(w.slot_asset[0]));
        t.set(row, c.sa + 1, F::from_canonical_u32(w.slot_asset[1]));
    }
    t.blinded()
}

pub fn deposit_trace(air: &PoolAir, w: &DepositWitness, publics: &DepositPublic) -> RowMajorMatrix<Val> {
    assert_eq!(air.kind, Kind::Deposit);
    let c = air.c;
    let mut t = Rows::new(c);
    let rr = t.perm(0, h_input(&w.p, &publics.rho, TAG_R));
    t.perm(1, h_input(&av(publics.asset, publics.amount), &rr, TAG_CM));
    for r in 2..c.h {
        t.perm(r, [F::zero(); WIDTH]);
    }
    t.blinded()
}

// ------------------------------------------------------------------ prove / verify

#[derive(Debug)]
pub enum VerifyError {
    /// The bytes are not a proof of this configuration.
    Malformed(String),
    /// A proof for another trace height.
    WrongHeight { got: u64, want: u64 },
    /// The STARK verifier refused it.
    Refused(String),
}

/// The AIR id the transcript header starts with (PQ9's header: id, parameters, log-height,
/// public values).
pub fn air_id(kind: Kind) -> u32 {
    match kind {
        Kind::Transact => config::AIR_ID_TRANSACT,
        Kind::Deposit => config::AIR_ID_DEPOSIT,
    }
}

/// Proves with `p00r_stark::zk::prove_zk` (PQ9's configuration and transcript; masked quotient
/// chunks, a randomizer in the FRI batch, salted Merkle leaves). The trace's blinding rows are the
/// randomized trace that construction needs. The randomness is the operating system's.
pub fn prove_proof(air: &PoolAir, trace: RowMajorMatrix<Val>, public: &[Val]) -> PoolProof {
    prove_proof_with(air, trace, public, &mut rand::rngs::OsRng)
}

/// [`prove_proof`] with the caller's randomness (tests).
pub fn prove_proof_with<R: rand::RngCore>(air: &PoolAir, trace: RowMajorMatrix<Val>, public: &[Val], rng: &mut R) -> PoolProof {
    assert_eq!(public.len(), air.num_public());
    assert_eq!(trace.height(), air.height(), "trace height");
    // Zero knowledge needs enough blinding rows. Required for transfers and withdrawals in every
    // build. The deposit AIR is too short for it, and its statement is public anyway: on chain a
    // deposit carries no proof, and the pool computes its commitment (DECISIONS 2026-12-04).
    if air.kind == Kind::Transact {
        assert!(air.blinding_rows() >= p00r_stark::zk::random_rows_needed(config::PARAMS), "too few blinding rows for zero knowledge");
    }
    p00r_stark::zk::prove_zk(config::PARAMS, air_id(air.kind), air, trace, public, rng)
}

/// TEST ONLY (audit v0.12 R-C-L1, the differential's prover-built class): the calldata of a
/// proof whose prover committed the words `rule` picks as `v + p` (a second encoding of the same
/// values, which the on-chain verifier accepts). It verifies only as calldata
/// ([`verify_calldata`]), not as bincode.
#[doc(hidden)]
pub fn prove_twin_calldata(air: &PoolAir, trace: RowMajorMatrix<Val>, public: &[Val], rule: p00r_stark::salted::TwinRule) -> Vec<u8> {
    assert_eq!(public.len(), air.num_public());
    let proof = p00r_stark::zk::prove_zk_twin(config::PARAMS, air_id(air.kind), air, trace, public, &mut rand::rngs::OsRng, rule);
    let mut cd = config::calldata::to_calldata_zk(&proof, config::PARAMS, air_id(air.kind), air.c.width, public);
    let lay = calldata_layout(air, public, &cd).expect("the layout of a proof just made");
    config::calldata::twin_words(&mut cd, &lay, rule);
    cd
}

/// The proof in Plonky3's bincode encoding (the Rust verifier's and the web app's local check).
pub fn prove(air: &PoolAir, trace: RowMajorMatrix<Val>, public: &Vec<Val>) -> Vec<u8> {
    bincode::serialize(&prove_proof(air, trace, public)).expect("serialize a proof")
}

/// The quotient round's base columns for this AIR (masked chunks and the randomizer).
pub fn quotient_width(air: &PoolAir) -> usize {
    p00r_stark::zk::quotient_width(p3_uni_stark::get_log_quotient_degree::<Val, _>(air, 0, air.num_public()))
}

/// Which trace columns the AIR's constraints read on the next row, and the committed order (those
/// columns first): what a proof opens at zeta * g (`p00r_stark::zk::TraceSplit`, PQ13 gas saving F).
pub fn trace_split(air: &PoolAir) -> p00r_stark::zk::TraceSplit {
    p00r_stark::zk::TraceSplit::of(air, air.num_public())
}

/// The number of trace columns opened at zeta * g.
pub fn next_width(air: &PoolAir) -> usize {
    trace_split(air).next.len()
}

/// The bincode proof as the on-chain verifier's calldata (`PoolStarkVerifier`, PQ9's format in
/// its zero-knowledge shape, `to_calldata_zk`: format v2, one Merkle multi-proof per tree).
/// `public` is the statement's public values: the encoder replays the transcript for the query
/// indices, which fix the layout.
pub fn to_calldata(air: &PoolAir, public: &[Val], bytes: &[u8]) -> Result<Vec<u8>, VerifyError> {
    let proof: PoolProof = bincode::deserialize(bytes).map_err(|e| VerifyError::Malformed(e.to_string()))?;
    if proof.trace_local.len() != air.c.width || proof.trace_next.len() != next_width(air) || proof.quotient.len() != quotient_width(air) || proof.degree_bits != air.height().trailing_zeros() as usize {
        return Err(VerifyError::Malformed("shape".into()));
    }
    config::calldata::try_to_calldata_zk(&proof, config::PARAMS, air_id(air.kind), air.c.width, public).map_err(VerifyError::Malformed)
}

/// The calldata cut in two at the median of its query indices, for the P2 split pool
/// (`PrivatePoolV2Split`, DECISIONS 2026-12-07): part 1 for `verifyPart1`, part 2 for
/// `verifyPart2` (`p00r_stark::calldata::split_calldata_zk`).
pub fn split_calldata(air: &PoolAir, public: &[Val], calldata: &[u8]) -> Result<config::calldata::SplitCalldata, VerifyError> {
    config::calldata::split_calldata_zk(calldata, config::PARAMS, air_id(air.kind), public, air.c.width, next_width(air), quotient_width(air)).map_err(VerifyError::Malformed)
}

/// The calldata's layout (offsets of the rows, the multi-proofs and the FRI rounds) for a
/// transact or deposit statement's calldata: a function of the transcript's query indices.
pub fn calldata_layout(air: &PoolAir, public: &[Val], calldata: &[u8]) -> Result<config::calldata::Layout, VerifyError> {
    config::calldata::layout_of_zk(calldata, config::PARAMS, air_id(air.kind), public, air.c.width, next_width(air), quotient_width(air)).map_err(VerifyError::Malformed)
}

/// The Rust verifier on the exact calldata the contract gets (`read_calldata_zk`: the strict
/// reader, the multi-proofs expanded, the canonical re-encoding required up to the hashed-only
/// row and salt words, which it takes as any u32 as the contract does (audit v0.12 R-C-L1); then
/// `verify_zk_raw`, which hashes those words as sent), with the contract's height pin.
/// Safe for a proof from someone else: the reader fixes every size from the parameters and the
/// statement, and this is the verdict the contract reaches on the same bytes.
pub fn verify_calldata(air: &PoolAir, public: &[Val], calldata: &[u8]) -> Result<(), VerifyError> {
    if public.len() != air.num_public() {
        return Err(VerifyError::Malformed("public values".into()));
    }
    let (proof, raw) = config::calldata::read_calldata_zk(calldata, config::PARAMS, air_id(air.kind), public, air.c.width, next_width(air), quotient_width(air)).map_err(VerifyError::Malformed)?;
    let log_h = air.height().trailing_zeros() as u64;
    if proof.degree_bits as u64 != log_h {
        return Err(VerifyError::WrongHeight { got: proof.degree_bits as u64, want: log_h });
    }
    p00r_stark::zk::verify_zk_raw(config::PARAMS, air_id(air.kind), air, &proof, public, raw).map_err(VerifyError::Refused)
}

/// The Rust verifier on a bincode proof (the prover's own output), with the contract's height pin
/// and one encoding per proof.
///
/// Safe for a proof from someone else since audit-fable F-PROTO-01: `p00r_stark::zk::verify_zk`
/// fixes every size of the opening proof (46 query openings, two batches each, the opened row
/// widths, `degree_bits` FRI rounds, the Merkle path lengths) from the parameters and the AIR
/// before the PCS checks it; before that fix a forged proof with no query openings passed here.
/// What the contract judges is the calldata: to decide what will happen on chain, prefer
/// [`verify_calldata`] on the exact bytes sent.
pub fn verify(air: &PoolAir, public: &Vec<Val>, bytes: &[u8]) -> Result<(), VerifyError> {
    if public.len() != air.num_public() {
        return Err(VerifyError::Malformed("public values".into()));
    }
    let log_h = air.height().trailing_zeros() as u64;
    // The proof's last field is its trace height (bincode: u64 little-endian); pin it. The
    // contract pins it too (`PoolStarkVerifier.DEGREE_BITS`).
    if bytes.len() < 8 {
        return Err(VerifyError::Malformed("short".into()));
    }
    let got = u64::from_le_bytes(bytes[bytes.len() - 8..].try_into().unwrap());
    if got != log_h {
        return Err(VerifyError::WrongHeight { got, want: log_h });
    }
    let proof: PoolProof = bincode::deserialize(bytes).map_err(|e| VerifyError::Malformed(e.to_string()))?;
    // One encoding per proof, as on chain: bincode reads a field word >= p as its residue
    // (`BabyBear`'s deserializer reduces it) and ignores bytes after the proof, so both would
    // otherwise verify here while the calldata verifier refuses them (verifier differential,
    // an internal record).
    if bincode::serialize(&proof).map_err(|e| VerifyError::Malformed(e.to_string()))? != bytes {
        return Err(VerifyError::Malformed("not the canonical encoding".into()));
    }
    p00r_stark::zk::verify_zk(config::PARAMS, air_id(air.kind), air, &proof, public).map_err(VerifyError::Refused)
}

pub fn prove_transact(depth: usize, w: &TransactWitness, publics: &TransactPublic) -> Vec<u8> {
    let air = PoolAir::new(Kind::Transact, depth);
    let trace = transact_trace(&air, w, publics);
    prove(&air, trace, &publics.to_vec())
}

/// [`verify`] for a transact statement (safe for a proof from someone else; see [`verify`]).
pub fn verify_transact(depth: usize, publics: &TransactPublic, proof: &[u8]) -> Result<(), VerifyError> {
    verify(&PoolAir::new(Kind::Transact, depth), &publics.to_vec(), proof)
}

pub fn prove_deposit(w: &DepositWitness, publics: &DepositPublic) -> Vec<u8> {
    let air = PoolAir::new(Kind::Deposit, 0);
    let trace = deposit_trace(&air, w, publics);
    prove(&air, trace, &publics.to_vec())
}

/// [`verify`] for a deposit statement (safe for a proof from someone else; see [`verify`]).
pub fn verify_deposit(publics: &DepositPublic, proof: &[u8]) -> Result<(), VerifyError> {
    verify(&PoolAir::new(Kind::Deposit, 0), &publics.to_vec(), proof)
}

/// The public values an honest transact has (what the pool contract would compute).
pub fn transact_public(w: &TransactWitness, root: Digest, out: [u128; 2], ext: Digest) -> TransactPublic {
    let mut nf = [zero_digest(); 2];
    let mut cm = [zero_digest(); 2];
    for i in 0..2 {
        let wi = &w.ins[i];
        let pk = h(&wi.sk, &zero_digest(), TAG_PK);
        let nk = h(&wi.sk, &zero_digest(), TAG_NK);
        let p = h(&pk, &wi.blinding, TAG_P);
        let cmi = crate::note::commitment(w.slot_asset[wi.slot as usize], wi.value, &p, &wi.rho);
        nf[i] = h(&nk, &cmi, TAG_NF);
    }
    for j in 0..2 {
        let wo = &w.outs[j];
        cm[j] = crate::note::commitment(w.slot_asset[wo.slot as usize], wo.value, &wo.p, &nf[j]);
    }
    let pa = core::array::from_fn(|s| if out[s] != 0 { w.slot_asset[s] } else { 0 });
    TransactPublic { root, nf, cm, pa, out, ext }
}

/// Canonical u32 of a field element (for printing and the Solidity side).
pub fn canon(x: F) -> u32 {
    x.as_canonical_u32()
}
