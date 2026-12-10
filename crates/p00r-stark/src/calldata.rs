//! The proof as the Solidity verifier reads it: `bytes calldata proof`, packed, big-endian, no
//! length fields. Every length follows from the verifier's fixed parameters, the first byte and
//! the query indices the transcript draws (format v2, PQ13 gas saving H: Merkle multi-proofs).
//!
//! ```text
//! header
//!   u8          degree_bits                  n, the trace has 2^n rows; D = n + log_blowup
//!   [32]        trace commitment             Merkle root of the trace's LDE
//!   [32]        quotient commitment          Merkle root of the quotient round's LDE
//!   ext[R]      trace at zeta, read columns  R = the columns the constraints read on the next
//!                                            row (`crate::zk::TraceSplit`); ext = 4 x u32
//!                                            (5 x u32 with the `ext5` feature),
//!                                            coefficient 0 first
//!   ext[R]      the same columns at zeta * g
//!   ext[W-R]    trace at zeta, other columns W = trace width
//!   ext[QC]     quotient round at zeta       QC = its base columns (below)
//!   [32][n]     FRI commitments              one per folding round (n rounds)
//!   ext         FRI final value              the constant the last round folds to
//!   u32         proof-of-work witness
//! per distinct query index, ascending (U <= num_queries of them):
//!   u32[W]  u32[S]    trace row (the R read columns, then the others), its salt
//!   u32[QC] u32[S]    quotient-round row, its salt
//! [32][*]     trace tree multi-proof         `crate::multiproof`, depth D
//! [32][*]     quotient tree multi-proof      the same leaves, depth D
//! per FRI round i in 0..n:
//!   ext[*]    sibling values                 one per leaf pair with one queried position only,
//!                                            ascending pair index
//!   [32][*]   round i tree multi-proof       leaves = the pair indices, depth D - 1 - i
//! ```
//!
//! The query indices are the transcript's (sampled after the grinding witness), **sorted and
//! deduplicated** by both the encoder and the verifier: a repeated index opens its row once, and
//! the prover's order is never read. In the FRI rounds the positions of round i are the distinct
//! `index >> i`; a pair whose two positions are both queried needs no sibling value (both are
//! folded from the openings) and its leaf is computed.
//!
//! Zero-knowledge shape ([`crate::zk`], the pool): QC = E x chunks + E (the masked chunks, then
//! the randomizer), S = 4 salt words, a leaf is `keccak256(row || salt)`. Plain shape (PQ9's
//! Fibonacci stand-in): QC = E x the quotient degree, S = 0, a leaf is `keccak256(row)`. E is
//! the extension degree, 4 (5 with the `ext5` feature).
//!
//! Every u32 the encoder writes is a canonical BabyBear element (< p) in big-endian, and the
//! verifier hashes a row straight from calldata. The verifiers check canonical every word they
//! read as a field element (the header's values, the FRI sibling values); the row and salt words
//! are only hashed into their leaf and reduced mod p, never checked below p (on chain and here,
//! [`read_calldata_zk`]): a prover that builds its tree over `v + p` gets a second accepted
//! encoding of the same proof (audit v0.12 R-C-L1). A third party can't change any byte: each is
//! fixed by the length, a canonical-value check or a committed root.
//!
//! The out-of-domain values are in the order the transcript observes them (Plonky3's: matrix by
//! matrix, point by point). The zero-knowledge proofs open at zeta * g only the R columns their
//! AIR reads there (PQ13 gas saving F); PQ9's plain proofs open every column there (R = W, the
//! trace in its own order), so their layout is the earlier one.

use p3_baby_bear::BabyBear;
use p3_challenger::{CanObserve, CanSampleBits, FieldChallenger, GrindingChallenger};
use p3_field::{AbstractExtensionField, AbstractField, PrimeField32, TwoAdicField};
use p3_fri::TwoAdicFriPcsProof;
use p3_symmetric::Hash;
use p3_util::reverse_bits_len;
use serde::{Deserialize, Serialize};

use crate::multiproof::{self, Digest};
use crate::{observe_header, Challenge, ChallengeMmcs, Challenger, Params, StarkProof, Val, ValMmcs, EXT_BYTES, EXT_DEGREE};

type Commit = Hash<Val, u8, 32>;

/// `p3_uni_stark::Proof` keeps its fields crate-private; bincode is not self-describing, so a
/// struct with the same fields in the same order reads the same bytes.
#[derive(Deserialize, Serialize)]
struct Mirror {
    commitments: CommitmentsMirror,
    opened_values: OpenedMirror,
    opening_proof: TwoAdicFriPcsProof<Val, Challenge, ValMmcs, ChallengeMmcs>,
    degree_bits: usize,
}

#[derive(Deserialize, Serialize)]
struct OpenedMirror {
    trace_local: Vec<Challenge>,
    trace_next: Vec<Challenge>,
    quotient_chunks: Vec<Vec<Challenge>>,
}

#[derive(Deserialize, Serialize)]
struct CommitmentsMirror {
    trace: Commit,
    quotient_chunks: Commit,
}

fn mirror(proof: &StarkProof) -> Mirror {
    let bytes = bincode::serialize(proof).expect("serialize the proof");
    bincode::deserialize(&bytes).expect("the mirror reads the proof's own bytes")
}

/// The trace's log-height a proof claims.
pub fn degree_bits(proof: &StarkProof) -> usize {
    mirror(proof).degree_bits
}

/// The trace's log-height a proof claims and its opening proof (for [`crate::pcs::check_opening_shape`]).
pub(crate) fn degree_bits_and_opening(proof: &StarkProof) -> (usize, TwoAdicFriPcsProof<Val, Challenge, ValMmcs, ChallengeMmcs>) {
    let m = mirror(proof);
    (m.degree_bits, m.opening_proof)
}

/// The claimed evaluations at zeta and zeta * g, and the quotient chunks at zeta (PQ13's privacy
/// test reads them: what a proof reveals about its trace).
pub fn opened_values(proof: &StarkProof) -> (Vec<Challenge>, Vec<Challenge>, Vec<Vec<Challenge>>) {
    let m = mirror(proof);
    (m.opened_values.trace_local, m.opened_values.trace_next, m.opened_values.quotient_chunks)
}

/// The trace and quotient commitments (Merkle roots), in transcript order.
pub fn commitments(proof: &StarkProof) -> ([u8; 32], [u8; 32]) {
    let m = mirror(proof);
    (m.commitments.trace.into(), m.commitments.quotient_chunks.into())
}

/// The proof's size as Plonky3 serializes it with bincode (for comparison with the calldata).
pub fn bincode_len(proof: &StarkProof) -> usize {
    bincode::serialize(proof).expect("serialize the proof").len()
}

// ------------------------------------------------------------------ the layout

/// The header's length: degree byte to grinding witness. `next_cols` is R, `quotient_cols` QC.
pub fn header_len(width: usize, next_cols: usize, quotient_cols: usize, degree_bits: usize) -> usize {
    1 + 32 + 32 + EXT_BYTES * (width + next_cols + quotient_cols) + 32 * degree_bits + EXT_BYTES + 4
}

/// Where FRI round i's part lies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriLayer {
    /// Offset of the first sibling value (`EXT_BYTES` each: 16, or 20 with `ext5`).
    pub siblings: usize,
    pub sibling_count: usize,
    /// Offset of the round tree's multi-proof (32 bytes a node).
    pub nodes: usize,
    pub node_count: usize,
    /// The distinct positions queried in this round (`index >> i`), ascending.
    pub positions: Vec<usize>,
}

/// The byte layout of one proof: a function of the shape and of the transcript's query indices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The query indices in transcript order (repeats included).
    pub indices: Vec<usize>,
    /// The distinct indices, ascending: the order of the rows.
    pub unique: Vec<usize>,
    /// Offset of the first row.
    pub rows: usize,
    /// Bytes of one index's trace row with salt, and of its quotient-round row with salt.
    pub round_bytes: [usize; 2],
    /// Offsets of the trace tree's and the quotient tree's multi-proofs.
    pub input_nodes: [usize; 2],
    /// Nodes in each of the two input multi-proofs (the same leaves, the same count).
    pub input_node_count: usize,
    pub fri: Vec<FriLayer>,
    /// The proof's total length.
    pub len: usize,
}

impl Layout {
    /// The layout as JSON (offsets in bytes), for fixtures and scripts: `rows`, `row_bytes`,
    /// `unique`, `trace_nodes`, `quotient_nodes`, `input_node_count`, and per FRI round
    /// `fri_siblings`, `fri_sibling_counts`, `fri_nodes`, `fri_node_counts`, then `len`.
    pub fn json(&self) -> String {
        let list = |f: &dyn Fn(&FriLayer) -> usize| self.fri.iter().map(|l| f(l).to_string()).collect::<Vec<_>>().join(",");
        format!(
            "{{\"rows\":{},\"row_bytes\":{},\"unique\":{},\"trace_nodes\":{},\"quotient_nodes\":{},\"input_node_count\":{},\"fri_siblings\":[{}],\"fri_sibling_counts\":[{}],\"fri_nodes\":[{}],\"fri_node_counts\":[{}],\"len\":{}}}",
            self.rows,
            self.row_bytes(),
            self.unique.len(),
            self.input_nodes[0],
            self.input_nodes[1],
            self.input_node_count,
            list(&|l| l.siblings),
            list(&|l| l.sibling_count),
            list(&|l| l.nodes),
            list(&|l| l.node_count),
            self.len
        )
    }

    /// Offset of round `round`'s row (0 trace, 1 quotient) of the `k`-th distinct index.
    pub fn row(&self, k: usize, round: usize) -> usize {
        self.rows + k * (self.round_bytes[0] + self.round_bytes[1]) + if round == 1 { self.round_bytes[0] } else { 0 }
    }
    /// Bytes of one distinct index's two rows.
    pub fn row_bytes(&self) -> usize {
        self.round_bytes[0] + self.round_bytes[1]
    }
}

/// Sorted, duplicates removed.
pub fn sorted_unique(v: impl IntoIterator<Item = usize>) -> Vec<usize> {
    let mut v: Vec<usize> = v.into_iter().collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// The layout for a shape and the transcript's query indices. `next_cols` is R, `salt_words` S
/// (4 or 0).
pub fn layout(params: Params, width: usize, next_cols: usize, quotient_cols: usize, salt_words: usize, degree_bits: usize, indices: &[usize]) -> Layout {
    let n = degree_bits;
    let d = n + params.log_blowup;
    let unique = sorted_unique(indices.iter().copied());
    let round_bytes = [4 * (width + salt_words), 4 * (quotient_cols + salt_words)];
    let rows = header_len(width, next_cols, quotient_cols, n);
    let mut at = rows + unique.len() * (round_bytes[0] + round_bytes[1]);
    let input_node_count = multiproof::count(&unique, d);
    let input_nodes = [at, at + 32 * input_node_count];
    at += 64 * input_node_count;
    let mut fri = Vec::with_capacity(n);
    let mut pos = unique.clone();
    for i in 0..n {
        let pairs = sorted_unique(pos.iter().map(|p| p >> 1));
        let sibling_count = 2 * pairs.len() - pos.len();
        let node_count = multiproof::count(&pairs, d - 1 - i);
        fri.push(FriLayer { siblings: at, sibling_count, nodes: at + EXT_BYTES * sibling_count, node_count, positions: pos.clone() });
        at += EXT_BYTES * sibling_count + 32 * node_count;
        pos = pairs;
    }
    Layout { indices: indices.to_vec(), unique, rows, round_bytes, input_nodes, input_node_count, fri, len: at }
}

/// The length of the format before saving H (every query's rows and full paths sent): for
/// comparisons only.
pub fn len_without_multiproofs(params: Params, width: usize, next_cols: usize, quotient_cols: usize, salt_words: usize, degree_bits: usize) -> usize {
    let (n, d, q) = (degree_bits, degree_bits + params.log_blowup, params.num_queries);
    let fri_paths: usize = (0..n).map(|i| EXT_BYTES + 32 * (d - 1 - i)).sum();
    header_len(width, next_cols, quotient_cols, n) + q * (4 * (width + salt_words) + 32 * d + 4 * (quotient_cols + salt_words) + 32 * d + fri_paths)
}

// ------------------------------------------------------------------ the transcript

/// What the verifier draws from the transcript, in order.
#[derive(Clone, Debug)]
pub struct Challenges {
    pub alpha: Challenge,
    pub zeta: Challenge,
    pub pcs_alpha: Challenge,
    pub betas: Vec<Challenge>,
    pub pow_ok: bool,
    /// The query indices in transcript order.
    pub indices: Vec<usize>,
}

/// The header as read from calldata.
#[derive(Clone)]
struct Header {
    n: usize,
    trace_commit: [u8; 32],
    quotient_commit: [u8; 32],
    /// At zeta, committed order (the read columns first).
    trace_local: Vec<Challenge>,
    /// At zeta * g, the read columns.
    trace_next: Vec<Challenge>,
    quotient: Vec<Challenge>,
    fri_commits: Vec<[u8; 32]>,
    final_poly: Challenge,
    pow_witness: Val,
}

/// Replays the transcript of `crate::zk::verify_zk` (and of `p3-uni-stark`'s verify with
/// [`crate::pcs::ObservingPcs`]: the same sequence): header, roots, alpha, zeta, the claimed values,
/// the batching challenge, the FRI rounds, the final value, the grinding check, the query indices.
fn replay(params: Params, air_id: u32, public_values: &[Val], h: &Header) -> Challenges {
    let mut ch = Challenger::new();
    observe_header(&mut ch, air_id, params, h.n, public_values);
    ch.observe(Commit::from(h.trace_commit));
    let alpha: Challenge = ch.sample_ext_element();
    ch.observe(Commit::from(h.quotient_commit));
    let zeta: Challenge = ch.sample_ext_element();
    // ObservingPcs's order: the read columns at zeta, at zeta * g, the other columns at zeta.
    let r = h.trace_next.len();
    ch.observe_ext_element_slice(&h.trace_local[..r]);
    ch.observe_ext_element_slice(&h.trace_next);
    ch.observe_ext_element_slice(&h.trace_local[r..]);
    ch.observe_ext_element_slice(&h.quotient);
    let pcs_alpha: Challenge = ch.sample_ext_element();
    let betas = h
        .fri_commits
        .iter()
        .map(|c| {
            ch.observe(Commit::from(*c));
            ch.sample_ext_element()
        })
        .collect();
    ch.observe_ext_element(h.final_poly);
    let pow_ok = ch.check_witness(params.pow_bits, h.pow_witness);
    let d = h.n + params.log_blowup;
    let indices = (0..params.num_queries).map(|_| ch.sample_bits(d)).collect();
    Challenges { alpha, zeta, pcs_alpha, betas, pow_ok, indices }
}

fn read_header(r: &mut Reader, n: usize, width: usize, next_cols: usize, quotient_cols: usize) -> Result<Header, String> {
    if next_cols > width {
        return Err("InvalidProofShape: next columns".into());
    }
    let trace_commit = r.bytes::<32>()?;
    let quotient_commit = r.bytes::<32>()?;
    let mut trace_local = r.exts(next_cols)?;
    let trace_next = r.exts(next_cols)?;
    trace_local.extend(r.exts(width - next_cols)?);
    Ok(Header {
        n,
        trace_commit,
        quotient_commit,
        trace_local,
        trace_next,
        quotient: r.exts(quotient_cols)?,
        fri_commits: (0..n).map(|_| r.bytes::<32>()).collect::<Result<_, _>>()?,
        final_poly: r.ext()?,
        pow_witness: r.val()?,
    })
}

fn check_degree(bytes: &[u8], params: Params) -> Result<usize, String> {
    let n = *bytes.first().ok_or("InvalidProofShape: empty")? as usize;
    if n == 0 || n + params.log_blowup > crate::MAX_LOG_LDE {
        return Err("InvalidProofShape: degree".into());
    }
    Ok(n)
}

/// The transcript's challenges for a calldata proof (its header only is read; every word in it
/// must be canonical). `next_cols` is R, `quotient_cols` QC.
pub fn challenges_of(bytes: &[u8], params: Params, air_id: u32, public_values: &[Val], width: usize, next_cols: usize, quotient_cols: usize) -> Result<Challenges, String> {
    let n = check_degree(bytes, params)?;
    if next_cols > width || bytes.len() < header_len(width, next_cols, quotient_cols, n) {
        return Err("InvalidProofShape: short".into());
    }
    let h = read_header(&mut Reader { b: bytes, at: 1 }, n, width, next_cols, quotient_cols)?;
    Ok(replay(params, air_id, public_values, &h))
}

/// The layout of a calldata proof of the zero-knowledge shape (its header read, the transcript
/// replayed). `next_cols` is R, `quotient_width` the quotient round's base columns.
pub fn layout_of_zk(bytes: &[u8], params: Params, air_id: u32, public_values: &[Val], width: usize, next_cols: usize, quotient_width: usize) -> Result<Layout, String> {
    let c = challenges_of(bytes, params, air_id, public_values, width, next_cols, quotient_width)?;
    Ok(layout(params, width, next_cols, quotient_width, crate::salted::SALT_ELEMS, bytes[0] as usize, &c.indices))
}

// ------------------------------------------------------------------ writing

fn put_u32(out: &mut Vec<u8>, x: Val) {
    out.extend_from_slice(&x.as_canonical_u32().to_be_bytes());
}

fn put_ext(out: &mut Vec<u8>, x: &Challenge) {
    for c in x.as_base_slice() {
        put_u32(out, *c);
    }
}

fn put_header(out: &mut Vec<u8>, h: &Header) {
    out.push(h.n as u8);
    out.extend_from_slice(&h.trace_commit);
    out.extend_from_slice(&h.quotient_commit);
    let r = h.trace_next.len();
    for v in h.trace_local[..r].iter().chain(&h.trace_next).chain(&h.trace_local[r..]).chain(&h.quotient) {
        put_ext(out, v);
    }
    for c in &h.fri_commits {
        out.extend_from_slice(c);
    }
    put_ext(out, &h.final_poly);
    put_u32(out, h.pow_witness);
}

/// One query's openings as the encoder takes them: per input round its row (salt included) and
/// its full path; per FRI round the sibling value and the path.
#[derive(Clone)]
struct QueryRef<'a> {
    rounds: [(Vec<Val>, &'a [Digest]); 2],
    fri: Vec<(Challenge, &'a [Digest])>,
}

/// The queries' part of the format from per-query openings (Plonky3's shape) and the transcript's
/// indices. Queries that share an index, a round position or a pair must carry the same data
/// there (an honest proof's do; an error otherwise).
fn put_queries(out: &mut Vec<u8>, n: usize, d: usize, indices: &[usize], qs: &[QueryRef]) -> Result<(), String> {
    if qs.len() != indices.len() || qs.iter().any(|q| q.fri.len() != n || q.rounds.iter().any(|r| r.1.len() != d) || q.fri.iter().enumerate().any(|(i, s)| s.1.len() != d - 1 - i)) {
        return Err("shape".into());
    }
    let unique = sorted_unique(indices.iter().copied());
    let first = |f: &dyn Fn(usize) -> bool| indices.iter().position(|&x| f(x)).expect("a query");
    for (a, &ia) in indices.iter().enumerate() {
        for (b, &ib) in indices.iter().enumerate().skip(a + 1) {
            if ia == ib && (qs[a].rounds[0] != qs[b].rounds[0] || qs[a].rounds[1] != qs[b].rounds[1]) {
                return Err("two openings of one index differ".into());
            }
            for i in 0..n {
                if ia >> i == ib >> i && qs[a].fri[i] != qs[b].fri[i] {
                    return Err("two openings of one FRI position differ".into());
                }
                if ia >> (i + 1) == ib >> (i + 1) && qs[a].fri[i].1 != qs[b].fri[i].1 {
                    return Err("two paths of one FRI pair differ".into());
                }
            }
        }
    }
    for &u in &unique {
        let q = &qs[first(&|x| x == u)];
        for round in &q.rounds {
            for v in &round.0 {
                put_u32(out, *v);
            }
        }
    }
    for round in 0..2 {
        for node in multiproof::encode(&unique, d, |k| qs[first(&|x| x == unique[k])].rounds[round].1) {
            out.extend_from_slice(&node);
        }
    }
    let mut pos = unique;
    for i in 0..n {
        let pairs = sorted_unique(pos.iter().map(|p| p >> 1));
        for &pp in &pairs {
            let (e, o) = (pos.binary_search(&(2 * pp)).is_ok(), pos.binary_search(&(2 * pp + 1)).is_ok());
            if e != o {
                let p = if e { 2 * pp } else { 2 * pp + 1 };
                put_ext(out, &qs[first(&|x| x >> i == p)].fri[i].0);
            }
        }
        for node in multiproof::encode(&pairs, d - 1 - i, |k| qs[first(&|x| x >> (i + 1) == pairs[k])].fri[i].1) {
            out.extend_from_slice(&node);
        }
        pos = pairs;
    }
    Ok(())
}

/// Serialize a plain (PQ9) proof to the verifier's calldata. `air_id` and `public_values` are the
/// statement's: the encoder replays the transcript for the query indices. Panics if the proof's
/// shape is not the uni-stark shape this format describes (two input rounds, one trace matrix).
pub fn to_calldata(proof: &StarkProof, params: Params, air_id: u32, width: usize, public_values: &[Val]) -> Vec<u8> {
    let m = mirror(proof);
    let n = m.degree_bits;
    let d = n + params.log_blowup;
    let qd = m.opened_values.quotient_chunks.len();
    assert_eq!(m.opened_values.trace_local.len(), width, "trace width");
    assert!(n <= u8::MAX as usize);
    assert!(m.opened_values.quotient_chunks.iter().all(|c| c.len() == EXT_DEGREE));
    let fri = &m.opening_proof.fri_proof;
    assert_eq!(fri.commit_phase_commits.len(), n, "one FRI round per trace bit");
    let h = Header {
        n,
        trace_commit: m.commitments.trace.into(),
        quotient_commit: m.commitments.quotient_chunks.into(),
        trace_local: m.opened_values.trace_local.clone(),
        trace_next: m.opened_values.trace_next.clone(),
        quotient: m.opened_values.quotient_chunks.concat(),
        fri_commits: fri.commit_phase_commits.iter().map(|c| (*c).into()).collect(),
        final_poly: fri.final_poly,
        pow_witness: fri.pow_witness,
    };
    let ch = replay(params, air_id, public_values, &h);
    assert_eq!(fri.query_proofs.len(), params.num_queries);
    assert_eq!(m.opening_proof.query_openings.len(), params.num_queries);
    let qs: Vec<QueryRef> = m
        .opening_proof
        .query_openings
        .iter()
        .zip(&fri.query_proofs)
        .map(|(o, qp)| {
            assert_eq!(o.len(), 2, "two input rounds: trace, quotient");
            assert_eq!(o[0].opened_values.len(), 1);
            assert_eq!(o[0].opened_values[0].len(), width);
            // Quotient round: qd matrices of EXT_DEGREE columns, all the same height: one leaf.
            assert_eq!(o[1].opened_values.len(), qd);
            QueryRef {
                rounds: [(o[0].opened_values[0].clone(), &o[0].opening_proof[..]), (o[1].opened_values.concat(), &o[1].opening_proof[..])],
                fri: qp.commit_phase_openings.iter().map(|s| (s.sibling_value, &s.opening_proof[..])).collect(),
            }
        })
        .collect();
    let mut out = Vec::new();
    put_header(&mut out, &h);
    put_queries(&mut out, n, d, &ch.indices, &qs).expect("an honest proof's openings");
    assert_eq!(out.len(), layout(params, width, width, EXT_DEGREE * qd, 0, n, &ch.indices).len);
    out
}

/// Public values as canonical u32s (the verifier's `uint32[]`).
pub fn public_u32(public_values: &[BabyBear]) -> Vec<u32> {
    public_values.iter().map(|v| v.as_canonical_u32()).collect()
}

// ------------------------------------------------------------------ zero-knowledge proofs

fn zk_header(proof: &crate::zk::ZkProof) -> Header {
    let fri = &proof.opening_proof.fri_proof;
    Header {
        n: proof.degree_bits,
        trace_commit: proof.trace_commit.into(),
        quotient_commit: proof.quotient_commit.into(),
        trace_local: proof.trace_local.clone(),
        trace_next: proof.trace_next.clone(),
        quotient: proof.quotient.clone(),
        fri_commits: fri.commit_phase_commits.iter().map(|c| (*c).into()).collect(),
        final_poly: fri.final_poly,
        pow_witness: fri.pow_witness,
    }
}

/// [`to_calldata_zk`] without panics: an error for a proof whose shape is not this format's or
/// whose openings of a shared index, position or pair differ.
///
/// The trace round's openings are one or two matrices (the read columns, then the others, as
/// [`crate::zk::TraceSplit::parts`]); R is the proof's count of values at zeta * g.
pub fn try_to_calldata_zk(proof: &crate::zk::ZkProof, params: Params, air_id: u32, width: usize, public_values: &[Val]) -> Result<Vec<u8>, String> {
    let n = proof.degree_bits;
    let nr = proof.trace_next.len();
    if proof.trace_local.len() != width || nr > width || n == 0 || n > u8::MAX as usize || n + params.log_blowup > crate::MAX_LOG_LDE {
        return Err("shape".into());
    }
    let d = n + params.log_blowup;
    let qw = proof.quotient.len();
    let fri = &proof.opening_proof.fri_proof;
    if fri.commit_phase_commits.len() != n || fri.query_proofs.len() != params.num_queries || proof.opening_proof.query_openings.len() != params.num_queries {
        return Err("shape".into());
    }
    let h = zk_header(proof);
    let ch = replay(params, air_id, public_values, &h);
    let qs = zk_query_refs(proof, params, width)?;
    let mut out = Vec::new();
    put_header(&mut out, &h);
    put_queries(&mut out, n, d, &ch.indices, &qs)?;
    debug_assert_eq!(out.len(), layout(params, width, nr, qw, crate::salted::SALT_ELEMS, n, &ch.indices).len);
    Ok(out)
}

/// A zero-knowledge proof's openings in the encoder's shape, in transcript order (one per query).
fn zk_query_refs(proof: &crate::zk::ZkProof, params: Params, width: usize) -> Result<Vec<QueryRef<'_>>, String> {
    let nr = proof.trace_next.len();
    let qw = proof.quotient.len();
    let fri = &proof.opening_proof.fri_proof;
    let mut qs = Vec::with_capacity(params.num_queries);
    for (o, qp) in proof.opening_proof.query_openings.iter().zip(&fri.query_proofs) {
        if o.len() != 2 {
            return Err("two input rounds: trace, quotient".into());
        }
        let parts: Vec<usize> = [nr, width - nr].into_iter().filter(|&w| w > 0).collect();
        let mut rounds = vec![];
        for (round, widths) in [(0usize, parts), (1, vec![qw])] {
            let b = &o[round];
            let (salt, path) = &b.opening_proof;
            if b.opened_values.len() != widths.len() || b.opened_values.iter().zip(&widths).any(|(v, w)| v.len() != *w) || salt.len() != crate::salted::SALT_ELEMS {
                return Err("shape".into());
            }
            rounds.push(([b.opened_values.concat().as_slice(), salt.as_slice()].concat(), &path[..]));
        }
        let r1 = rounds.pop().expect("round 1");
        let r0 = rounds.pop().expect("round 0");
        qs.push(QueryRef { rounds: [r0, r1], fri: qp.commit_phase_openings.iter().map(|s| (s.sibling_value, &s.opening_proof[..])).collect() });
    }
    Ok(qs)
}

// ------------------------------------------------------------------ two transactions

/// A zero-knowledge calldata proof cut in two for `StarkVerifier5.verifyPart1` and `verifyPart2`
/// (the P2 two-transaction submission, an internal record §7, option c): the same
/// proof, its distinct query indices (ascending) split at the median, `lower = unique / 2` of
/// them in part 1.
///
/// ```text
/// part 1   the header (as in one transaction), then the queries' part of the format for the
///          lower indices: their row pairs, the two input multi-proofs over them, and per FRI
///          round the sibling values and the multi-proof over their pairs
/// part 2   the same for the upper indices (no header)
/// ```
///
/// Each part is the one-transaction format's query section for its own index set, so a node or a
/// FRI sibling value the other half's openings compute in one transaction is sent here (the two
/// parts' paths meet near the roots). Row and salt words are copied as the calldata carries them
/// (a prover-built `v + p` word stays as sent, audit v0.12 R-C-L1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitCalldata {
    pub part1: Vec<u8>,
    pub part2: Vec<u8>,
    /// Distinct query indices in part 1, and in all.
    pub lower: usize,
    pub unique: usize,
}

/// Cuts a zero-knowledge calldata proof (the one-transaction format, [`to_calldata_zk`]) into the
/// two parts of [`SplitCalldata`]. Reads it with [`read_calldata_zk`] (so it refuses what that
/// refuses: a wrong length, a non-canonical field word, a non-canonical encoding) but does not
/// verify it: the parts of an invalid proof are refused by the split verifier as the proof is by
/// the one-transaction verifier. Refuses a proof with fewer than two distinct query indices (an
/// honest prover draws 46 of 4,096; the client proves again).
pub fn split_calldata_zk(bytes: &[u8], params: Params, air_id: u32, public_values: &[Val], width: usize, next_cols: usize, quotient_width: usize) -> Result<SplitCalldata, String> {
    split_calldata_zk_at(bytes, params, air_id, public_values, width, next_cols, quotient_width, usize::MAX)
}

/// [`split_calldata_zk`] with `lower` distinct indices in part 1 instead of the median
/// (`usize::MAX`: the median). TEST ONLY for any other value: the verifier takes the median and
/// nothing else (the mutation corpus's "cut elsewhere" class).
#[allow(clippy::too_many_arguments)]
pub fn split_calldata_zk_at(bytes: &[u8], params: Params, air_id: u32, public_values: &[Val], width: usize, next_cols: usize, quotient_width: usize, lower: usize) -> Result<SplitCalldata, String> {
    let (proof, _raw) = read_calldata_zk(bytes, params, air_id, public_values, width, next_cols, quotient_width)?;
    let n = proof.degree_bits;
    let d = n + params.log_blowup;
    let h = zk_header(&proof);
    let ch = replay(params, air_id, public_values, &h);
    let lay = layout(params, width, next_cols, quotient_width, crate::salted::SALT_ELEMS, n, &ch.indices);
    let u = lay.unique.len();
    if u < 2 {
        return Err("InvalidProofShape: fewer than two distinct query indices".into());
    }
    let lower = if lower == usize::MAX { u / 2 } else { lower };
    if lower == 0 || lower >= u {
        return Err("a cut with an empty part".into());
    }
    // The first index of the upper half: a query belongs to part 1 iff its index is below it.
    let cut = lay.unique[lower];
    let qs = zk_query_refs(&proof, params, width)?;
    let rb = lay.row_bytes();
    let mut parts = [Vec::new(), Vec::new()];
    put_header(&mut parts[0], &h);
    for (half, part) in parts.iter_mut().enumerate() {
        let sel: Vec<usize> = (0..ch.indices.len()).filter(|&q| (ch.indices[q] < cut) == (half == 0)).collect();
        let idx: Vec<usize> = sel.iter().map(|&q| ch.indices[q]).collect();
        let sub: Vec<QueryRef> = sel.iter().map(|&q| qs[q].clone()).collect();
        let start = part.len();
        put_queries(part, n, d, &idx, &sub)?;
        // The row pairs as sent (`put_queries` writes the reduced values).
        let (first, count) = if half == 0 { (0, lower) } else { (lower, u - lower) };
        for k in 0..count {
            let src = lay.row(first + k, 0);
            part[start + k * rb..start + (k + 1) * rb].copy_from_slice(&bytes[src..src + rb]);
        }
    }
    let [part1, part2] = parts;
    Ok(SplitCalldata { part1, part2, lower, unique: u })
}

/// The lengths of the two parts [`split_calldata_zk`] writes for these transcript indices (a
/// function of the index set, as the one-transaction length is).
pub fn split_lengths(params: Params, width: usize, next_cols: usize, quotient_width: usize, salt_words: usize, degree_bits: usize, indices: &[usize]) -> (usize, usize) {
    let unique = sorted_unique(indices.iter().copied());
    let cut = unique[unique.len() / 2];
    let lo: Vec<usize> = indices.iter().copied().filter(|&i| i < cut).collect();
    let hi: Vec<usize> = indices.iter().copied().filter(|&i| i >= cut).collect();
    let head = header_len(width, next_cols, quotient_width, degree_bits);
    let a = layout(params, width, next_cols, quotient_width, salt_words, degree_bits, &lo).len;
    let b = layout(params, width, next_cols, quotient_width, salt_words, degree_bits, &hi).len - head;
    (a, b)
}

/// Serialize a [`crate::zk::ZkProof`] to the zero-knowledge verifier's calldata. `air_id` and
/// `public_values` are the statement's (the encoder replays the transcript for the query
/// indices). Panics on a proof [`try_to_calldata_zk`] refuses.
pub fn to_calldata_zk(proof: &crate::zk::ZkProof, params: Params, air_id: u32, width: usize, public_values: &[Val]) -> Vec<u8> {
    try_to_calldata_zk(proof, params, air_id, width, public_values).expect("a zero-knowledge proof of this format's shape")
}

// ------------------------------------------------------------------ reading

/// A strict reader over calldata: every u32 read as a field element ([`Reader::val`]) must be
/// canonical, as the Solidity verifier requires of the header's values and the FRI sibling values.
/// The row and salt words, which the Solidity verifier only hashes into their leaf and reduces mod
/// p, are read as any u32 ([`Reader::raw`]), as there (audit v0.12 R-C-L1: their bytes are bound
/// by the Merkle root against a third party, not against the prover who built the tree, who may
/// commit `v + p` for `v`).
struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn bytes<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let s = self.b.get(self.at..self.at + N).ok_or("InvalidProofShape: short")?;
        self.at += N;
        Ok(s.try_into().expect("N bytes"))
    }
    fn val(&mut self) -> Result<Val, String> {
        let x = u32::from_be_bytes(self.bytes::<4>()?);
        if x >= <Val as PrimeField32>::ORDER_U32 {
            return Err(format!("NonCanonical: u32 {x:#x} at byte {}", self.at - 4));
        }
        Ok(Val::from_canonical_u32(x))
    }
    fn vals(&mut self, n: usize) -> Result<Vec<Val>, String> {
        (0..n).map(|_| self.val()).collect()
    }
    /// A hashed-only word (a row or salt word): any u32, as sent.
    fn raw(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(self.bytes::<4>()?))
    }
    fn raws(&mut self, n: usize) -> Result<Vec<u32>, String> {
        (0..n).map(|_| self.raw()).collect()
    }
    fn ext(&mut self) -> Result<Challenge, String> {
        let v = self.vals(EXT_DEGREE)?;
        Ok(Challenge::from_base_slice(&v))
    }
    fn exts(&mut self, n: usize) -> Result<Vec<Challenge>, String> {
        (0..n).map(|_| self.ext()).collect()
    }
}

/// `keccak256` of an FRI leaf: the pair's 2 x `EXT_DEGREE` base coefficients, big-endian
/// (`ChallengeMmcs` over [`crate::hash::KeccakRowHash`]; the Solidity verifier hashes the two
/// packed 16-byte elements; 20-byte with `ext5`).
fn fri_leaf(e0: &Challenge, e1: &Challenge) -> Digest {
    let mut b = Vec::with_capacity(2 * EXT_BYTES);
    put_ext(&mut b, e0);
    put_ext(&mut b, e1);
    crate::hash::keccak256(&b)
}

/// The reduced opening at a query (`p3-fri` 0.4.3's `TwoAdicFriPcs::verify`, one height): the sum
/// over matrices, points and columns of alpha^k (p(x) - p(z)) / (x - z): the trace's read columns
/// at zeta and zeta g, its other columns at zeta, then the quotient round at zeta.
#[allow(clippy::type_complexity)]
fn reduced_opening(alpha: Challenge, x: Val, mats: &[(&[Val], Vec<(Challenge, &[Challenge])>)]) -> Challenge {
    let mut ro = Challenge::zero();
    let mut ap = Challenge::one();
    for (row, pts) in mats {
        for (z, ys) in pts {
            for (&px, &pz) in row.iter().zip(ys.iter()) {
                ro += ap * ((-pz + px) / (-*z + x));
                ap *= alpha;
            }
        }
    }
    ro
}

/// The inverse of [`to_calldata_zk`]: rebuilds the [`crate::zk::ZkProof`] the calldata encodes, so
/// the Rust verifier ([`crate::zk::verify_zk`]) can judge the exact bytes the Solidity verifier
/// gets. `air_id` and `public_values` are the statement the proof is judged against (the
/// transcript fixes the query indices, so the layout). Refuses a length other than the layout's,
/// any u32 that is not a canonical field element, and any calldata that [`to_calldata_zk`] would
/// not write byte for byte from the proof it reads. `next_cols` is R (the columns the AIR reads at
/// zeta * g, `crate::zk::TraceSplit`), `quotient_width` the quotient round's base columns
/// (chunks x E + E, E the extension degree).
///
/// The multi-proofs are expanded into Plonky3's per-query paths: a node the opened leaves compute
/// (and a FRI sibling value another query's folding computes) is computed here, from the same
/// leaves and the same folding the verifier runs, so every per-query path reaches the root that the
/// multi-proof reaches, and Plonky3's verifier then checks each one.
pub fn from_calldata_zk(bytes: &[u8], params: Params, air_id: u32, public_values: &[Val], width: usize, next_cols: usize, quotient_width: usize) -> Result<crate::zk::ZkProof, String> {
    let (proof, raw) = read_calldata_zk(bytes, params, air_id, public_values, width, next_cols, quotient_width)?;
    if let Some(((_, idx), _)) = raw.iter().next() {
        // A `ZkProof` can't carry a word committed as v + p; `read_calldata_zk` and
        // `crate::zk::verify_zk_raw` judge such calldata as the contract does.
        return Err(format!("NonCanonical: a row or salt word at or above p (query index {idx}): read_calldata_zk takes it"));
    }
    Ok(proof)
}

/// The words of the row-pair section as the calldata carries them, each reduced mod p: what the
/// encoder would have written for the same values.
fn canonical_rows(bytes: &[u8], lay: &Layout) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let end = lay.rows + lay.unique.len() * (lay.round_bytes[0] + lay.round_bytes[1]);
    for at in (lay.rows..end).step_by(4) {
        let w = u32::from_be_bytes(bytes[at..at + 4].try_into().expect("4 bytes"));
        out[at..at + 4].copy_from_slice(&(w % <Val as PrimeField32>::ORDER_U32).to_be_bytes());
    }
    out
}

/// TEST ONLY (audit v0.12 R-C-L1, the differential's prover-built class): rewrites a calldata's
/// row and salt words as a [`crate::salted::SaltedMmcs::prover_twin`] with `rule` committed them
/// (`v + p` where the rule says): the trace leaf of distinct index `idx` is tree 0, its quotient-
/// round leaf tree 1, words counted in the leaf (row, then salt).
pub fn twin_words(bytes: &mut [u8], lay: &Layout, rule: crate::salted::TwinRule) {
    let pair = lay.round_bytes[0] + lay.round_bytes[1];
    for (k, &idx) in lay.unique.iter().enumerate() {
        for tree in 0..2usize {
            let off = lay.rows + k * pair + if tree == 1 { lay.round_bytes[0] } else { 0 };
            for w in 0..lay.round_bytes[tree] / 4 {
                if rule(tree as u64, idx as u64, w) {
                    let at = off + 4 * w;
                    let x = u32::from_be_bytes(bytes[at..at + 4].try_into().expect("4 bytes"));
                    assert!(x < <Val as PrimeField32>::ORDER_U32, "a canonical word to twin");
                    bytes[at..at + 4].copy_from_slice(&(x + <Val as PrimeField32>::ORDER_U32).to_be_bytes());
                }
            }
        }
    }
}

/// [`from_calldata_zk`] as the Solidity verifier reads (audit v0.12 R-C-L1): the row and salt
/// words may be any u32. Returns the proof (the opened values reduced mod p) and, for every opened
/// leaf with a word at or above p, the words as sent ([`crate::salted::RawLeaves`]), which
/// [`crate::zk::verify_zk_raw`] hashes as sent. Everything else is as strict as before: the
/// header's and the FRI sibling values canonical, the layout's exact length, and the canonical
/// re-encoding required up to the reduction of those words.
pub fn read_calldata_zk(bytes: &[u8], params: Params, air_id: u32, public_values: &[Val], width: usize, next_cols: usize, quotient_width: usize) -> Result<(crate::zk::ZkProof, crate::salted::RawLeaves), String> {
    use p3_fri::{BatchOpening, CommitPhaseProofStep, FriProof, QueryProof};
    let n = check_degree(bytes, params)?;
    let qw = quotient_width;
    let nr = next_cols;
    let s = crate::salted::SALT_ELEMS;
    if nr > width || bytes.len() < header_len(width, nr, qw, n) {
        return Err("InvalidProofShape: short".into());
    }
    let mut r = Reader { b: bytes, at: 1 };
    let h = read_header(&mut r, n, width, nr, qw)?;
    let ch = replay(params, air_id, public_values, &h);
    let lay = layout(params, width, nr, qw, s, n, &ch.indices);
    if bytes.len() != lay.len {
        return Err("InvalidProofShape: length".into());
    }
    let d = n + params.log_blowup;
    let u = lay.unique.len();
    debug_assert_eq!(r.at, lay.rows);
    // Rows (hashed-only words: any u32, reduced for the arithmetic), then the two input
    // multi-proofs over the leaves as sent.
    let ord = <Val as PrimeField32>::ORDER_U32;
    let mut rows: [Vec<(Vec<Val>, Vec<Val>)>; 2] = [Vec::with_capacity(u), Vec::with_capacity(u)];
    let mut sent: [Vec<Vec<u32>>; 2] = [Vec::with_capacity(u), Vec::with_capacity(u)];
    for _ in 0..u {
        for (round, w) in [(0usize, width), (1, qw)] {
            let words = r.raws(w + s)?;
            let red: Vec<Val> = words.iter().map(|x| Val::from_canonical_u32(x % ord)).collect();
            rows[round].push((red[..w].to_vec(), red[w..].to_vec()));
            sent[round].push(words);
        }
    }
    let mut input_paths = vec![];
    for round in sent.iter() {
        let leaves: Vec<Digest> = round.iter().map(|words| crate::salted::raw_leaf(words)).collect();
        let (_, paths) = multiproof::decode(&lay.unique, &leaves, d, || r.bytes::<32>())?;
        input_paths.push(paths);
    }
    let mut raw = crate::salted::RawLeaves::new();
    for (round, commit) in [(0usize, h.trace_commit), (1, h.quotient_commit)] {
        for (k, words) in sent[round].iter().enumerate() {
            if words.iter().any(|&x| x >= ord) {
                raw.insert((commit, lay.unique[k]), words.clone());
            }
        }
    }
    // The reduced openings, then the folding round by round.
    let zeta_next = h.zeta_next(&ch);
    let mut vals: Vec<Challenge> = lay
        .unique
        .iter()
        .enumerate()
        .map(|(k, &idx)| {
            let x = Val::generator() * Val::two_adic_generator(d).exp_u64(reverse_bits_len(idx, d) as u64);
            let t = &rows[0][k].0;
            let mut mats: Vec<(&[Val], Vec<(Challenge, &[Challenge])>)> = vec![];
            if nr > 0 {
                mats.push((&t[..nr], vec![(ch.zeta, &h.trace_local[..nr]), (zeta_next, &h.trace_next[..])]));
            }
            if nr < width {
                mats.push((&t[nr..], vec![(ch.zeta, &h.trace_local[nr..])]));
            }
            mats.push((&rows[1][k].0, vec![(ch.zeta, &h.quotient[..])]));
            reduced_opening(ch.pcs_alpha, x, &mats)
        })
        .collect();
    let mut pos = lay.unique.clone();
    // Per round: position -> (its sibling value, its pair's path).
    let mut steps: Vec<std::collections::BTreeMap<usize, (Challenge, Vec<Digest>)>> = Vec::with_capacity(n);
    for (i, beta) in ch.betas.iter().enumerate() {
        let log_h = d - i;
        let pairs = sorted_unique(pos.iter().map(|p| p >> 1));
        let mut evals = Vec::with_capacity(pairs.len());
        let mut k = 0;
        for &pp in &pairs {
            let (e0, e1) = if pos[k] == 2 * pp && k + 1 < pos.len() && pos[k + 1] == 2 * pp + 1 {
                k += 2;
                (vals[k - 2], vals[k - 1])
            } else {
                let sib = r.ext()?;
                k += 1;
                if pos[k - 1] & 1 == 0 {
                    (vals[k - 1], sib)
                } else {
                    (sib, vals[k - 1])
                }
            };
            evals.push((e0, e1));
        }
        let leaves: Vec<Digest> = evals.iter().map(|(e0, e1)| fri_leaf(e0, e1)).collect();
        let (_, paths) = multiproof::decode(&pairs, &leaves, d - 1 - i, || r.bytes::<32>())?;
        let mut map = std::collections::BTreeMap::new();
        let mut next = Vec::with_capacity(pairs.len());
        for (j, &pp) in pairs.iter().enumerate() {
            let (e0, e1) = evals[j];
            map.insert(2 * pp, (e1, paths[j].clone()));
            map.insert(2 * pp + 1, (e0, paths[j].clone()));
            // xs = [x, -x] with x the even position's point (`verify_query`: the query's point and
            // its sibling's, times the generator of order 2).
            let x = Val::two_adic_generator(log_h).exp_u64(reverse_bits_len(2 * pp, log_h) as u64);
            let xs = [x, -x];
            next.push(e0 + (*beta - xs[0]) * (e1 - e0) / Challenge::from_base(xs[1] - xs[0]));
        }
        steps.push(map);
        vals = next;
        pos = pairs;
    }
    if r.at != bytes.len() {
        return Err("InvalidProofShape: length".into());
    }
    // Plonky3's per-query shape, in transcript order.
    let rank = |idx: usize| lay.unique.binary_search(&idx).expect("a sampled index");
    let mut query_openings = Vec::with_capacity(params.num_queries);
    let mut query_proofs = Vec::with_capacity(params.num_queries);
    for &idx in &ch.indices {
        let k = rank(idx);
        let t = &rows[0][k].0;
        let trace_parts: Vec<Vec<Val>> = [&t[..nr], &t[nr..]].into_iter().filter(|p| !p.is_empty()).map(|p| p.to_vec()).collect();
        query_openings.push(vec![
            BatchOpening { opened_values: trace_parts, opening_proof: (rows[0][k].1.clone(), input_paths[0][k].clone()) },
            BatchOpening { opened_values: vec![rows[1][k].0.clone()], opening_proof: (rows[1][k].1.clone(), input_paths[1][k].clone()) },
        ]);
        let commit_phase_openings = (0..n)
            .map(|i| {
                let (sibling_value, path) = steps[i][&(idx >> i)].clone();
                CommitPhaseProofStep { sibling_value, opening_proof: path }
            })
            .collect();
        query_proofs.push(QueryProof { commit_phase_openings });
    }
    let proof = crate::zk::ZkProof {
        trace_commit: h.trace_commit.into(),
        quotient_commit: h.quotient_commit.into(),
        trace_local: h.trace_local.clone(),
        trace_next: h.trace_next.clone(),
        quotient: h.quotient.clone(),
        opening_proof: TwoAdicFriPcsProof {
            fri_proof: FriProof { commit_phase_commits: h.fri_commits.iter().map(|c| Commit::from(*c)).collect(), query_proofs, final_poly: h.final_poly, pow_witness: h.pow_witness },
            query_openings,
        },
        degree_bits: n,
    };
    // What is read must be what the encoder writes, up to the reduction of the hashed-only words
    // (their sent form is bound by the roots, which the verifier checks with `raw`).
    let canon = if raw.is_empty() { bytes.to_vec() } else { canonical_rows(bytes, &lay) };
    if try_to_calldata_zk(&proof, params, air_id, width, public_values)? != canon {
        return Err("InvalidProofShape: not the canonical encoding".into());
    }
    Ok((proof, raw))
}

impl Header {
    fn zeta_next(&self, ch: &Challenges) -> Challenge {
        ch.zeta * Val::two_adic_generator(self.n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// audit-fable F-PROTO-01 on the plain (PQ9, not zero-knowledge) verifier: `crate::verify`
    /// fixes the opening proof's sizes before `p3_uni_stark::verify`, which zips them short.
    #[test]
    fn a_plain_proof_of_the_wrong_opening_shape_is_refused() {
        use crate::air::{fib_trace, FibLanesAir, FIB_AIR_ID};
        let p = Params { log_blowup: 2, num_queries: 8, pow_bits: 4 };
        let air = FibLanesAir { lanes: 2 };
        let (trace, pis) = fib_trace(2, 6, 0, 1);
        let proof = crate::prove(p, FIB_AIR_ID, &air, trace, &pis);
        crate::verify(p, FIB_AIR_ID, &air, &proof, &pis).expect("an honest proof verifies");
        type Mutation = (&'static str, fn(&mut Mirror));
        let cases: [Mutation; 7] = [
            ("no query openings", |m| m.opening_proof.query_openings.clear()),
            ("one query opening fewer", |m| { m.opening_proof.query_openings.pop(); }),
            ("a query without its quotient batch", |m| { m.opening_proof.query_openings[1].pop(); }),
            ("a narrower trace row", |m| { m.opening_proof.query_openings[2][0].opened_values[0].pop(); }),
            ("a shorter input path", |m| { m.opening_proof.query_openings[0][1].opening_proof.pop(); }),
            ("one FRI round fewer", |m| {
                m.opening_proof.fri_proof.commit_phase_commits.pop();
                m.opening_proof.fri_proof.query_proofs.iter_mut().for_each(|q| { q.commit_phase_openings.pop(); });
            }),
            ("a shorter FRI path", |m| { m.opening_proof.fri_proof.query_proofs[3].commit_phase_openings[2].opening_proof.pop(); }),
        ];
        for (name, mutate) in cases {
            let mut m = mirror(&proof);
            mutate(&mut m);
            let bad: StarkProof = bincode::deserialize(&bincode::serialize(&m).unwrap()).unwrap();
            let e = crate::verify(p, FIB_AIR_ID, &air, &bad, &pis).expect_err(name);
            assert!(e.starts_with("InvalidProofShape"), "{name}: {e}");
        }
    }

    #[test]
    fn the_layout_counts_what_the_old_format_sent_minus_the_shared_nodes() {
        // Indices 0 and 127 of 2^7 leaves: the two paths meet only at the root, so each of the
        // 2 input trees and the 3 FRI trees saves its top level's 2 siblings; no FRI pair is shared.
        let p = Params { log_blowup: 4, num_queries: 2, pow_bits: 0 };
        let lay = layout(p, 3, 2, 8, 4, 3, &[0, 127]);
        assert_eq!(lay.len, len_without_multiproofs(p, 3, 2, 8, 4, 3) - 2 * 2 * 32 - 3 * 2 * 32);
        // Two equal indices: one row, one path.
        let lay2 = layout(p, 3, 2, 8, 4, 3, &[5, 5]);
        let one = layout(Params { num_queries: 1, ..p }, 3, 2, 8, 4, 3, &[5]);
        assert_eq!(lay2.len, one.len);
    }
}
