// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {BabyBear4 as F} from "./BabyBear4.sol";

/// @title StarkVerifier
/// @notice A hash-based STARK verifier (PQ9, local testing, unaudited): Plonky3 uni-STARK proofs
/// over BabyBear with Keccak-256 Merkle trees and transcript, FRI with arity 2, made by
/// `crates/p00r-stark`. Hashes and field arithmetic only: no pairing, no elliptic curve.
///
/// What it checks follows `p3-uni-stark` 0.4.3 (`verify`), `p3-fri` 0.4.3 (`TwoAdicFriPcs::verify`,
/// `verify_query`) and `p3-merkle-tree` (`verify_batch`), with the two transcript additions of
/// `crates/p00r-stark` (the header and the claimed evaluations are observed). The protocol is FRI
/// (Ben-Sasson, Bentov, Horesh, Riabzev, ICALP 2018) with DEEP out-of-domain sampling
/// (Ben-Sasson, Goldberg, Kopparty, Saraf, ITCS 2020), as in the ethSTARK documentation (ePrint
/// 2021/582). The order of the checks differs from Plonky3's (the out-of-domain check first), the
/// transcript does not: every check must pass, so the order changes only which error a bad proof
/// gets.
///
/// One AIR per deployed contract: a child contract fixes the trace width, the quotient degree,
/// the number of public values and the AIR id, and implements `_evalConstraints`. The FRI
/// parameters are immutables, never read from the proof. PQ13 reuses this contract with its own AIR.
///
/// The calldata layout is `crates/p00r-stark/src/calldata.rs`'s (format v2): the header, one row
/// pair per distinct query index (ascending), then one Merkle multi-proof per tree
/// (`crates/p00r-stark/src/multiproof.rs`): the trace tree, the quotient tree and each FRI round's
/// tree, a node sent once however many paths share it and not at all when the opened leaves
/// compute it; a FRI sibling value is sent only when the pair's other position is not queried
/// (PQ13 gas saving H). The query indices are the transcript's, sorted and deduplicated here:
/// the prover's order is never read, and the proof's length follows from them.
///
/// What is unique (audit v0.12 R-C-L1): the length; every word read as a field element (public
/// values, out-of-domain values, the final value, FRI sibling values, the grinding witness) is
/// checked canonical, so it has one encoding; and every other byte (the trace and quotient-round
/// row words and their zk salt words, which are only hashed into a leaf and reduced mod p by
/// `_dotRow`; the Merkle nodes) is bound by a committed root, so nobody but the prover can change
/// it. What is not: the hashed-only words are not range-checked, so the prover who builds a tree
/// may commit a word as v or as v + p (both < 2^32, the same residue): the same statement and
/// witness then have a second byte string, which verifies. No false statement follows (the
/// verified values are the same residues); proofs are malleable by their own prover, and nothing
/// may key on proof bytes. The Rust reader (`crates/p00r-stark/src/calldata.rs`) accepts the same
/// set: it reads those words as any u32, hashes them as sent and reduces them.
///
/// Zero-knowledge mode (`zk = true`, PQ13's pool; `crates/p00r-stark/src/zk.rs`): the quotient is
/// split into twice as many chunks, each committed masked (Haböck and Al Kindi, ePrint 2024/1037,
/// §4.2), the quotient round carries 4 more columns (a randomizer for the FRI batch, opened at
/// zeta only) and every input-tree leaf hashes its row followed by 4 salt words. The checks are
/// the same; only the shape and the leaf length change. PQ9's Fibonacci verifier is not zk.
///
/// Opened at zeta * g: the first `NEXT_WIDTH` trace columns of the committed order (PQ13 gas
/// saving F). A child contract fixes which AIR columns those are (the ones its constraints read
/// on the next row); the trace is committed with them first, so a row in calldata is those
/// columns, then the others. The out-of-domain section holds, in the transcript's order, the
/// first `NEXT_WIDTH` columns at zeta, the same at zeta * g, the other columns at zeta, then the
/// quotient round. PQ9's Fibonacci verifier opens every column at zeta * g (`NEXT_WIDTH = WIDTH`,
/// the earlier layout).
abstract contract StarkVerifier {
    using F for uint256;

    uint256 internal constant P = 2013265921;

    /// @notice The transcript's initial state, `keccak256("p00r-stark/v1")`.
    bytes32 public constant TRANSCRIPT_DOMAIN = keccak256("p00r-stark/v1");

    uint256 public immutable AIR_ID;
    uint256 public immutable WIDTH;
    /// @notice The trace columns opened at zeta * g (the first ones of a committed row).
    uint256 public immutable NEXT_WIDTH;
    uint256 public immutable LOG_QUOTIENT_DEGREE;
    uint256 public immutable NUM_PUBLIC_VALUES;
    uint256 public immutable LOG_BLOWUP;
    uint256 public immutable NUM_QUERIES;
    uint256 public immutable POW_BITS;
    /// @notice The largest trace accepted, as log2 of its rows.
    uint256 public immutable MAX_DEGREE_BITS;
    /// @notice Zero-knowledge mode: masked chunks, a randomizer, salted leaves.
    bool public immutable ZK;
    /// @notice log2 of the quotient chunks: LOG_QUOTIENT_DEGREE, plus one in zk mode.
    uint256 public immutable LOG_NUM_CHUNKS;
    /// @notice Base columns of the quotient round: 4 per chunk, plus the randomizer's 4 in zk mode.
    uint256 public immutable QUOTIENT_WIDTH;
    /// @notice Salt words after each input-tree row (4 in zk mode, else 0).
    uint256 public immutable SALT_WORDS;

    error InvalidProofShape();
    error PublicValuesLength();
    error NonCanonical();
    error OodEvaluationMismatch();
    error InvalidPowWitness();
    /// The multi-proof of an input round (0 = trace, 1 = quotient) over the queried rows does not
    /// reach its commitment.
    error QueryOpeningMismatch(uint256 round);
    /// The multi-proof of a FRI folding layer over the queried pairs does not reach its commitment.
    error FriFoldMismatch(uint256 layer);
    /// A query's folding does not end at the proof's final value.
    error FinalPolyMismatch();

    event ProofVerified(bytes32 indexed proofHash, bytes32 publicValuesHash, uint256 degreeBits);

    /// Everything one verification carries between its steps. In memory.
    struct Ctx {
        uint256 n; // degree bits
        uint256 logMax; // n + LOG_BLOWUP
        uint256 qw; // base columns of the quotient round
        uint256 t; // transcript pointer
        uint256 oodOff; // calldata offset of the opened values at zeta
        uint256 friOff; // calldata offset of the FRI commitments
        uint256 finalPoly;
        uint256 queryOff; // calldata offset of the first row
        uint256 u; // distinct query indices
        uint256 pcsAlpha; // the batching challenge
        uint256 zeta;
        uint256 zetaNext;
        uint256 alphaR; // pcsAlpha^NEXT_WIDTH
        uint256 c1; // sum of pcsAlpha^k y_k over the openings at zeta
        uint256 c2; // the same at zeta * g
        uint256 apows; // memory: pcsAlpha^k packed, 2 words each (`_storePacked`), for k in [0, R) then [2R, W + R + qw)
        uint256 betas; // memory: n packed extension elements
        uint256 indices; // memory: the u distinct query indices, ascending
        uint256 gens; // memory: two-adic generators 0..27
        uint256 gensInv; // memory: their inverses
        uint256 scratch; // memory: a row buffer
    }

    constructor(
        uint256 airId,
        uint256 width,
        uint256 nextWidth,
        uint256 logQuotientDegree,
        uint256 numPublicValues,
        uint256 logBlowup,
        uint256 numQueries,
        uint256 powBits,
        uint256 maxDegreeBits,
        bool zk
    ) {
        require(airId < P && width > 0 && nextWidth <= width && logQuotientDegree <= 3 && logBlowup > 0, "stark: shape");
        require(maxDegreeBits > 0 && maxDegreeBits + logBlowup <= 27, "stark: two-adicity");
        require(numQueries > 0 && powBits < 32, "stark: fri");
        AIR_ID = airId;
        WIDTH = width;
        NEXT_WIDTH = nextWidth;
        LOG_QUOTIENT_DEGREE = logQuotientDegree;
        NUM_PUBLIC_VALUES = numPublicValues;
        LOG_BLOWUP = logBlowup;
        NUM_QUERIES = numQueries;
        POW_BITS = powBits;
        MAX_DEGREE_BITS = maxDegreeBits;
        ZK = zk;
        LOG_NUM_CHUNKS = logQuotientDegree + (zk ? 1 : 0);
        QUOTIENT_WIDTH = 4 * (1 << (logQuotientDegree + (zk ? 1 : 0))) + (zk ? 4 : 0);
        SALT_WORDS = zk ? 4 : 0;
        // zk: chunks of half the trace's height must exist.
        require(!zk || maxDegreeBits >= 1, "stark: zk shape");
    }

    /// @notice Verifies `proof` for `publicValues`; reverts with a named error if it does not hold.
    /// Any height n in 1..MAX_DEGREE_BITS is accepted, and n is not a public value (audit v0.12
    /// R-C-I1): a consumer whose AIR does not pin its height must pin n itself (as
    /// `PoolStarkVerifier.verifyTransact` does) or read it from the proof's first byte.
    function verify(bytes calldata proof, uint256[] calldata publicValues) public view returns (bool) {
        _verify(proof, publicValues);
        return true;
    }

    /// @notice `verify`, then an event: a transaction whose receipt records the gas.
    function verifyAndLog(bytes calldata proof, uint256[] calldata publicValues) external {
        uint256 n = _verify(proof, publicValues);
        emit ProofVerified(keccak256(proof), keccak256(abi.encodePacked(publicValues)), n);
    }

    // ---------------------------------------------------------------------------------------------
    // The AIR (child contracts)
    // ---------------------------------------------------------------------------------------------

    /// @dev The constraints folded with powers of `alpha`, in the AIR's order: for each constraint
    /// c, acc = acc * alpha + c. `localOff` is the calldata offset of the out-of-domain section
    /// (packed extension elements of 16 bytes: the first NEXT_WIDTH committed columns at zeta,
    /// `nextOff` the same columns at zeta * g, then the other columns at zeta).
    function _evalConstraints(
        uint256 localOff,
        uint256 nextOff,
        uint256[] calldata publicValues,
        uint256 isFirstRow,
        uint256 isLastRow,
        uint256 isTransition,
        uint256 alpha
    ) internal view virtual returns (uint256 acc);

    /// @dev Reads opened value `col` at `off` (an extension element, 16 bytes).
    function _opened(uint256 off, uint256 col) internal pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := shr(128, calldataload(add(off, mul(col, 16))))
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Verification
    // ---------------------------------------------------------------------------------------------

    function _verify(bytes calldata proof, uint256[] calldata publicValues) internal view returns (uint256) {
        if (publicValues.length != NUM_PUBLIC_VALUES) revert PublicValuesLength();
        Ctx memory c;
        c.qw = QUOTIENT_WIDTH;
        uint256 base;
        assembly ("memory-safe") {
            base := proof.offset
        }
        if (proof.length < 1) revert InvalidProofShape();
        c.n = uint8(proof[0]);
        if (c.n == 0 || c.n > MAX_DEGREE_BITS) revert InvalidProofShape();
        c.logMax = c.n + LOG_BLOWUP;
        c.oodOff = base + 65;
        c.friOff = c.oodOff + 16 * (WIDTH + NEXT_WIDTH + c.qw);
        c.queryOff = c.friOff + 32 * c.n + 16 + 4;
        // The header first (the transcript and the out-of-domain check read only it); the whole
        // length once the query indices, which fix it, are drawn, and before anything past the
        // header is read. The checks keep format v1's order, so a bad proof gets the same error.
        if (proof.length < c.queryOff - base) revert InvalidProofShape();

        _init(c, publicValues);
        _commitPhase(c, base);
        _oodCheck(c, publicValues);
        _friChallenges(c);
        if (proof.length != _proofLength(c) + c.queryOff - base) revert InvalidProofShape();
        _reducePrep(c, c.pcsAlpha);
        _queries(c);
        return c.n;
    }

    /// Transcript header, then alpha and zeta.
    function _init(Ctx memory c, uint256[] calldata publicValues) internal view {
        // Pending bytes at most: header 24 + 4 per public value, or the opened values, plus a root.
        uint256 cap = 24 + 4 * publicValues.length + 16 * (WIDTH + NEXT_WIDTH + c.qw) + 128;
        c.t = _tNew(cap);
        _tU32(c.t, AIR_ID);
        _tU32(c.t, LOG_BLOWUP);
        _tU32(c.t, NUM_QUERIES);
        _tU32(c.t, POW_BITS);
        _tU32(c.t, c.n);
        _tU32(c.t, publicValues.length);
        for (uint256 i = 0; i < publicValues.length; ++i) {
            if (publicValues[i] >= P) revert NonCanonical();
            _tU32(c.t, publicValues[i]);
        }
        // Two-adic generators and their inverses, 0..27.
        uint256 gens;
        uint256 gensInv;
        assembly ("memory-safe") {
            gens := mload(0x40)
            gensInv := add(gens, 0x380)
            mstore(0x40, add(gensInv, 0x380))
        }
        uint256 g = F.G27;
        uint256 gi = F.invBase(F.G27);
        for (uint256 k = 27;; --k) {
            assembly ("memory-safe") {
                mstore(add(gens, mul(k, 0x20)), g)
                mstore(add(gensInv, mul(k, 0x20)), gi)
            }
            if (k == 0) break;
            g = mulmod(g, g, P);
            gi = mulmod(gi, gi, P);
        }
        c.gens = gens;
        c.gensInv = gensInv;
        uint256 scratchLen = 4 * (WIDTH + SALT_WORDS) > 64 ? 4 * (WIDTH + SALT_WORDS) : 64;
        if (4 * (c.qw + SALT_WORDS) > scratchLen) scratchLen = 4 * (c.qw + SALT_WORDS);
        uint256 scratch;
        assembly ("memory-safe") {
            scratch := mload(0x40)
            mstore(0x40, add(scratch, add(scratchLen, 0x20)))
        }
        c.scratch = scratch;
    }

    /// The uni-stark rounds: trace root, alpha, quotient root, zeta; then the claimed values.
    function _commitPhase(Ctx memory c, uint256 base) internal view returns (uint256 alpha) {
        _tCd(c.t, base + 1, 32);
        alpha = _tExt(c.t);
        _tCd(c.t, base + 33, 32);
        c.zeta = _tExt(c.t);
        c.zetaNext = F.mulBase(c.zeta, _gen(c, c.n));
        // The claimed evaluations, observed (ObservingPcs) in calldata order, each canonical.
        uint256 count = WIDTH + NEXT_WIDTH + c.qw;
        for (uint256 i = 0; i < count; ++i) {
            if (!F.isCanonical(_opened(c.oodOff, i))) revert NonCanonical();
        }
        _tCd(c.t, c.oodOff, 16 * count);
        // Keep alpha for the constraint check: stored in c.c1 until _oodCheck replaces it.
        c.c1 = alpha;
    }

    /// folded_constraints(zeta) == quotient(zeta) * Z_H(zeta).
    function _oodCheck(Ctx memory c, uint256[] calldata publicValues) internal view {
        uint256 alpha = c.c1;
        uint256 zetaN = F.pow2k(c.zeta, c.n);
        uint256 zH = F.sub(zetaN, F.ONE);
        uint256 gInv = _genInv(c, c.n);
        uint256 isTransition = F.sub(c.zeta, F.fromBase(gInv));
        uint256 isFirst = F.mul(zH, F.inv(F.sub(c.zeta, F.ONE)));
        uint256 isLast = F.mul(zH, F.inv(isTransition));
        uint256 folded = _evalConstraints(
            c.oodOff, c.oodOff + 16 * NEXT_WIDTH, publicValues, isFirst, isLast, isTransition, alpha
        );
        uint256 quotient = _quotientAtZeta(c);
        if (folded != F.mul(quotient, zH) || zH == 0) revert OodEvaluationMismatch();
    }

    /// sum_i L_i(zeta) * sum_e x^e q_{i,e}(zeta), as `p3-uni-stark` recombines the quotient chunks
    /// (and `crates/p00r-stark/src/zk.rs` the masked ones). C = 2^LOG_NUM_CHUNKS chunks on the
    /// cosets D_j of size m = 2^(n + LOG_QUOTIENT_DEGREE - LOG_NUM_CHUNKS), shifts s_j = 31 w_Q^j;
    /// L_i(zeta) = prod_{j != i} V_j(zeta) / prod_{j != i} V_j(s_i), V_j(x) = (x / s_j)^m - 1.
    /// V_j(zeta) = u w^-j - 1 with u = (zeta / 31)^m and w = w_Q^m a primitive C-th root of unity;
    /// V_j(s_i) = w^(i - j) - 1, so every denominator is prod_{k=1}^{C-1} (w^k - 1) = (-1)^(C-1) C.
    function _quotientAtZeta(Ctx memory c) internal view returns (uint256 q) {
        uint256 qOff = c.oodOff + 16 * (WIDTH + NEXT_WIDTH);
        uint256 nc = 1 << LOG_NUM_CHUNKS;
        uint256 u = F.pow2k(F.mulBase(c.zeta, F.invBase(F.GENERATOR)), c.n + LOG_QUOTIENT_DEGREE - LOG_NUM_CHUNKS);
        uint256 wInv = _genInv(c, LOG_NUM_CHUNKS);
        // pre[j] = prod_{j' < j} V_j'(zeta)
        uint256 pre;
        assembly ("memory-safe") {
            pre := mload(0x40)
            mstore(0x40, add(pre, mul(nc, 0x20)))
        }
        uint256 acc = F.ONE;
        uint256 wj = 1;
        for (uint256 j = 0; j < nc; ++j) {
            assembly ("memory-safe") {
                mstore(add(pre, mul(j, 0x20)), acc)
            }
            acc = F.mul(acc, F.sub(F.mulBase(u, wj), F.ONE));
            wj = mulmod(wj, wInv, P);
        }
        // Backwards with the suffix product: w^-(C-1) = w, then one factor w per step down.
        uint256 w = _gen(c, LOG_NUM_CHUNKS);
        uint256 suf = F.ONE;
        wj = w;
        for (uint256 i = nc; i > 0;) {
            --i;
            uint256 p;
            assembly ("memory-safe") {
                p := mload(add(pre, mul(i, 0x20)))
            }
            uint256 chunk;
            for (uint256 e = 0; e < 4; ++e) {
                chunk = F.add(chunk, F.mulMonomial(_opened(qOff, 4 * i + e), e));
            }
            q = F.add(q, F.mul(F.mul(p, suf), chunk));
            suf = F.mul(suf, F.sub(F.mulBase(u, wj), F.ONE));
            wj = mulmod(wj, w, P);
        }
        // times 1 / ((-1)^(C-1) C)
        uint256 dInv = F.invBase(nc);
        if (nc % 2 == 0) dInv = P - dInv;
        q = F.mulBase(q, dInv);
    }

    /// The PCS's batching challenge, the FRI betas, the final value, grinding and the queries.
    function _friChallenges(Ctx memory c) internal view {
        c.pcsAlpha = _tExt(c.t);
        uint256 n = c.n;
        uint256 betas;
        assembly ("memory-safe") {
            betas := mload(0x40)
            mstore(0x40, add(betas, mul(n, 0x20)))
        }
        for (uint256 i = 0; i < n; ++i) {
            _tCd(c.t, c.friOff + 32 * i, 32);
            uint256 beta = _tExt(c.t);
            assembly ("memory-safe") {
                mstore(add(betas, mul(i, 0x20)), beta)
            }
        }
        c.betas = betas;
        uint256 finalOff = c.friOff + 32 * n;
        uint256 fp;
        uint256 pow;
        assembly ("memory-safe") {
            fp := shr(128, calldataload(finalOff))
            pow := shr(224, calldataload(add(finalOff, 16)))
        }
        if (!F.isCanonical(fp) || pow >= P) revert NonCanonical();
        c.finalPoly = fp;
        _tCd(c.t, finalOff, 16);
        _tU32(c.t, pow);
        if (_tBits(c.t, POW_BITS) != 0) revert InvalidPowWitness();
        // The query indices, kept sorted with repeats dropped (insertion): the rows and the
        // multi-proofs are in this order, whatever order the prover would like.
        uint256 q = NUM_QUERIES;
        uint256 indices;
        assembly ("memory-safe") {
            indices := mload(0x40)
            mstore(0x40, add(indices, mul(q, 0x20)))
        }
        uint256 u;
        for (uint256 i = 0; i < q; ++i) {
            uint256 idx = _tBits(c.t, c.logMax);
            assembly ("memory-safe") {
                // j: the first position whose index is above idx
                let j := u
                for {} j {} {
                    if iszero(gt(mload(add(indices, shl(5, sub(j, 1)))), idx)) { break }
                    j := sub(j, 1)
                }
                let dup := 0
                if j { dup := eq(mload(add(indices, shl(5, sub(j, 1)))), idx) }
                if iszero(dup) {
                    let at := add(indices, shl(5, j))
                    mcopy(add(at, 0x20), at, shl(5, sub(u, j)))
                    mstore(at, idx)
                    u := add(u, 1)
                }
            }
        }
        c.indices = indices;
        c.u = u;
    }

    /// The proof's length past the header for the drawn indices: one row pair per distinct index,
    /// the two input multi-proofs, and per FRI round its sibling values and its multi-proof. With
    /// S_L the distinct `index >> L` (`crates/p00r-stark/src/multiproof.rs`), level L of the
    /// index tree sends s_L = 2 |S_{L+1}| - |S_L| siblings; FRI round i's pairs are S_{i+1}, so
    /// it sends s_i sibling values and the s_L of the levels L > i as nodes.
    function _proofLength(Ctx memory c) internal view returns (uint256 len) {
        uint256 u = c.u;
        uint256 idx = c.indices;
        uint256 logMax = c.logMax;
        uint256 n = c.n;
        len = u * (4 * (WIDTH + SALT_WORDS) + 4 * (c.qw + SALT_WORDS));
        assembly ("memory-safe") {
            let tail := 0 // sum of s_L' over L' > L
            let up := 1 // |S_{L+1}|; |S_logMax| = 1
            for { let l := logMax } l {} {
                l := sub(l, 1)
                // |S_l|: the distinct idx >> l of the sorted list
                let cur := 0
                let last := not(0)
                for { let k := 0 } lt(k, u) { k := add(k, 1) } {
                    let v := shr(l, mload(add(idx, shl(5, k))))
                    if iszero(eq(v, last)) {
                        cur := add(cur, 1)
                        last := v
                    }
                }
                let s := sub(shl(1, up), cur)
                if lt(l, n) { len := add(len, add(shl(4, s), shl(5, tail))) }
                tail := add(tail, s)
                up := cur
            }
            len := add(len, shl(6, tail))
        }
    }

    /// Powers of the PCS's alpha and the two constant sums of the reduced opening, R = NEXT_WIDTH:
    ///   ro(x) = (A(x) + B(x) + Q(x) - c1) / (x - zeta) + (alpha^R A(x) - c2) / (x - zeta g)
    /// with A(x) = sum_{k<R} alpha^k t_k(x) (the columns opened at both points),
    /// B(x) = sum_{R<=k<W} alpha^(R+k) t_k(x), Q(x) = sum_{j<qw} alpha^(W+R+j) q_j(x): the powers
    /// in the transcript's (and Plonky3's) order of the opened values, so c1 and c2 are sums over
    /// the out-of-domain section as it lies in calldata.
    ///
    /// The sums are computed with lazy reduction (`_lazySum`): the same integers as reducing every
    /// term, reduced once at the end, so c1, c2 and alpha^W are bit-for-bit those of the earlier
    /// term-by-term code (PQ13 gas study, saving B).
    function _reducePrep(Ctx memory c, uint256 pcsAlpha) internal view {
        uint256 w = WIDTH;
        uint256 r = NEXT_WIDTH;
        uint256 nq = c.qw;
        uint256 apows;
        assembly ("memory-safe") {
            apows := mload(0x40)
            mstore(0x40, add(apows, mul(add(w, nq), 0x40)))
        }
        uint256 c1;
        uint256 c2;
        uint256 s;
        uint256 pw;
        // k in [0, R): the first R columns at zeta; powers kept at apows[0, R)
        (c1, pw) = _lazySum(c.oodOff, r, F.ONE, pcsAlpha, apows);
        c.alphaR = pw;
        // k in [R, 2R): the same columns at zeta g; powers not kept
        (c2, pw) = _lazySum(c.oodOff + 16 * r, r, pw, pcsAlpha, 0);
        // k in [2R, W + R + qw): the other columns, then the quotient round, at zeta; powers
        // kept at apows[R, W + qw)
        (s, pw) = _lazySum(c.oodOff + 32 * r, w - r + nq, pw, pcsAlpha, apows + 0x40 * r);
        c.c1 = F.add(c1, s);
        c.c2 = c2;
        c.apows = apows;
    }

    /// sum_{k < count} pw_k * y_k with pw_k = pw * a^k and y_k the extension element at
    /// `off + 16 k`; returns the sum (canonical) and pw * a^count. If `store` != 0, pw_k is
    /// written there in the two-word packed layout of `_dotRow` (`_storePacked`, 64 bytes each).
    ///
    /// Lazy reduction: the four coefficient sums u0..u3 of the extension product are accumulated
    /// as plain integers, two to a word in 128-bit lanes (u0 << 128 | u2 and u1 << 128 | u3),
    /// and reduced mod p once, after the loop: the same integers, so the same result as reducing
    /// every term. Bound (no overflow): every coefficient of pw_k is canonical (< p < 2^31,
    /// reduced each step) and every y_k coefficient is < 2^32 (16 bytes split in 32-bit words;
    /// they are also checked canonical in `_commitPhase`, but the bound does not need it). One
    /// term adds to u0 at most a0 y0 + 11 (a1 y3 + a2 y2 + a3 y1), that is 34 products, and less
    /// to u1 (24), u2 (14), u3 (4); each product is < 2^31 * 2^32 = 2^63, so one term adds
    /// < 34 * 2^63 < 2^69 to a lane. A lane stays below 2^128 (no carry into the next lane, the
    /// high lane does not pass 2^256) for any count < 2^59; the pool has at most
    /// 393 + 115 + 68 = 576 terms in all (346 at most in one sum: the sums are per section).
    function _lazySum(uint256 off, uint256 count, uint256 pw, uint256 a, uint256 store)
        internal
        pure
        returns (uint256 sum, uint256 next)
    {
        assembly ("memory-safe") {
            // The unreduced extension product x * y: (u0 << 128 | u2, u1 << 128 | u3). Each u
            // is < 34 * 2^63 < 2^69, so it fits its 128-bit lane (or = add here).
            function lazyMul(x, y) -> tA, tB {
                let x0 := shr(96, x)
                let x1 := and(shr(64, x), 0xffffffff)
                let x2 := and(shr(32, x), 0xffffffff)
                let x3 := and(x, 0xffffffff)
                let y0 := shr(96, y)
                let y1 := and(shr(64, y), 0xffffffff)
                let y2 := and(shr(32, y), 0xffffffff)
                let y3 := and(y, 0xffffffff)
                tA := or(
                    shl(128, add(mul(x0, y0), mul(11, add(add(mul(x1, y3), mul(x2, y2)), mul(x3, y1))))),
                    add(add(add(mul(x0, y2), mul(x1, y1)), mul(x2, y0)), mul(11, mul(x3, y3)))
                )
                tB := or(
                    shl(128, add(add(mul(x0, y1), mul(x1, y0)), mul(11, add(mul(x2, y3), mul(x3, y2))))),
                    add(add(add(mul(x0, y3), mul(x1, y2)), mul(x2, y1)), mul(x3, y0))
                )
            }
            // Split the two 128-bit lanes of (A, B) and reduce: the packed extension element.
            function reduceLanes(sA, sB) -> r {
                let m := 0xffffffffffffffffffffffffffffffff
                r := or(
                    or(shl(96, mod(shr(128, sA), P)), shl(64, mod(shr(128, sB), P))),
                    or(shl(32, mod(and(sA, m), P)), mod(and(sB, m), P))
                )
            }
            // The two lane sums: u0, u2 in uA and u1, u3 in uB, 128 bits each.
            let uA := 0
            let uB := 0
            for { let k := 0 } lt(k, count) { k := add(k, 1) } {
                let tA, tB := lazyMul(pw, shr(128, calldataload(add(off, shl(4, k)))))
                uA := add(uA, tA)
                uB := add(uB, tB)
                if store {
                    // _storePacked's layout
                    let p := add(store, shl(6, k))
                    mstore(p, or(shl(128, shr(96, pw)), and(shr(32, pw), 0xffffffff)))
                    mstore(add(p, 0x20), or(shl(128, and(shr(64, pw), 0xffffffff)), and(pw, 0xffffffff)))
                }
                // pw *= a, reduced
                let rA, rB := lazyMul(pw, a)
                pw := reduceLanes(rA, rB)
            }
            sum := reduceLanes(uA, uB)
            next := pw
        }
    }

    /// The queries: per distinct index, ascending, both rows (hashed into their leaves and
    /// combined into the reduced opening); then the two input multi-proofs; then the folds.
    function _queries(Ctx memory c) internal view {
        uint256 u = c.u;
        uint256 w = WIDTH;
        uint256 r = NEXT_WIDTH;
        uint256 nq = c.qw;
        uint256 salt = 4 * SALT_WORDS;
        // mt, mq: (index, leaf) per distinct index for the trace and quotient trees, 64 bytes
        // each; fe: (position, value, x, 1/x) per distinct index for the folds, 128 bytes each.
        uint256 mt;
        uint256 mq;
        uint256 fe;
        assembly ("memory-safe") {
            mt := mload(0x40)
            mq := add(mt, shl(6, u))
            fe := add(mq, shl(6, u))
            mstore(0x40, add(fe, shl(7, u)))
        }
        uint256 off = c.queryOff;
        for (uint256 k = 0; k < u; ++k) {
            uint256 index;
            {
                uint256 indices = c.indices;
                assembly ("memory-safe") {
                    index := mload(add(indices, shl(5, k)))
                }
            }
            // Three segments, one loop (so `_dotRow` is emitted once): the trace row's first R
            // columns (opened at both points), its other columns, then the quotient-round row.
            // Each round's row is followed by its salt and hashed into its leaf.
            uint256 aR;
            uint256 sX; // the other trace columns' sum plus the quotient row's
            uint256 start = off;
            for (uint256 seg = 0; seg < 3; ++seg) {
                uint256 first = seg == 0 ? 0 : (seg == 1 ? r : w);
                uint256 cols = seg == 0 ? r : (seg == 1 ? w - r : nq);
                uint256 v = _dotRow(c.apows, first, off, cols);
                off += 4 * cols;
                if (seg == 0) {
                    aR = v;
                } else {
                    sX = F.add(sX, v);
                    bytes32 leaf = _hashCd(c.scratch, start, off + salt - start);
                    off += salt;
                    start = off;
                    uint256 buf = seg == 1 ? mt : mq;
                    assembly ("memory-safe") {
                        let p := add(buf, shl(6, k))
                        mstore(p, index)
                        mstore(add(p, 0x20), leaf)
                    }
                }
            }
            // x = 31 * g^rev(index), and g^rev(index), g^-rev(index) for the folds.
            (uint256 xf, uint256 xfInv) = _xOf(c, index);
            uint256 x = F.fromBase(mulmod(F.GENERATOR, xf, P));
            uint256 ro = F.mul(F.sub(F.add(aR, sX), c.c1), F.inv(F.sub(x, c.zeta)));
            ro = F.add(ro, F.mul(F.sub(F.mul(c.alphaR, aR), c.c2), F.inv(F.sub(x, c.zetaNext))));
            assembly ("memory-safe") {
                let p := add(fe, shl(7, k))
                mstore(p, index)
                mstore(add(p, 0x20), ro)
                mstore(add(p, 0x40), xf)
                mstore(add(p, 0x60), xfInv)
            }
        }
        bytes32 root;
        (root, off) = _mroot(mt, u, off, c.logMax);
        if (root != _cdWord(c.oodOff - 64)) revert QueryOpeningMismatch(0);
        (root, off) = _mroot(mq, u, off, c.logMax);
        if (root != _cdWord(c.oodOff - 32)) revert QueryOpeningMismatch(1);
        _fold(c, fe, mt, u, off);
    }

    /// FRI's query phase (`p3-fri` `verify_query`), round by round over the distinct positions:
    /// each pair's leaf from the positions' folded values (a sibling value read only when the
    /// pair's other position is not queried), the round's multi-proof against its commitment,
    /// then one fold per pair. `fe` holds (position, value, x, 1/x) of `cnt` distinct positions,
    /// ascending; `mb` is a (index, leaf) buffer as long.
    function _fold(Ctx memory c, uint256 fe, uint256 mb, uint256 cnt, uint256 off) internal pure {
        uint256 n = c.n;
        uint256 inv2 = (P + 1) / 2;
        for (uint256 i = 0; i < n; ++i) {
            uint256 beta;
            {
                uint256 betas = c.betas;
                assembly ("memory-safe") {
                    beta := mload(add(betas, mul(i, 0x20)))
                }
            }
            uint256 pairs;
            for (uint256 r = 0; r < cnt;) {
                uint256 pos;
                uint256 e0;
                uint256 e1;
                uint256 xx;
                uint256 xxInv;
                bool both;
                assembly ("memory-safe") {
                    let p := add(fe, shl(7, r))
                    pos := mload(p)
                    e0 := mload(add(p, 0x20))
                    xx := mload(add(p, 0x40))
                    xxInv := mload(add(p, 0x60))
                    if iszero(and(pos, 1)) {
                        if lt(add(r, 1), cnt) { both := eq(mload(add(p, 0x80)), add(pos, 1)) }
                    }
                    if both { e1 := mload(add(p, 0xa0)) }
                }
                uint256 odd = pos & 1;
                if (both) {
                    r += 2;
                } else {
                    uint256 sib;
                    assembly ("memory-safe") {
                        sib := shr(128, calldataload(off))
                    }
                    if (!F.isCanonical(sib)) revert NonCanonical();
                    off += 16;
                    (e0, e1) = odd == 0 ? (e0, sib) : (sib, e0);
                    r += 1;
                }
                // folded = e0 + (beta - x0) (e1 - e0) / (x1 - x0); x0 = xx (even) or -xx (odd),
                // x1 - x0 = -2 xx (even) or 2 xx (odd).
                uint256 invDx = mulmod(inv2, xxInv, P);
                if (odd == 0) invDx = (P - invDx) % P;
                uint256 folded =
                    F.add(e0, F.mulBase(F.mul(F.sub(beta, F.fromBase(odd == 0 ? xx : P - xx)), F.sub(e1, e0)), invDx));
                assembly ("memory-safe") {
                    mstore(0x00, or(shl(128, e0), e1))
                    let leaf := keccak256(0x00, 0x20)
                    let q := add(mb, shl(6, pairs))
                    mstore(q, shr(1, pos))
                    mstore(add(q, 0x20), leaf)
                    q := add(fe, shl(7, pairs))
                    mstore(q, shr(1, pos))
                    mstore(add(q, 0x20), folded)
                    mstore(add(q, 0x40), mulmod(xx, xx, P))
                    mstore(add(q, 0x60), mulmod(xxInv, xxInv, P))
                }
                ++pairs;
            }
            bytes32 root;
            (root, off) = _mroot(mb, pairs, off, c.logMax - 1 - i);
            if (root != _cdWord(c.friOff + 32 * i)) revert FriFoldMismatch(i);
            cnt = pairs;
        }
        uint256 fp = c.finalPoly;
        for (uint256 r = 0; r < cnt; ++r) {
            uint256 v;
            assembly ("memory-safe") {
                v := mload(add(add(fe, shl(7, r)), 0x20))
            }
            if (v != fp) revert FinalPolyMismatch();
        }
    }

    /// g_logMax^rev(index, logMax) and its inverse: bit t of the index selects two_adic_generator(t + 1).
    function _xOf(Ctx memory c, uint256 index) internal pure returns (uint256 x, uint256 xInv) {
        x = 1;
        xInv = 1;
        uint256 gens = c.gens;
        uint256 gensInv = c.gensInv;
        uint256 logMax = c.logMax;
        assembly ("memory-safe") {
            for { let t := 0 } lt(t, logMax) { t := add(t, 1) } {
                if and(shr(t, index), 1) {
                    x := mulmod(x, mload(add(gens, mul(add(t, 1), 0x20))), P)
                    xInv := mulmod(xInv, mload(add(gensInv, mul(add(t, 1), 0x20))), P)
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Helpers: Merkle multi-proofs, rows, the transcript
    // ---------------------------------------------------------------------------------------------

    /// The root of a Merkle multi-proof (`crates/p00r-stark/src/multiproof.rs`): `buf` holds `cnt`
    /// (index, digest) pairs of 64 bytes, indices distinct and ascending, all below 2^depth. Level
    /// by level, in place: two neighbours (2j, 2j + 1) hash together; any other node takes the
    /// next 32 bytes at `off` as its sibling. Each level's survivors are again distinct and
    /// ascending, so after `depth` levels one node is left: the root. The siblings read are
    /// exactly the ones the length formula (`_proofLength`) counts.
    function _mroot(uint256 buf, uint256 cnt, uint256 off, uint256 depth)
        internal
        pure
        returns (bytes32 root, uint256 end)
    {
        assembly ("memory-safe") {
            for {} depth { depth := sub(depth, 1) } {
                let w := 0
                for { let r := 0 } lt(r, cnt) {} {
                    let p := add(buf, shl(6, r))
                    let j := mload(p)
                    let h := mload(add(p, 0x20))
                    let both := 0
                    if iszero(and(j, 1)) {
                        if lt(add(r, 1), cnt) { both := eq(mload(add(p, 0x40)), add(j, 1)) }
                    }
                    switch both
                    case 1 {
                        mstore(0x00, h)
                        mstore(0x20, mload(add(p, 0x60)))
                        r := add(r, 2)
                    }
                    default {
                        let sib := calldataload(off)
                        off := add(off, 0x20)
                        switch and(j, 1)
                        case 0 {
                            mstore(0x00, h)
                            mstore(0x20, sib)
                        }
                        default {
                            mstore(0x00, sib)
                            mstore(0x20, h)
                        }
                        r := add(r, 1)
                    }
                    let q := add(buf, shl(6, w))
                    mstore(q, shr(1, j))
                    mstore(add(q, 0x20), keccak256(0x00, 0x40))
                    w := add(w, 1)
                }
                cnt := w
            }
            root := mload(add(buf, 0x20))
            end := off
        }
    }
    function _hashCd(uint256 scratch, uint256 off, uint256 len) internal pure returns (bytes32 h) {
        assembly ("memory-safe") {
            calldatacopy(scratch, off, len)
            h := keccak256(scratch, len)
        }
    }

    function _cdWord(uint256 off) internal pure returns (bytes32 v) {
        assembly ("memory-safe") {
            v := calldataload(off)
        }
    }

    /// sum_k apow[first + k] * row_k over `count` u32 values at `off`, reduced at the end.
    ///
    /// Packed powers (PQ13 gas study, saving A): each power is two words, (c0 << 128 | c2) and
    /// (c1 << 128 | c3) (`_storePacked`), so one MUL multiplies two coefficients by the row value
    /// and one ADD accumulates both, in 128-bit lanes; the lanes are split and reduced once,
    /// after the loop. The sums are the same integers as four separate accumulators, so the
    /// result is bit-for-bit the earlier code's.
    ///
    /// Bound (no lane carries into the next, the high lane does not pass 2^256): the row values
    /// are NOT checked canonical (they are only hashed into the Merkle leaf and reduced here; a
    /// prover may commit v + p for v, audit v0.12 R-C-L1), so each is taken as any 32-bit word,
    /// < 2^32; every power coefficient is canonical, < p < 2^31. A product is
    /// < 2^63 and a lane's sum after `count` terms is < count * 2^63, below 2^128 for any
    /// count < 2^65. (The gas study's 4-lane prototype, four 64-bit lanes in one word, needed
    /// canonical row values: 4 (2^32 - 1)(p - 1) > 2^64; not used for that reason.)
    function _dotRow(uint256 apows, uint256 first, uint256 off, uint256 count) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let sA := 0
            let sB := 0
            let a := add(apows, shl(6, first))
            let k := 0
            // Eight row values per calldata word.
            let full := sub(count, and(count, 7))
            for {} lt(k, full) { k := add(k, 8) } {
                let wd := calldataload(add(off, shl(2, k)))
                let p := add(a, shl(6, k))
                let v := shr(224, wd)
                sA := add(sA, mul(v, mload(p)))
                sB := add(sB, mul(v, mload(add(p, 0x20))))
                v := and(shr(192, wd), 0xffffffff)
                sA := add(sA, mul(v, mload(add(p, 0x40))))
                sB := add(sB, mul(v, mload(add(p, 0x60))))
                v := and(shr(160, wd), 0xffffffff)
                sA := add(sA, mul(v, mload(add(p, 0x80))))
                sB := add(sB, mul(v, mload(add(p, 0xa0))))
                v := and(shr(128, wd), 0xffffffff)
                sA := add(sA, mul(v, mload(add(p, 0xc0))))
                sB := add(sB, mul(v, mload(add(p, 0xe0))))
                v := and(shr(96, wd), 0xffffffff)
                sA := add(sA, mul(v, mload(add(p, 0x100))))
                sB := add(sB, mul(v, mload(add(p, 0x120))))
                v := and(shr(64, wd), 0xffffffff)
                sA := add(sA, mul(v, mload(add(p, 0x140))))
                sB := add(sB, mul(v, mload(add(p, 0x160))))
                v := and(shr(32, wd), 0xffffffff)
                sA := add(sA, mul(v, mload(add(p, 0x180))))
                sB := add(sB, mul(v, mload(add(p, 0x1a0))))
                v := and(wd, 0xffffffff)
                sA := add(sA, mul(v, mload(add(p, 0x1c0))))
                sB := add(sB, mul(v, mload(add(p, 0x1e0))))
            }
            for {} lt(k, count) { k := add(k, 1) } {
                let v := shr(224, calldataload(add(off, shl(2, k))))
                let p := add(a, shl(6, k))
                sA := add(sA, mul(v, mload(p)))
                sB := add(sB, mul(v, mload(add(p, 0x20))))
            }
            let m := 0xffffffffffffffffffffffffffffffff
            r := or(
                or(shl(96, mod(shr(128, sA), P)), shl(64, mod(shr(128, sB), P))),
                or(shl(32, mod(and(sA, m), P)), mod(and(sB, m), P))
            )
        }
    }

    /// The packed layout `_dotRow` reads: power `k` at apows + 64 k as (c0 << 128 | c2), then
    /// (c1 << 128 | c3). Written by `_lazySum`; kept here as the layout's reference.
    function _storePacked(uint256 apows, uint256 k, uint256 e) internal pure {
        assembly ("memory-safe") {
            let p := add(apows, shl(6, k))
            mstore(p, or(shl(128, shr(96, e)), and(shr(32, e), 0xffffffff)))
            mstore(add(p, 0x20), or(shl(128, and(shr(64, e), 0xffffffff)), and(e, 0xffffffff)))
        }
    }

    function _gen(Ctx memory c, uint256 bits) internal pure returns (uint256 g) {
        uint256 gens = c.gens;
        assembly ("memory-safe") {
            g := mload(add(gens, mul(bits, 0x20)))
        }
    }

    function _genInv(Ctx memory c, uint256 bits) internal pure returns (uint256 g) {
        uint256 gensInv = c.gensInv;
        assembly ("memory-safe") {
            g := mload(add(gensInv, mul(bits, 0x20)))
        }
    }

    function _powBase(uint256 b, uint256 e) internal pure returns (uint256 r) {
        r = 1;
        for (uint256 i = 0; i < e; ++i) {
            r = mulmod(r, b, P);
        }
    }

    /// The transcript (crates/p00r-stark/src/challenger.rs): at `t`, [end pointer][state][pending].
    function _tNew(uint256 cap) internal pure returns (uint256 t) {
        bytes32 s = TRANSCRIPT_DOMAIN;
        assembly ("memory-safe") {
            t := mload(0x40)
            mstore(0x40, add(t, add(0x60, cap)))
            mstore(t, add(t, 0x40))
            mstore(add(t, 0x20), s)
        }
    }

    function _tU32(uint256 t, uint256 x) internal pure {
        assembly ("memory-safe") {
            let e := mload(t)
            mstore(e, shl(224, x))
            mstore(t, add(e, 4))
        }
    }

    function _tCd(uint256 t, uint256 off, uint256 len) internal pure {
        assembly ("memory-safe") {
            let e := mload(t)
            calldatacopy(e, off, len)
            mstore(t, add(e, len))
        }
    }

    function _tSqueeze(uint256 t) internal pure returns (uint256 h) {
        assembly ("memory-safe") {
            let s := add(t, 0x20)
            h := keccak256(s, sub(mload(t), s))
            mstore(s, h)
            mstore(t, add(t, 0x40))
        }
    }

    function _tBase(uint256 t) internal pure returns (uint256) {
        return _tSqueeze(t) % P;
    }

    function _tExt(uint256 t) internal pure returns (uint256) {
        uint256 a0 = _tBase(t);
        uint256 a1 = _tBase(t);
        uint256 a2 = _tBase(t);
        uint256 a3 = _tBase(t);
        return (a0 << 96) | (a1 << 64) | (a2 << 32) | a3;
    }

    function _tBits(uint256 t, uint256 bits) internal pure returns (uint256) {
        return _tSqueeze(t) & ((1 << bits) - 1);
    }
}
