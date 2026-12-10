// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {BabyBear4 as F} from "../../src/stark/BabyBear4.sol";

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
/// The calldata layout is `crates/p00r-stark/src/calldata.rs`'s.
///
/// Zero-knowledge mode (`zk = true`, PQ13's pool; `crates/p00r-stark/src/zk.rs`): the quotient is
/// split into twice as many chunks, each committed masked (Haböck and Al Kindi, ePrint 2024/1037,
/// §4.2), the quotient round carries 4 more columns (a randomizer for the FRI batch, opened at
/// zeta only) and every input-tree leaf hashes its row followed by 4 salt words. The checks are
/// the same; only the shape and the leaf length change. PQ9's Fibonacci verifier is not zk.
abstract contract StarkVerifierProf {
    using F for uint256;

    uint256 internal constant P = 2013265921;

    /// @notice The transcript's initial state, `keccak256("p00r-stark/v1")`.
    bytes32 public constant TRANSCRIPT_DOMAIN = keccak256("p00r-stark/v1");

    uint256 public immutable AIR_ID;
    uint256 public immutable WIDTH;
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
    /// The Merkle opening of an input round (0 = trace, 1 = quotient) at a query does not reach
    /// its commitment.
    error QueryOpeningMismatch(uint256 query, uint256 round);
    /// The Merkle opening of a FRI folding layer at a query does not reach its commitment.
    error FriFoldMismatch(uint256 query, uint256 layer);
    /// A query's folding does not end at the proof's final value.
    error FinalPolyMismatch(uint256 query);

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
        uint256 queryOff; // calldata offset of the first query
        uint256 zeta;
        uint256 zetaNext;
        uint256 alphaW; // pcsAlpha^WIDTH
        uint256 c1; // sum of pcsAlpha^k y_k over the openings at zeta
        uint256 c2; // the same at zeta * g
        uint256 apows; // memory: pcsAlpha^k unpacked, 4 words each, for k in [0, W) then [2W, 2W + qw)
        uint256 betas; // memory: n packed extension elements
        uint256 indices; // memory: NUM_QUERIES query indices
        uint256 gens; // memory: two-adic generators 0..27
        uint256 gensInv; // memory: their inverses
        uint256 scratch; // memory: a row buffer
        uint256 prof; // GAS STUDY: memory, 32 counters (gas) then 32 counters (ticks)
    }

    // ---------------------------------------------------------------------------------------------
    // GAS STUDY (test-only copy, 2026-12-05): gasleft() checkpoints. The checks are unchanged.
    // ---------------------------------------------------------------------------------------------

    function _acc(Ctx memory c, uint256 k, uint256 g0) internal view {
        uint256 p = c.prof;
        assembly ("memory-safe") {
            let s := add(p, shl(5, k))
            mstore(s, add(mload(s), sub(g0, gas())))
            let n := add(s, 0x400)
            mstore(n, add(mload(n), 1))
        }
    }

    /// The verification with phase counters; returns 32 gas counters then 32 tick counts, and
    /// in slot 31 the whole `_verify`-equivalent's gas.
    function profile(bytes calldata proof, uint256[] calldata publicValues) external view returns (uint256[64] memory out) {
        uint256 g00 = gasleft();
        uint256 prof;
        assembly ("memory-safe") {
            prof := mload(0x40)
            mstore(0x40, add(prof, 0x800))
            // zero the counters (fresh memory is zero already; explicit for clarity)
            for { let i := 0 } lt(i, 0x800) { i := add(i, 0x20) } { mstore(add(prof, i), 0) }
        }
        uint256 g = gasleft();
        if (publicValues.length != NUM_PUBLIC_VALUES) revert PublicValuesLength();
        Ctx memory c;
        c.prof = prof;
        c.qw = QUOTIENT_WIDTH;
        uint256 base;
        assembly ("memory-safe") {
            base := proof.offset
        }
        if (proof.length < 1) revert InvalidProofShape();
        c.n = uint8(proof[0]);
        if (c.n == 0 || c.n > MAX_DEGREE_BITS) revert InvalidProofShape();
        if (proof.length != proofLength(c.n)) revert InvalidProofShape();
        c.logMax = c.n + LOG_BLOWUP;
        c.oodOff = base + 65;
        c.friOff = c.oodOff + 16 * (2 * WIDTH + c.qw);
        c.queryOff = c.friOff + 32 * c.n + 16 + 4;
        _init(c, publicValues);
        _acc(c, 0, g);
        g = gasleft();
        _commitPhase(c, base);
        _acc(c, 1, g);
        _oodCheck(c, publicValues);
        g = gasleft();
        _friChallenges(c);
        _acc(c, 6, g);
        g = gasleft();
        _queries(c);
        _acc(c, 18, g);
        // calibration: 1,000 empty ticks into counter 30
        for (uint256 i = 0; i < 1000; ++i) {
            uint256 h = gasleft();
            _acc(c, 30, h);
        }
        for (uint256 i = 0; i < 32; ++i) {
            uint256 v;
            uint256 t;
            assembly ("memory-safe") {
                v := mload(add(prof, shl(5, i)))
                t := mload(add(prof, add(0x400, shl(5, i))))
            }
            out[i] = v;
            out[32 + i] = t;
        }
        out[31] = g00 - gasleft();
    }

    constructor(
        uint256 airId,
        uint256 width,
        uint256 logQuotientDegree,
        uint256 numPublicValues,
        uint256 logBlowup,
        uint256 numQueries,
        uint256 powBits,
        uint256 maxDegreeBits,
        bool zk
    ) {
        require(airId < P && width > 0 && logQuotientDegree <= 3 && logBlowup > 0, "stark: shape");
        require(maxDegreeBits > 0 && maxDegreeBits + logBlowup <= 27, "stark: two-adicity");
        require(numQueries > 0 && powBits < 32, "stark: fri");
        AIR_ID = airId;
        WIDTH = width;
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
    function verify(bytes calldata proof, uint256[] calldata publicValues) public view returns (bool) {
        _verify(proof, publicValues);
        return true;
    }

    /// @notice `verify`, then an event: a transaction whose receipt records the gas.
    function verifyAndLog(bytes calldata proof, uint256[] calldata publicValues) external {
        uint256 n = _verify(proof, publicValues);
        emit ProofVerified(keccak256(proof), keccak256(abi.encodePacked(publicValues)), n);
    }

    /// @notice The calldata length of a proof for a trace of 2^degreeBits rows.
    function proofLength(uint256 degreeBits) public view returns (uint256) {
        uint256 d = degreeBits + LOG_BLOWUP;
        uint256 header = 1 + 32 + 32 + 16 * (2 * WIDTH + QUOTIENT_WIDTH) + 32 * degreeBits + 16 + 4;
        // sum over i < n of (16 + 32 (d - 1 - i))
        uint256 friPaths = 16 * degreeBits + 32 * (degreeBits * (d - 1) - (degreeBits * (degreeBits - 1)) / 2);
        uint256 perQuery = 4 * (WIDTH + SALT_WORDS) + 32 * d + 4 * (QUOTIENT_WIDTH + SALT_WORDS) + 32 * d + friPaths;
        return header + NUM_QUERIES * perQuery;
    }

    // ---------------------------------------------------------------------------------------------
    // The AIR (child contracts)
    // ---------------------------------------------------------------------------------------------

    /// @dev The constraints folded with powers of `alpha`, in the AIR's order: for each constraint
    /// c, acc = acc * alpha + c. `localOff` and `nextOff` are calldata offsets of the trace's
    /// opened values at zeta and zeta * g (WIDTH packed extension elements of 16 bytes each).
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
        if (proof.length != proofLength(c.n)) revert InvalidProofShape();
        c.logMax = c.n + LOG_BLOWUP;
        c.oodOff = base + 65;
        c.friOff = c.oodOff + 16 * (2 * WIDTH + c.qw);
        c.queryOff = c.friOff + 32 * c.n + 16 + 4;

        _init(c, publicValues);
        _commitPhase(c, base);
        _oodCheck(c, publicValues);
        _friChallenges(c);
        _queries(c);
        return c.n;
    }

    /// Transcript header, then alpha and zeta.
    function _init(Ctx memory c, uint256[] calldata publicValues) internal view {
        // Pending bytes at most: header 24 + 4 per public value, or the opened values, plus a root.
        uint256 cap = 24 + 4 * publicValues.length + 16 * (2 * WIDTH + c.qw) + 128;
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
        // The claimed evaluations, observed (ObservingPcs), each canonical.
        uint256 count = 2 * WIDTH + c.qw;
        for (uint256 i = 0; i < count; ++i) {
            if (!F.isCanonical(_opened(c.oodOff, i))) revert NonCanonical();
        }
        _tCd(c.t, c.oodOff, 16 * count);
        // Keep alpha for the constraint check: stored in c.c1 until _oodCheck replaces it.
        c.c1 = alpha;
    }

    /// folded_constraints(zeta) == quotient(zeta) * Z_H(zeta).
    function _oodCheck(Ctx memory c, uint256[] calldata publicValues) internal view {
        uint256 g = gasleft();
        uint256 alpha = c.c1;
        uint256 zetaN = F.pow2k(c.zeta, c.n);
        uint256 zH = F.sub(zetaN, F.ONE);
        uint256 gInv = _genInv(c, c.n);
        uint256 isTransition = F.sub(c.zeta, F.fromBase(gInv));
        uint256 isFirst = F.mul(zH, F.inv(F.sub(c.zeta, F.ONE)));
        uint256 isLast = F.mul(zH, F.inv(isTransition));
        _acc(c, 2, g);
        g = gasleft();
        uint256 folded = _evalConstraints(
            c.oodOff, c.oodOff + 16 * WIDTH, publicValues, isFirst, isLast, isTransition, alpha
        );
        _acc(c, 3, g);
        g = gasleft();
        uint256 quotient = _quotientAtZeta(c);
        _acc(c, 4, g);
        if (folded != F.mul(quotient, zH) || zH == 0) revert OodEvaluationMismatch();
    }

    /// sum_i L_i(zeta) * sum_e x^e q_{i,e}(zeta), as `p3-uni-stark` recombines the quotient chunks
    /// (and `crates/p00r-stark/src/zk.rs` the masked ones). C = 2^LOG_NUM_CHUNKS chunks on the
    /// cosets D_j of size m = 2^(n + LOG_QUOTIENT_DEGREE - LOG_NUM_CHUNKS), shifts s_j = 31 w_Q^j;
    /// L_i(zeta) = prod_{j != i} V_j(zeta) / prod_{j != i} V_j(s_i), V_j(x) = (x / s_j)^m - 1.
    /// V_j(zeta) = u w^-j - 1 with u = (zeta / 31)^m and w = w_Q^m a primitive C-th root of unity;
    /// V_j(s_i) = w^(i - j) - 1, so every denominator is prod_{k=1}^{C-1} (w^k - 1) = (-1)^(C-1) C.
    function _quotientAtZeta(Ctx memory c) internal view returns (uint256 q) {
        uint256 qOff = c.oodOff + 32 * WIDTH;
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
        uint256 pcsAlpha = _tExt(c.t);
        uint256 g = gasleft();
        _reducePrep(c, pcsAlpha);
        _acc(c, 5, g);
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
        uint256 q = NUM_QUERIES;
        uint256 indices;
        assembly ("memory-safe") {
            indices := mload(0x40)
            mstore(0x40, add(indices, mul(q, 0x20)))
        }
        for (uint256 i = 0; i < q; ++i) {
            uint256 idx = _tBits(c.t, c.logMax);
            assembly ("memory-safe") {
                mstore(add(indices, mul(i, 0x20)), idx)
            }
        }
        c.indices = indices;
    }

    /// Powers of the PCS's alpha and the two constant sums of the reduced opening.
    ///   ro(x) = (A(x) + Q(x) - c1) / (x - zeta) + (alpha^W A(x) - c2) / (x - zeta g)
    /// with A(x) = sum_{k<W} alpha^k t_k(x), Q(x) = sum_{j<qw} alpha^(2W+j) q_j(x).
    function _reducePrep(Ctx memory c, uint256 pcsAlpha) internal view {
        uint256 w = WIDTH;
        uint256 nq = c.qw;
        uint256 apows;
        assembly ("memory-safe") {
            apows := mload(0x40)
            mstore(0x40, add(apows, mul(add(w, nq), 0x80)))
        }
        uint256 pw = F.ONE;
        uint256 c1;
        uint256 c2;
        // k in [0, W): the trace at zeta
        for (uint256 k = 0; k < w; ++k) {
            _storeUnpacked(apows, k, pw);
            c1 = F.add(c1, F.mul(pw, _opened(c.oodOff, k)));
            pw = F.mul(pw, pcsAlpha);
        }
        c.alphaW = pw;
        // k in [W, 2W): the trace at zeta g
        for (uint256 k = 0; k < w; ++k) {
            c2 = F.add(c2, F.mul(pw, _opened(c.oodOff, w + k)));
            pw = F.mul(pw, pcsAlpha);
        }
        // j in [0, qw): the quotient round at zeta
        for (uint256 j = 0; j < nq; ++j) {
            _storeUnpacked(apows, w + j, pw);
            c1 = F.add(c1, F.mul(pw, _opened(c.oodOff, 2 * w + j)));
            pw = F.mul(pw, pcsAlpha);
        }
        c.c1 = c1;
        c.c2 = c2;
        c.apows = apows;
    }

    function _queries(Ctx memory c) internal view {
        uint256 off = c.queryOff;
        for (uint256 qi = 0; qi < NUM_QUERIES; ++qi) {
            off = _query(c, qi, off);
        }
    }

    /// One query: both input openings, the reduced opening, then the FRI folds.
    function _query(Ctx memory c, uint256 qi, uint256 off) internal view returns (uint256) {
        uint256 index;
        {
            uint256 indices = c.indices;
            assembly ("memory-safe") {
                index := mload(add(indices, mul(qi, 0x20)))
            }
        }
        uint256 w = WIDTH;
        uint256 nq = c.qw;
        uint256 salt = 4 * SALT_WORDS;
        // The trace row (then its salt, in zk mode) and its path.
        uint256 g = gasleft();
        uint256 aX = _dotRow(c.apows, 0, off, w);
        _acc(c, 7, g);
        g = gasleft();
        bytes32 leaf = _hashCd(c.scratch, off, 4 * w + salt);
        _acc(c, 8, g);
        off += 4 * w + salt;
        bytes32 root;
        g = gasleft();
        (root, off) = _merkle(leaf, index, off, c.logMax);
        if (root != _cdWord(c.oodOff - 64)) revert QueryOpeningMismatch(qi, 0);
        _acc(c, 9, g);
        // The quotient row and its path.
        g = gasleft();
        uint256 qX = _dotRow(c.apows, w, off, nq);
        _acc(c, 10, g);
        g = gasleft();
        leaf = _hashCd(c.scratch, off, 4 * nq + salt);
        _acc(c, 11, g);
        off += 4 * nq + salt;
        g = gasleft();
        (root, off) = _merkle(leaf, index, off, c.logMax);
        if (root != _cdWord(c.oodOff - 32)) revert QueryOpeningMismatch(qi, 1);
        _acc(c, 12, g);

        // x = 31 * g^rev(index), and g^-rev(index) for the folds.
        g = gasleft();
        (uint256 xf, uint256 xfInv) = _xOf(c, index);
        uint256 x = F.fromBase(mulmod(F.GENERATOR, xf, P));
        uint256 ro = F.mul(F.sub(F.add(aX, qX), c.c1), F.inv(F.sub(x, c.zeta)));
        ro = F.add(ro, F.mul(F.sub(F.mul(c.alphaW, aX), c.c2), F.inv(F.sub(x, c.zetaNext))));
        _acc(c, 13, g);

        return _fold(c, qi, index, ro, xf, xfInv, off);
    }

    /// FRI's query phase (`p3-fri` `verify_query`): fold from the reduced opening down to the
    /// final value, checking each layer's pair against its commitment.
    function _fold(Ctx memory c, uint256 qi, uint256 index, uint256 folded, uint256 xx, uint256 xxInv, uint256 off)
        internal
        view
        returns (uint256)
    {
        uint256 n = c.n;
        uint256 inv2 = (P + 1) / 2;
        for (uint256 i = 0; i < n; ++i) {
            uint256 g = gasleft();
            uint256 sib;
            assembly ("memory-safe") {
                sib := shr(128, calldataload(off))
            }
            if (!F.isCanonical(sib)) revert NonCanonical();
            off += 16;
            uint256 odd = index & 1;
            (uint256 e0, uint256 e1) = odd == 0 ? (folded, sib) : (sib, folded);
            bytes32 leaf;
            {
                uint256 s = c.scratch;
                assembly ("memory-safe") {
                    mstore(s, or(shl(128, e0), e1))
                    leaf := keccak256(s, 32)
                }
            }
            _acc(c, 14, g);
            g = gasleft();
            bytes32 root;
            (root, off) = _merkle(leaf, index >> 1, off, c.logMax - 1 - i);
            if (root != _cdWord(c.friOff + 32 * i)) revert FriFoldMismatch(qi, i);
            _acc(c, 15, g);
            g = gasleft();
            // folded = e0 + (beta - x0) (e1 - e0) / (x1 - x0); x0 = xx (even) or -xx (odd),
            // x1 - x0 = -2 xx (even) or 2 xx (odd).
            uint256 beta;
            {
                uint256 betas = c.betas;
                assembly ("memory-safe") {
                    beta := mload(add(betas, mul(i, 0x20)))
                }
            }
            uint256 x0 = odd == 0 ? xx : P - xx;
            uint256 invDx = mulmod(inv2, xxInv, P);
            if (odd == 0) invDx = (P - invDx) % P;
            folded = F.add(e0, F.mulBase(F.mul(F.sub(beta, F.fromBase(x0)), F.sub(e1, e0)), invDx));
            index >>= 1;
            xx = mulmod(xx, xx, P);
            xxInv = mulmod(xxInv, xxInv, P);
            _acc(c, 16, g);
        }
        if (folded != c.finalPoly) revert FinalPolyMismatch(qi);
        return off;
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
    // Helpers: Merkle paths, rows, the transcript
    // ---------------------------------------------------------------------------------------------

    /// Walks a Merkle path of `depth` siblings at `off`: keccak256(left || right) per level.
    function _merkle(bytes32 leaf, uint256 index, uint256 off, uint256 depth)
        internal
        pure
        returns (bytes32 node, uint256 end)
    {
        assembly ("memory-safe") {
            node := leaf
            end := add(off, mul(depth, 32))
            for {} lt(off, end) { off := add(off, 32) } {
                let sib := calldataload(off)
                switch and(index, 1)
                case 0 {
                    mstore(0x00, node)
                    mstore(0x20, sib)
                }
                default {
                    mstore(0x00, sib)
                    mstore(0x20, node)
                }
                node := keccak256(0x00, 0x40)
                index := shr(1, index)
            }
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
    function _dotRow(uint256 apows, uint256 first, uint256 off, uint256 count) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let s0 := 0
            let s1 := 0
            let s2 := 0
            let s3 := 0
            let a := add(apows, mul(first, 0x80))
            for { let k := 0 } lt(k, count) { k := add(k, 1) } {
                let v := shr(224, calldataload(add(off, mul(k, 4))))
                let p := add(a, mul(k, 0x80))
                s0 := add(s0, mul(v, mload(p)))
                s1 := add(s1, mul(v, mload(add(p, 0x20))))
                s2 := add(s2, mul(v, mload(add(p, 0x40))))
                s3 := add(s3, mul(v, mload(add(p, 0x60))))
            }
            r := or(or(shl(96, mod(s0, P)), shl(64, mod(s1, P))), or(shl(32, mod(s2, P)), mod(s3, P)))
        }
    }

    function _storeUnpacked(uint256 apows, uint256 k, uint256 e) internal pure {
        assembly ("memory-safe") {
            let p := add(apows, mul(k, 0x80))
            mstore(p, shr(96, e))
            mstore(add(p, 0x20), and(shr(64, e), 0xffffffff))
            mstore(add(p, 0x40), and(shr(32, e), 0xffffffff))
            mstore(add(p, 0x60), and(e, 0xffffffff))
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
