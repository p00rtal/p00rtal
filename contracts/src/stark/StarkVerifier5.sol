// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {BabyBear5 as F} from "./BabyBear5.sol";

/// @title StarkVerifier5
/// @notice `StarkVerifier` (PQ9, local testing, unaudited) over BabyBear's degree-5 extension
/// x^5 - 2 instead of degree 4: configuration P2 of ROADMAP-post-quantum-v0.3 §4, for proofs made
/// by `crates/p00r-stark` built with its `ext5` feature. Hashes and field arithmetic only: no
/// pairing, no elliptic curve.
///
/// The protocol (FRI with DEEP out-of-domain sampling, as `p3-uni-stark` / `p3-fri` 0.4.3 with
/// `crates/p00r-stark`'s two transcript additions), the calldata format (v2: the header, one row
/// pair per distinct query index, one Merkle multi-proof per tree, a FRI sibling value only when
/// the pair's other position is not queried) and every check are `StarkVerifier`'s, in the same
/// order and with the same errors. What changes is the size of an extension element:
///
/// - 20 bytes in calldata and in the transcript (five big-endian u32 coefficients), packed in one
///   word as `BabyBear5` does (`c0 << 128 | c1 << 96 | c2 << 64 | c3 << 32 | c4`);
/// - an extension challenge is five base challenges (five squeezes);
/// - a quotient chunk is 5 base columns, and the zero-knowledge randomizer 5 columns;
/// - a FRI leaf hashes the pair's 10 coefficients (40 bytes);
/// - the lazy row and opening sums keep five coefficient sums in 85-bit lanes, three in one word
///   and two in a second (`_dotRow`, `_lazySum`), so a row value still costs two MULs.
///
/// `StarkVerifier.sol` is not changed by this contract: the degree-4 verifiers keep their
/// bytecode. Its notes hold here with 20-byte elements: what is unique in a proof (audit v0.12
/// R-C-L1: every word read as a field element is checked canonical, the row and salt words are
/// only hashed and reduced, so a prover may commit v + p in its own trees); zero-knowledge mode
/// (masked quotient chunks, a randomizer opened at zeta only, 4 salt words a leaf); and the
/// columns opened at zeta * g (the first `NEXT_WIDTH` committed columns, PQ13 saving F).
///
/// One AIR per deployed contract: a child contract fixes the trace width, the quotient degree,
/// the number of public values and the AIR id, and implements `_evalConstraints`. The FRI
/// parameters are immutables, never read from the proof.
abstract contract StarkVerifier5 {
    using F for uint256;

    uint256 internal constant P = 2013265921;
    /// Bytes of one extension element in calldata and in the transcript.
    uint256 internal constant EB = 20;
    /// Coefficients of one extension element.
    uint256 internal constant ED = 5;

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
    /// @notice Base columns of the quotient round: 5 per chunk, plus the randomizer's 5 in zk mode.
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

    /// `proofHash` is `keccak256(proof)`: a log of what was checked, not an identifier. The prover
    /// can make many valid proofs of one statement (fresh zk randomness, a new grinding witness,
    /// words sent as v + p, R-C-L1), so a consumer never uses it for replay protection (audit
    /// R-3 I-5); a p00l binds by its nullifiers.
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
        bytes32 traceRoot; // the trace commitment
        bytes32 quotRoot; // the quotient round's commitment
        uint256 friRoots; // memory: the n FRI commitments
        bytes32 seed; // the transcript's state after the grinding check: the query indices follow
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
        QUOTIENT_WIDTH = ED * (1 << (logQuotientDegree + (zk ? 1 : 0))) + (zk ? ED : 0);
        SALT_WORDS = zk ? 4 : 0;
        // zk: chunks of half the trace's height must exist.
        require(!zk || maxDegreeBits >= 1, "stark: zk shape");
    }

    /// @notice Verifies `proof` for `publicValues`; reverts with a named error if it does not hold.
    /// The height n is checked by `_checkDegree`: here any n in 1..MAX_DEGREE_BITS (audit v0.12
    /// R-C-I1, n is not a public value); a child that fixes its height overrides it, so every
    /// entry point pins it (as `PoolStarkVerifierP2` does, audit R-3 I-1).
    /// A forged proof is refused late, after up to about all of an honest verification's gas (the
    /// Merkle and FRI checks run last; audit R-3 I-2): whoever pays for someone else's proof
    /// simulates it first or has the submitter bond the gas.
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

    /// @dev The trace heights `n` (log2 of the rows) this verifier takes; a child whose AIR has one
    /// height overrides it to pin that height in every entry point (audit R-3 I-1).
    function _checkDegree(uint256 n) internal view virtual {
        if (n == 0 || n > MAX_DEGREE_BITS) revert InvalidProofShape();
    }

    /// @dev The constraints folded with powers of `alpha`, in the AIR's order: for each constraint
    /// c, acc = acc * alpha + c. `localOff` is the calldata offset of the out-of-domain section
    /// (packed extension elements of 20 bytes: the first NEXT_WIDTH committed columns at zeta,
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

    /// @dev Reads opened value `col` at `off` (an extension element, 20 bytes).
    function _opened(uint256 off, uint256 col) internal pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := shr(96, calldataload(add(off, mul(col, 20))))
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Verification
    // ---------------------------------------------------------------------------------------------

    function _verify(bytes calldata proof, uint256[] calldata publicValues) internal view returns (uint256) {
        (Ctx memory c, uint256 base) = _begin(proof, publicValues);
        if (proof.length != _proofLength(c) + c.queryOff - base) revert InvalidProofShape();
        _reducePrep(c, c.pcsAlpha);
        _queries(c);
        return c.n;
    }

    /// Everything before the queries: the header's shape, the transcript, the out-of-domain check,
    /// the FRI challenges, grinding and the query indices.
    function _begin(bytes calldata proof, uint256[] calldata publicValues) internal view returns (Ctx memory c, uint256 base) {
        if (publicValues.length != NUM_PUBLIC_VALUES) revert PublicValuesLength();
        c.qw = QUOTIENT_WIDTH;
        assembly ("memory-safe") {
            base := proof.offset
        }
        if (proof.length < 1) revert InvalidProofShape();
        c.n = uint8(proof[0]);
        _checkDegree(c.n);
        c.logMax = c.n + LOG_BLOWUP;
        c.oodOff = base + 65;
        c.friOff = c.oodOff + EB * (WIDTH + NEXT_WIDTH + c.qw);
        c.queryOff = c.friOff + 32 * c.n + EB + 4;
        // The header first (the transcript and the out-of-domain check read only it); the whole
        // length once the query indices, which fix it, are drawn, and before anything past the
        // header is read.
        if (proof.length < c.queryOff - base) revert InvalidProofShape();
        c.traceRoot = _cdWord(base + 1);
        c.quotRoot = _cdWord(base + 33);

        _init(c, publicValues);
        _commitPhase(c, base);
        _oodCheck(c, publicValues);
        _friChallenges(c);
    }

    // ---------------------------------------------------------------------------------------------
    // Two transactions (the P2 split, docs/MODEL-p2-tx-size-v0.1.md §7, option c)
    // ---------------------------------------------------------------------------------------------

    /// Words of the split state before the n FRI roots and the n betas (`_packState`).
    uint256 internal constant SPLIT_FIXED = 10;

    /// The state part 2 was given is not the one part 1 returned (its hash, its length, its height
    /// or its public values).
    error SplitStateMismatch();

    /// @notice Part 1 of a proof sent in two transactions: everything of `verify` but the upper
    /// half of the queries. The proof's distinct query indices, ascending (the same draw as in one
    /// transaction), are split at the median: the lower `u / 2` are opened here, against the
    /// trace and quotient roots, through every FRI round to the final value; the rest in
    /// `verifyPart2`. `part1` is the header, then the one-transaction format's query section for
    /// the lower indices alone (`crates/p00r-stark/src/calldata.rs`, `split_calldata_zk`).
    /// @return state What part 2 needs, `SPLIT_FIXED + 2 n` words: the transcript's state after
    /// grinding (the indices follow from it), n, keccak of the public values, the two roots, zeta,
    /// the PCS's batching challenge, the two constant sums of the reduced opening, the final value,
    /// the n FRI roots and the n betas. The caller keeps its hash and gives both to part 2.
    /// @dev The union of the two parts' checks is the one-transaction verifier's (every distinct
    /// index is opened in exactly one part, each against the same roots, betas and final value), so
    /// the soundness is the configuration's. Part 1 alone checks half the queries: the caller must
    /// not act on it beyond a bounded lock (PrivatePoolV2Split).
    function verifyPart1(bytes calldata part1, uint256[] calldata publicValues)
        external
        view
        returns (bytes memory state)
    {
        (Ctx memory c, uint256 base) = _begin(part1, publicValues);
        uint256 u = c.u;
        if (u < 2) revert InvalidProofShape();
        c.u = u / 2;
        if (part1.length != _proofLength(c) + c.queryOff - base) revert InvalidProofShape();
        _reducePrep(c, c.pcsAlpha);
        _queries(c);
        state = _packState(c, keccak256(abi.encodePacked(publicValues)));
    }

    /// @notice Part 2: the upper half of the queries, against the state part 1 returned. `stateHash`
    /// is keccak256 of that state as the caller stored it; `publicValues` must be part 1's.
    /// `part2` is the one-transaction format's query section for the upper indices alone (no
    /// header). Reverts with a named error if anything does not hold.
    /// @dev Only meaningful for a state that `verifyPart1` returned for this verifier: the caller
    /// binds the hash (a state made up by hand is checked against nothing but itself).
    function verifyPart2(bytes32 stateHash, bytes calldata state, bytes calldata part2, uint256[] calldata publicValues)
        external
        view
    {
        if (keccak256(state) != stateHash || state.length < 32 * SPLIT_FIXED) revert SplitStateMismatch();
        if (publicValues.length != NUM_PUBLIC_VALUES) revert PublicValuesLength();
        Ctx memory c;
        uint256 so;
        assembly ("memory-safe") {
            so := state.offset
        }
        c.n = uint256(_cdWord(so + 32));
        _checkDegree(c.n);
        uint256 n = c.n;
        if (state.length != 32 * (SPLIT_FIXED + 2 * n)) revert SplitStateMismatch();
        if (_cdWord(so + 64) != keccak256(abi.encodePacked(publicValues))) revert SplitStateMismatch();
        c.qw = QUOTIENT_WIDTH;
        c.logMax = n + LOG_BLOWUP;
        c.seed = _cdWord(so);
        c.traceRoot = _cdWord(so + 96);
        c.quotRoot = _cdWord(so + 128);
        c.zeta = uint256(_cdWord(so + 160));
        c.pcsAlpha = uint256(_cdWord(so + 192));
        c.c1 = uint256(_cdWord(so + 224));
        c.c2 = uint256(_cdWord(so + 256));
        c.finalPoly = uint256(_cdWord(so + 288));
        uint256 friRoots;
        uint256 betas;
        assembly ("memory-safe") {
            friRoots := mload(0x40)
            betas := add(friRoots, shl(5, n))
            mstore(0x40, add(betas, shl(5, n)))
            calldatacopy(friRoots, add(so, 320), shl(6, n))
        }
        c.friRoots = friRoots;
        c.betas = betas;
        _tables(c);
        c.zetaNext = F.mulBase(c.zeta, _gen(c, n));
        // The indices: the transcript from the stored state, as `_friChallenges` draws them.
        c.t = _tNew(0);
        bytes32 seed = c.seed;
        uint256 t = c.t;
        assembly ("memory-safe") {
            mstore(add(t, 0x20), seed)
        }
        _drawIndices(c);
        uint256 u = c.u;
        uint256 h = u / 2;
        c.indices += 32 * h;
        c.u = u - h;
        uint256 qo;
        assembly ("memory-safe") {
            qo := part2.offset
        }
        c.queryOff = qo;
        if (part2.length != _proofLength(c)) revert InvalidProofShape();
        _alphaPowers(c);
        _queries(c);
    }

    /// The split state (`verifyPart1`'s return), `SPLIT_FIXED + 2 n` words.
    function _packState(Ctx memory c, bytes32 pvHash) internal pure returns (bytes memory state) {
        uint256 n = c.n;
        state = new bytes(32 * (SPLIT_FIXED + 2 * n));
        uint256 friRoots = c.friRoots;
        uint256 betas = c.betas;
        bytes32 seed = c.seed;
        bytes32 tr = c.traceRoot;
        bytes32 qr = c.quotRoot;
        uint256 zeta = c.zeta;
        uint256 pa = c.pcsAlpha;
        uint256 c1 = c.c1;
        uint256 c2 = c.c2;
        uint256 fp = c.finalPoly;
        assembly ("memory-safe") {
            let p := add(state, 0x20)
            mstore(p, seed)
            mstore(add(p, 32), n)
            mstore(add(p, 64), pvHash)
            mstore(add(p, 96), tr)
            mstore(add(p, 128), qr)
            mstore(add(p, 160), zeta)
            mstore(add(p, 192), pa)
            mstore(add(p, 224), c1)
            mstore(add(p, 256), c2)
            mstore(add(p, 288), fp)
            mcopy(add(p, 320), friRoots, shl(5, n))
            mcopy(add(add(p, 320), shl(5, n)), betas, shl(5, n))
        }
    }

    /// The powers of the PCS's alpha `_reducePrep` stores (apows, the same packed layout), and
    /// alpha^R, without the opened values: part 2 has the sums c1 and c2 from part 1.
    function _alphaPowers(Ctx memory c) internal view {
        uint256 w = WIDTH;
        uint256 r = NEXT_WIDTH;
        uint256 nq = c.qw;
        uint256 a = c.pcsAlpha;
        uint256 apows;
        assembly ("memory-safe") {
            apows := mload(0x40)
            mstore(0x40, add(apows, mul(add(w, nq), 0x40)))
        }
        // k in [0, R) kept at apows[0, R); [R, 2R) not kept (alpha^2R = (alpha^R)^2); then
        // [2R, W + R + qw) kept at apows[R, W + qw): `_reducePrep`'s powers and layout.
        uint256 pw = _powers(F.ONE, a, r, apows);
        c.alphaR = pw;
        _powers(F.mul(pw, pw), a, w - r + nq, apows + 0x40 * r);
        c.apows = apows;
    }

    /// pw * a^k for k < count written at `store` in `_storePacked`'s layout (64 bytes each), as
    /// `_lazySum` writes them (the same products, reduced each step); returns pw * a^count.
    function _powers(uint256 pw, uint256 a, uint256 count, uint256 store) internal pure returns (uint256 next) {
        assembly ("memory-safe") {
            let a0 := shr(128, a)
            let a1 := and(shr(96, a), 0xffffffff)
            let a2 := and(shr(64, a), 0xffffffff)
            let a3 := and(shr(32, a), 0xffffffff)
            let a4 := and(a, 0xffffffff)
            for { let k := 0 } lt(k, count) { k := add(k, 1) } {
                let p := add(store, shl(6, k))
                let x0 := shr(128, pw)
                let x1 := and(shr(96, pw), 0xffffffff)
                let x2 := and(shr(64, pw), 0xffffffff)
                let x3 := and(shr(32, pw), 0xffffffff)
                let x4 := and(pw, 0xffffffff)
                mstore(p, or(or(shl(170, x0), shl(85, x1)), x2))
                mstore(add(p, 0x20), or(shl(85, x3), x4))
                // pw * a in F_p[x] / (x^5 - 2): u_k = sum_{i+j=k} x_i a_j + 2 sum_{i+j=k+5} x_i a_j
                let u0 := add(mul(x0, a0), shl(1, add(add(mul(x1, a4), mul(x2, a3)), add(mul(x3, a2), mul(x4, a1)))))
                let u1 := add(add(mul(x0, a1), mul(x1, a0)), shl(1, add(add(mul(x2, a4), mul(x3, a3)), mul(x4, a2))))
                let u2 := add(add(add(mul(x0, a2), mul(x1, a1)), mul(x2, a0)), shl(1, add(mul(x3, a4), mul(x4, a3))))
                let u3 := add(add(add(mul(x0, a3), mul(x1, a2)), add(mul(x2, a1), mul(x3, a0))), shl(1, mul(x4, a4)))
                let u4 := add(add(add(mul(x0, a4), mul(x1, a3)), add(mul(x2, a2), mul(x3, a1))), mul(x4, a0))
                pw := or(
                    or(shl(128, mod(u0, P)), shl(96, mod(u1, P))),
                    or(or(shl(64, mod(u2, P)), shl(32, mod(u3, P))), mod(u4, P))
                )
            }
            next := pw
        }
    }

    /// Transcript header, then alpha and zeta.
    function _init(Ctx memory c, uint256[] calldata publicValues) internal view {
        // Pending bytes at most: header 24 + 4 per public value, or the opened values, plus a root.
        uint256 cap = 24 + 4 * publicValues.length + EB * (WIDTH + NEXT_WIDTH + c.qw) + 128;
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
        _tables(c);
    }

    /// Two-adic generators and their inverses, 0..27, and the row buffer.
    function _tables(Ctx memory c) internal view {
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
        _tCd(c.t, c.oodOff, EB * count);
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
            c.oodOff, c.oodOff + EB * NEXT_WIDTH, publicValues, isFirst, isLast, isTransition, alpha
        );
        uint256 quotient = _quotientAtZeta(c);
        if (folded != F.mul(quotient, zH) || zH == 0) revert OodEvaluationMismatch();
    }

    /// sum_i L_i(zeta) * sum_e x^e q_{i,e}(zeta), as `p3-uni-stark` recombines the quotient chunks
    /// (and `crates/p00r-stark/src/zk.rs` the masked ones); `StarkVerifier._quotientAtZeta` with 5
    /// coefficients a chunk. C = 2^LOG_NUM_CHUNKS chunks on the cosets D_j of size
    /// m = 2^(n + LOG_QUOTIENT_DEGREE - LOG_NUM_CHUNKS), shifts s_j = 31 w_Q^j;
    /// L_i(zeta) = prod_{j != i} V_j(zeta) / prod_{j != i} V_j(s_i), V_j(x) = (x / s_j)^m - 1.
    /// V_j(zeta) = u w^-j - 1 with u = (zeta / 31)^m and w = w_Q^m a primitive C-th root of unity;
    /// V_j(s_i) = w^(i - j) - 1, so every denominator is prod_{k=1}^{C-1} (w^k - 1) = (-1)^(C-1) C.
    function _quotientAtZeta(Ctx memory c) internal view returns (uint256 q) {
        uint256 qOff = c.oodOff + EB * (WIDTH + NEXT_WIDTH);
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
            for (uint256 e = 0; e < ED; ++e) {
                chunk = F.add(chunk, F.mulMonomial(_opened(qOff, ED * i + e), e));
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
        uint256 friRoots;
        uint256 friOff = c.friOff;
        assembly ("memory-safe") {
            betas := mload(0x40)
            friRoots := add(betas, mul(n, 0x20))
            mstore(0x40, add(friRoots, mul(n, 0x20)))
            calldatacopy(friRoots, friOff, mul(n, 0x20))
        }
        for (uint256 i = 0; i < n; ++i) {
            _tCd(c.t, c.friOff + 32 * i, 32);
            uint256 beta = _tExt(c.t);
            assembly ("memory-safe") {
                mstore(add(betas, mul(i, 0x20)), beta)
            }
        }
        c.betas = betas;
        c.friRoots = friRoots;
        uint256 finalOff = c.friOff + 32 * n;
        uint256 fp;
        uint256 pow;
        assembly ("memory-safe") {
            fp := shr(96, calldataload(finalOff))
            pow := shr(224, calldataload(add(finalOff, 20)))
        }
        if (!F.isCanonical(fp) || pow >= P) revert NonCanonical();
        c.finalPoly = fp;
        _tCd(c.t, finalOff, EB);
        _tU32(c.t, pow);
        if (_tBits(c.t, POW_BITS) != 0) revert InvalidPowWitness();
        uint256 t = c.t;
        bytes32 seed;
        assembly ("memory-safe") {
            seed := mload(add(t, 0x20))
        }
        c.seed = seed;
        _drawIndices(c);
    }

    /// The query indices from the transcript as it stands after grinding (state only, nothing
    /// pending: `c.seed`).
    function _drawIndices(Ctx memory c) internal view {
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
    /// the two input multi-proofs, and per FRI round its sibling values (20 bytes each) and its
    /// multi-proof. With S_L the distinct `index >> L` (`crates/p00r-stark/src/multiproof.rs`),
    /// level L of the index tree sends s_L = 2 |S_{L+1}| - |S_L| siblings; FRI round i's pairs are
    /// S_{i+1}, so it sends s_i sibling values and the s_L of the levels L > i as nodes.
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
                if lt(l, n) { len := add(len, add(mul(20, s), shl(5, tail))) }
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
        (c2, pw) = _lazySum(c.oodOff + EB * r, r, pw, pcsAlpha, 0);
        // k in [2R, W + R + qw): the other columns, then the quotient round, at zeta; powers
        // kept at apows[R, W + qw)
        (s, pw) = _lazySum(c.oodOff + 2 * EB * r, w - r + nq, pw, pcsAlpha, apows + 0x40 * r);
        c.c1 = F.add(c1, s);
        c.c2 = c2;
        c.apows = apows;
    }

    /// sum_{k < count} pw_k * y_k with pw_k = pw * a^k and y_k the extension element at
    /// `off + 20 k`; returns the sum (canonical) and pw * a^count. If `store` != 0, pw_k is
    /// written there in the two-word packed layout of `_dotRow` (`_storePacked`, 64 bytes each).
    ///
    /// Lazy reduction: the five coefficient sums u0..u4 of the extension product are accumulated
    /// as plain integers in 85-bit lanes (u0 << 170 | u1 << 85 | u2 and u3 << 85 | u4) and reduced
    /// mod p once, after the loop: the same integers, so the same result as reducing every term.
    /// Bound (no overflow): every coefficient of pw_k is canonical (< p < 2^31, reduced each step)
    /// and every y_k coefficient is < 2^32 (20 bytes split in 32-bit words; they are also checked
    /// canonical in `_commitPhase`, but the bound does not need it). One term adds to u0 at most
    /// a0 y0 + 2 (a1 y4 + a2 y3 + a3 y2 + a4 y1), 9 products, and less to the others; each product
    /// is < 2^31 * 2^32 = 2^63, so one term adds < 9 * 2^63 < 2^67 to a lane. A lane stays below
    /// 2^85 (no carry into the next; the top lane, bits 170..255, does not pass 2^255) for any
    /// count < 2^18; the pool has at most 393 + 115 + 85 = 593 terms in all.
    function _lazySum(uint256 off, uint256 count, uint256 pw, uint256 a, uint256 store)
        internal
        pure
        returns (uint256 sum, uint256 next)
    {
        assembly ("memory-safe") {
            // The unreduced extension product x * y: (u0 << 170 | u1 << 85 | u2, u3 << 85 | u4).
            function lazyMul(x, y) -> tA, tB {
                let x0 := shr(128, x)
                let x1 := and(shr(96, x), 0xffffffff)
                let x2 := and(shr(64, x), 0xffffffff)
                let x3 := and(shr(32, x), 0xffffffff)
                let x4 := and(x, 0xffffffff)
                let y0 := shr(128, y)
                let y1 := and(shr(96, y), 0xffffffff)
                let y2 := and(shr(64, y), 0xffffffff)
                let y3 := and(shr(32, y), 0xffffffff)
                let y4 := and(y, 0xffffffff)
                tA := shl(170, add(mul(x0, y0), shl(1, add(add(mul(x1, y4), mul(x2, y3)), add(mul(x3, y2), mul(x4, y1))))))
                tA := or(tA, shl(85, add(add(mul(x0, y1), mul(x1, y0)), shl(1, add(add(mul(x2, y4), mul(x3, y3)), mul(x4, y2))))))
                tA := or(tA, add(add(add(mul(x0, y2), mul(x1, y1)), mul(x2, y0)), shl(1, add(mul(x3, y4), mul(x4, y3)))))
                tB := shl(85, add(add(add(mul(x0, y3), mul(x1, y2)), add(mul(x2, y1), mul(x3, y0))), shl(1, mul(x4, y4))))
                tB := or(tB, add(add(add(mul(x0, y4), mul(x1, y3)), add(mul(x2, y2), mul(x3, y1))), mul(x4, y0)))
            }
            // Split the 85-bit lanes of (A, B) and reduce: the packed extension element.
            function reduceLanes(sA, sB) -> r {
                let m := 0x1fffffffffffffffffffff
                r := or(
                    or(shl(128, mod(shr(170, sA), P)), shl(96, mod(and(shr(85, sA), m), P))),
                    or(or(shl(64, mod(and(sA, m), P)), shl(32, mod(shr(85, sB), P))), mod(and(sB, m), P))
                )
            }
            let uA := 0
            let uB := 0
            for { let k := 0 } lt(k, count) { k := add(k, 1) } {
                let tA, tB := lazyMul(pw, shr(96, calldataload(add(off, mul(20, k)))))
                uA := add(uA, tA)
                uB := add(uB, tB)
                if store {
                    // _storePacked's layout
                    let p := add(store, shl(6, k))
                    mstore(p, or(or(shl(170, shr(128, pw)), shl(85, and(shr(96, pw), 0xffffffff))), and(shr(64, pw), 0xffffffff)))
                    mstore(add(p, 0x20), or(shl(85, and(shr(32, pw), 0xffffffff)), and(pw, 0xffffffff)))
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
        if (root != c.traceRoot) revert QueryOpeningMismatch(0);
        (root, off) = _mroot(mq, u, off, c.logMax);
        if (root != c.quotRoot) revert QueryOpeningMismatch(1);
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
                        sib := shr(96, calldataload(off))
                    }
                    if (!F.isCanonical(sib)) revert NonCanonical();
                    off += EB;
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
                    // The leaf: e0's 20 bytes then e1's, 40 bytes in the scratch space.
                    mstore(0x00, or(shl(96, e0), shr(64, e1)))
                    mstore(0x20, shl(192, e1))
                    let leaf := keccak256(0x00, 40)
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
            bytes32 want;
            {
                uint256 friRoots = c.friRoots;
                assembly ("memory-safe") {
                    want := mload(add(friRoots, shl(5, i)))
                }
            }
            if (root != want) revert FriFoldMismatch(i);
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
    /// Leaves and inner nodes share keccak256 with no domain tag (audit R-3 I-3): safe because the
    /// depth is fixed by the transcript (`logMax`, `logMax - 1 - i`), so a node never stands in
    /// for a leaf; today no leaf is 64 bytes long either (trace 1,588 B, quotient 356 B, FRI pair
    /// 40 B). A degree-8 extension would make a FRI pair 64 bytes: keep the depth fixed, or tag
    /// leaves on both sides together.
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
    /// Packed powers: each power is two words, (c0 << 170 | c1 << 85 | c2) and (c3 << 85 | c4)
    /// (`_storePacked`), so one MUL multiplies three coefficients by the row value and a second
    /// the other two, and two ADDs accumulate all five, in 85-bit lanes; the lanes are split and
    /// reduced once, after the loop. The sums are the same integers as five separate accumulators.
    ///
    /// Bound (no lane carries into the next, the top lane does not pass 2^255): the row values are
    /// NOT checked canonical (they are only hashed into the Merkle leaf and reduced here; a prover
    /// may commit v + p for v, audit v0.12 R-C-L1), so each is taken as any 32-bit word, < 2^32;
    /// every power coefficient is canonical, < p < 2^31. A product is < 2^63 and a lane's sum
    /// after `count` terms is < count * 2^63, below 2^85 for any count < 2^22.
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
            let m := 0x1fffffffffffffffffffff
            r := or(
                or(shl(128, mod(shr(170, sA), P)), shl(96, mod(and(shr(85, sA), m), P))),
                or(or(shl(64, mod(and(sA, m), P)), shl(32, mod(shr(85, sB), P))), mod(and(sB, m), P))
            )
        }
    }

    /// The packed layout `_dotRow` reads: power `k` at apows + 64 k as (c0 << 170 | c1 << 85 | c2),
    /// then (c3 << 85 | c4). Written by `_lazySum`; kept here as the layout's reference.
    function _storePacked(uint256 apows, uint256 k, uint256 e) internal pure {
        assembly ("memory-safe") {
            let p := add(apows, shl(6, k))
            mstore(p, or(or(shl(170, shr(128, e)), shl(85, and(shr(96, e), 0xffffffff))), and(shr(64, e), 0xffffffff)))
            mstore(add(p, 0x20), or(shl(85, and(shr(32, e), 0xffffffff)), and(e, 0xffffffff)))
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

    /// An extension challenge: five base challenges, coefficient 0 first.
    function _tExt(uint256 t) internal pure returns (uint256) {
        uint256 a0 = _tBase(t);
        uint256 a1 = _tBase(t);
        uint256 a2 = _tBase(t);
        uint256 a3 = _tBase(t);
        uint256 a4 = _tBase(t);
        return (a0 << 128) | (a1 << 96) | (a2 << 64) | (a3 << 32) | a4;
    }

    function _tBits(uint256 t, uint256 bits) internal pure returns (uint256) {
        return _tSqueeze(t) & ((1 << bits) - 1);
    }
}
