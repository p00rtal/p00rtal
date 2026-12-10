// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title ZcashHeaderCheck: the one-header check of a checkpoint dispute (post-quantum roadmap
/// v0.3, item A, first build; local testing stage).
/// @notice Given one serialized Zcash block header (1,487 bytes: the 140-byte header, the
/// solution's CompactSize prefix `fd 40 05`, the 1,344-byte Equihash(200,9) solution) and what the
/// bisection has agreed (the parent's hash, the nBits the difficulty rule expects at this height,
/// the network's PoWLimit), check on chain that:
///   1. the bytes parse strictly: exact length, canonical solution length prefix, version rule;
///   2. the header links to the agreed parent;
///   3. nBits is the expected value, decodes to a valid target, and the target is at most PoWLimit;
///   4. SHA-256d of the header, read as a little-endian integer, is at most the target;
///   5. the Equihash(200,9) solution is valid (BLAKE2b with "ZcashPoW" || n || k through the
///      EIP-152 precompile 0x09; collision, order and distinctness rules);
/// and return the header hash (internal byte order) with the fields the game keeps.
/// Hashes only: no curve, no proof, no trusted setup.
///
/// The rules follow zebrad's code, read from a local copy of the Zebra repository at zebrad
/// 7.0.0-rc.0 (commit 6cc6d360; our p00rpriv chain runs zebrad 7.1.0) and from the `equihash`
/// 0.3.0 crate Zebra pins (~/.cargo/registry/src/*/equihash-0.3.0). File:line citations below.
/// The differential corpus (scripts/pqv03/hdrref, contracts/test/zcash/ZcashHeaderCheck.t.sol,
/// docs/records/RECORD-pqv03-one-header-check-2026-12-05.md) compares it with a Rust reference
/// built on those sources, on real p00rpriv headers and on named mutations of them.
///
/// Left to the dispute game (TODO hooks, not checked here):
///   - TODO(game: difficulty): `expectedBits` must be ThresholdBits(height): the averaging window
///     (zebra-state/src/service/check/difficulty.rs:214, `expected_difficulty_threshold`, ZIP 208 /
///     ZIP 218 window of 17 or 102 blocks plus the 11-block median span, :25-66). The game derives it
///     from the agreed records of the window and passes it in.
///   - TODO(game: time): nTime > median-time-past of the 11 previous blocks, and nTime <= MTP + 90
///     min where enforced (zebra-state/src/service/check.rs:267-312). This library returns `time`.
///   - TODO(game: work): cumulative work = parent's + `work` (zebra-chain/src/work/difficulty.rs:
///     389-408; zebra caps a block's work at u128, unreachable for targets above 2^128).
///   - TODO(game: height): the height is the parent's + 1 (zebra-state/src/service/check.rs:242-254).
///   - TODO(game: commitments): opening the Ironwood root from the block commitments field (ZIP 221,
///     ZIP 244), for the checkpoint's own block.
library ZcashHeaderCheck {
    /// 4 + 32 + 32 + 32 + 4 + 4 + 32 + 3 + 1,344 (zebra-chain/src/block/serialize.rs:86-108).
    uint256 internal constant HEADER_LEN = 1487;
    /// The Equihash input: the header before the nonce (zebra-chain/src/work/equihash.rs:61).
    uint256 internal constant INPUT_LEN = 108;
    uint256 internal constant SOL_AT = 143;

    /// BLAKE2b IV XOR the parameter block (digest length 50, fanout 1, depth 1, personalization
    /// "ZcashPoW" || LE32(200) || LE32(9): equihash-0.3.0/src/verify.rs:119-128), as the
    /// precompile's little-endian h[0..8]. Written as literals inside the assembly below.
    bytes32 private constant H0A = 0x3ac9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5;
    bytes32 private constant H0B = 0xd182e6ad7f520e511f6c3e2b8c68059b31de2088c389ec48b1217e1310cde05b;

    error HeaderLength();
    error SolutionLengthPrefix();
    error Version();
    error ParentMismatch();
    error BitsNotExpected();
    error BitsInvalid();
    error BitsAbovePowLimit();
    error EquihashCollision();
    error EquihashOrder();
    error EquihashDuplicate();
    error Blake2fFailed();
    error TargetNotMet();

    struct Checked {
        /// SHA-256d of the header, internal byte order (the display hash is this reversed).
        bytes32 hash;
        uint32 time;
        uint32 bits;
        /// ToTarget(nBits).
        uint256 target;
        /// floor(2^256 / (target + 1)).
        uint256 work;
    }

    /// @param h the serialized header, exactly HEADER_LEN bytes.
    /// @param parent the agreed parent's hash, internal byte order.
    /// @param expectedBits the nBits the difficulty rule gives at this height (the game's hook).
    /// @param powLimit the network's target difficulty limit (p00rpriv: 2^252 - 1,
    ///        infra/zcash-private/config/zebrad.toml.tmpl:30; Mainnet 2^243 - 1, Testnet 2^251 - 1).
    /// Reverts with one of the errors above; the order is cheapest first, so a refusal never costs
    /// more than the acceptance of the header it was made from.
    function check(bytes calldata h, bytes32 parent, uint32 expectedBits, uint256 powLimit)
        internal
        view
        returns (Checked memory c)
    {
        // 1. Parse. Fixed length: zebrad reads exactly these fields (serialize.rs:86-108); a header
        //    handed to this check carries nothing after the solution (our framing; zebrad's stream
        //    parse leaves trailing bytes to the next message).
        if (h.length != HEADER_LEN) revert HeaderLength();
        uint256 off;
        assembly {
            off := h.offset
        }
        // The solution length is a CompactSize (compact_size.rs:339-363, canonical encodings only)
        // that must be 1,344 (equihash.rs:285-302, :97-114). 1,344 has one canonical encoding,
        // fd 40 05. A 36-byte Regtest solution parses in zebrad but fails Equihash(200,9)'s length
        // check (equihash-0.3.0/src/minimal.rs:130), and any other length fails the parse: either way
        // refused, here by the length and this prefix.
        uint256 prefix;
        assembly {
            prefix := shr(232, calldataload(add(off, 140)))
        }
        if (prefix != 0xfd4005) revert SolutionLengthPrefix();
        // Version: high bit clear and >= 4 (serialize.rs:36-62).
        uint256 version = _le32(off);
        if (version >> 31 != 0 || version < 4) revert Version();

        // 2. Linkage (contextual in zebrad: zebra-state/src/service/check.rs:395-410 walks the chain
        //    from `previous_block_hash`; here the bisection has agreed the parent).
        bytes32 prev;
        assembly {
            prev := calldataload(add(off, 4))
        }
        if (prev != parent) revert ParentMismatch();

        // 3. nBits: the expected value (zebra-state/src/service/check.rs:316-327), a valid target
        //    (difficulty.rs:186-249) at most PoWLimit (zebra-consensus/src/block/check.rs:69-96).
        c.bits = uint32(_le32(off + 104));
        if (c.bits != expectedBits) revert BitsNotExpected();
        c.target = toTarget(c.bits);
        if (c.target > powLimit) revert BitsAbovePowLimit();

        // 4. Difficulty filter: SHA-256d as a little-endian integer <= target
        //    (zebra-consensus/src/block/check.rs:105-133; difficulty.rs:438-440, :606-619). zebrad
        //    checks it before Equihash "to raise the threshold for attacks that use any other
        //    fields" (zebra-consensus/src/block.rs:376-381); here it is also the cheap check (about
        //    2 k gas against about 340 k), so a header that misses its target is refused cheaply.
        uint256 asInt;
        (c.hash, asInt) = _sha256d(off);
        if (asInt > c.target) revert TargetNotMet();

        // 5. Equihash(200,9) (zebra-chain/src/work/equihash.rs:73-93; zebra-consensus/src/block/
        //    check.rs:136-143).
        uint256 code = _equihash(off);
        if (code != 0) {
            if (code == 1) revert EquihashCollision();
            if (code == 2) revert EquihashOrder();
            if (code == 3) revert EquihashDuplicate();
            revert Blake2fFailed();
        }

        c.time = uint32(_le32(off + 100));
        // difficulty.rs:389-408: 2^256 / (t + 1) as ((2^256 - t - 1) / (t + 1)) + 1. t >= 1 here.
        c.work = (~c.target / (c.target + 1)) + 1;
    }

    /// ToTarget(nBits), exactly zebra's `CompactDifficulty::to_expanded`
    /// (zebra-chain/src/work/difficulty.rs:186-249): negative, zero and overflowing values revert.
    function toTarget(uint256 bits) internal pure returns (uint256) {
        if (bits & 0x00800000 != 0) revert BitsInvalid(); // sign bit (:198-200)
        uint256 m = bits & 0x007fffff;
        uint256 e3 = (bits >> 24) & 0xff; // exponent + 3 (OFFSET, :211)
        uint256 t;
        if (e3 >= 35) {
            revert BitsInvalid(); // e >= 32 (:221)
        } else if (e3 == 34) {
            if (m > 0xff) revert BitsInvalid(); // (:224-225)
            t = m << 248;
        } else if (e3 == 33) {
            if (m > 0xffff) revert BitsInvalid(); // (:226-227)
            t = m << 240;
        } else if (e3 < 3) {
            t = m >> (8 * (3 - e3)); // underflow (:232)
        } else {
            t = m << (8 * (e3 - 3));
        }
        if (t == 0) revert BitsInvalid(); // (:243-245)
        return t;
    }

    /// Equihash(200,9) over the header at calldata offset `off` (length and prefix already checked).
    /// Returns 0 when valid, 1 collision (any level, or a non-zero root), 2 order, 3 duplicate index,
    /// 4 precompile failure.
    ///
    /// Same verdict as equihash-0.3.0/src/verify.rs:208-255 (`tree_validator`, recursive), computed
    /// bottom-up and level by level:
    ///   - indices: 512 big-endian 21-bit fields (minimal.rs:127-148; 1,344 x 8 = 512 x 21, every bit
    ///     pattern is a valid encoding);
    ///   - leaf i: BLAKE2b-400 personalized "ZcashPoW"||LE32(200)||LE32(9) over header[0..108] ||
    ///     nonce || LE32(i / 2), bytes [(i % 2) * 25, +25) (verify.rs:21-30, :119-137), kept as a
    ///     200-bit integer: its ten 20-bit chunks are the expanded 3-byte digits of expand_array
    ///     (minimal.rs:50-93) without the zero padding;
    ///   - node at level l (0..8): XOR of its two children; the collision rule (verify.rs:139-145,
    ///     :158-160) says chunk l of the XOR is zero, and since chunks 0..l-1 were zeroed below, that
    ///     is XOR < 2^(180 - 20 l). The root rule (:233-238) adds chunk 9: the root XOR is 0;
    ///   - order (verify.rs:74-78, :161-162): refused when the right child's first index is below the
    ///     left's. Given valid children, a node's first index is its leftmost leaf's (from_children,
    ///     :34-52), so the rule compares idx[p] and idx[p + 2^l];
    ///   - distinctness (verify.rs:147-156, :163-164): pairwise across the two children of every
    ///     node, which over the whole tree is the same as all 512 indices distinct. Checked once,
    ///     after the tree, exactly: a 2^18-bit filter on each index's low 18 bits, and a scan of
    ///     the earlier indices only when the filter bit is already set (about 0.5 scans a real
    ///     solution: 153 of 411 p00rpriv headers had at least one). Reaching it needs every collision
    ///     and order rule to hold, so an input cannot pick many indices that share low bits without
    ///     solving Equihash for them. TODO(bound): the scan makes the worst case quadratic; a sort-
    ///     based check would bound it if the game needs a hard per-step ceiling.
    /// The tree is visited level by level with level 0 fused into the leaf loop; the first
    /// version (one Yul loop per level, a 1,024-slot open-addressing table) cost about 460 k gas.
    /// Every rule is a conjunction over the nodes, so the order the nodes are visited in does not
    /// change the verdict, only which rule a refused input is reported under.
    function _equihash(uint256 off) private view returns (uint256 code) {
        assembly ("memory-safe") {
            // Memory, as offsets from one base past the free memory pointer (scratch, not
            // reserved; nothing else runs meanwhile):
            //   base + 0x000   213-byte precompile input: rounds, h, m, t, f
            //   base + 0x100   64-byte precompile output
            //   base + 0x140   512 words: the indices
            //   base + 0x4140  256 words: the level-0 XORs, then each level's
            //   base + 0x6140  1,024 words: a 2^18-bit filter for the distinctness check

            // One leaf: BLAKE2b of the second block with LE32(idx / 2), digest bytes
            // [(idx % 2) * 25, +25) as a 200-bit integer. Only bytes 12..14 of the block change
            // (idx / 2 < 2^20, so byte 15 stays 0). Reverts (empty data) if the precompile fails.
            function leaf(base, idx) -> v {
                let g := shr(1, idx)
                mstore8(add(base, 80), g)
                mstore8(add(base, 81), shr(8, g))
                mstore8(add(base, 82), shr(16, g))
                if iszero(staticcall(gas(), 9, base, 213, add(base, 0x100), 64)) { revert(0, 0) }
                v := shr(56, mload(add(add(base, 0x100), mul(and(idx, 1), 25))))
            }

            // Indices, leaves and tree level 0 (each leaf pair). Returns 0, 1 (collision),
            // 2 (order) or 4 (the first block's precompile call failed).
            function leaves(base, hdr) -> c {
                // First block: header[0..128], t = 128, f = 0. The result h stays in place as the
                // chaining value for every leaf (outputs go to base + 0x100).
                mstore(base, shl(224, 12))
                mstore(add(base, 4), 0x3ac9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5) // H0A
                mstore(add(base, 36), 0xd182e6ad7f520e511f6c3e2b8c68059b31de2088c389ec48b1217e1310cde05b) // H0B
                calldatacopy(add(base, 68), hdr, 128)
                mstore(add(base, 196), shl(248, 128))
                if iszero(staticcall(gas(), 9, base, 213, add(base, 4), 64)) {
                    c := 4
                    leave
                }
                // Second (final) block: header[128..140] || LE32(i/2) || zeros, t = 144, f = 1.
                mstore(add(base, 68), and(calldataload(add(hdr, 128)), shl(160, 0xffffffffffffffffffffffff)))
                mstore(add(base, 100), 0)
                mstore(add(base, 132), 0)
                mstore(add(base, 164), 0)
                mstore(add(base, 196), shl(248, 144))
                mstore8(add(base, 212), 1)
                let sol := add(hdr, 143)
                let ip := add(base, 0x140)
                let vp := add(base, 0x4140)
                // indices 2k and 2k+1: 42 bits from bit 42k (1,344 x 8 = 10,752 bits), one load
                for { let bp := 0 } lt(bp, 10752) { bp := add(bp, 42) } {
                    let w := shl(and(bp, 7), calldataload(add(sol, shr(3, bp))))
                    let ia := shr(235, w)
                    let ib := and(shr(214, w), 0x1fffff)
                    mstore(ip, ia)
                    mstore(add(ip, 32), ib)
                    let x := xor(leaf(base, ia), leaf(base, ib))
                    // level 0: chunk 0 of the XOR is zero; then the order of the two leaves
                    if shr(180, x) {
                        c := 1
                        leave
                    }
                    if lt(ib, ia) {
                        c := 2
                        leave
                    }
                    mstore(vp, x)
                    ip := add(ip, 64)
                    vp := add(vp, 32)
                }
            }

            // The tree, levels 1 to 8, then the root. Returns 0, 1 (collision or non-zero root)
            // or 2 (order).
            function tree(base) -> c {
                let vals := add(base, 0x4140)
                for { let l := 1 } lt(l, 9) { l := add(l, 1) } {
                    let sh := sub(180, mul(20, l))
                    let half := shl(add(l, 5), 1) // bytes from a left subtree's first index to the right's
                    let stride := shl(1, half)
                    let lp := add(base, 0x140)
                    let q := vals
                    // the 512 >> (l + 1) pairs occupy 2^(14 - l) bytes
                    for { let p := vals } lt(p, add(vals, shl(sub(14, l), 1))) { p := add(p, 64) } {
                        let x := xor(mload(p), mload(add(p, 32)))
                        if shr(sh, x) {
                            c := 1
                            leave
                        }
                        if lt(mload(add(lp, half)), mload(lp)) {
                            c := 2
                            leave
                        }
                        mstore(q, x)
                        q := add(q, 32)
                        lp := add(lp, stride)
                    }
                }
                if mload(vals) { c := 1 }
            }

            // Distinctness, exact: a 2^18-bit filter on the low 18 bits of each index; when the
            // bit is already set, the index is compared with every earlier one (about half a scan
            // per solution, expected). Returns 0 or 3.
            function distinct(base) -> c {
                let ip := add(base, 0x140)
                let bm := add(base, 0x6140)
                calldatacopy(bm, calldatasize(), 0x8000) // zero the filter (copy past calldata)
                let end := add(ip, 0x4000)
                for { let p := ip } lt(p, end) { p := add(p, 32) } {
                    let idx := mload(p)
                    let wp := add(bm, shl(5, and(shr(8, idx), 0x3ff)))
                    let bit := shl(and(idx, 0xff), 1)
                    let wv := mload(wp)
                    if and(wv, bit) {
                        for { let q := ip } lt(q, p) { q := add(q, 32) } {
                            if eq(mload(q), idx) {
                                c := 3
                                leave
                            }
                        }
                    }
                    mstore(wp, or(wv, bit))
                }
            }

            let base := mload(0x40)
            code := leaves(base, off)
            if iszero(code) { code := tree(base) }
            if iszero(code) { code := distinct(base) }
        }
    }

    /// SHA-256d of the header (precompile 0x02, twice): the hash in internal byte order and as the
    /// little-endian integer the difficulty filter compares.
    function _sha256d(uint256 off) private view returns (bytes32 hash, uint256 asInt) {
        assembly ("memory-safe") {
            let fp := mload(0x40)
            calldatacopy(fp, off, 1487)
            if iszero(staticcall(gas(), 2, fp, 1487, fp, 32)) { revert(0, 0) }
            if iszero(staticcall(gas(), 2, fp, 32, fp, 32)) { revert(0, 0) }
            hash := mload(fp)
        }
        uint256 v = uint256(hash);
        v = ((v & 0xFF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00) >> 8)
            | ((v & 0x00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF) << 8);
        v = ((v & 0xFFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000) >> 16)
            | ((v & 0x0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF) << 16);
        v = ((v & 0xFFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000) >> 32)
            | ((v & 0x00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF) << 32);
        v = ((v & 0xFFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF0000000000000000) >> 64)
            | ((v & 0x0000000000000000FFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF) << 64);
        asInt = (v >> 128) | (v << 128);
    }

    function _le32(uint256 off) private pure returns (uint256 x) {
        assembly {
            let w := shr(224, calldataload(off))
            x := or(or(shr(24, w), and(shr(8, w), 0xff00)), or(and(shl(8, w), 0xff0000), and(shl(24, w), 0xff000000)))
        }
    }

    /// Equihash alone, for the differential corpus (the header's length and prefix are checked).
    function equihashOnly(bytes calldata h) internal view returns (uint256 code) {
        if (h.length != HEADER_LEN) revert HeaderLength();
        uint256 off;
        assembly {
            off := h.offset
        }
        return _equihash(off);
    }
}
