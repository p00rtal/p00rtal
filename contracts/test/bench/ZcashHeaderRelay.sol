// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

// Gas bench only, not production code (unoptimized, unaudited): a full Zcash header relay on the
// EVM, Equihash(200,9) through the BLAKE2b precompile (EIP-152, 0x09), then SHA-256d, target,
// parent link, cumulative work and the most-work tip. Moved here from the research harness of
// an internal record (Appendix A); the DigiShield and MTP probe
// and the Bitcoin and PTLC probes stayed in the research notes.

library Equihash200_9 {
    // BLAKE2b IV xor param block (digest 50, fanout 1, depth 1, personal "ZcashPoW"||LE32(200)||LE32(9)), LE bytes
    bytes32 constant H0A = 0x3ac9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5;
    bytes32 constant H0B = 0xd182e6ad7f520e511f6c3e2b8c68059b31de2088c389ec48b1217e1310cde05b;

    /// Verifies the Equihash solution of the 1,487-byte header at calldata offset `off`. Reverts on failure.
    function verify(uint256 off) internal view {
        assembly {
            if iszero(eq(shr(232, calldataload(add(off, 140))), 0xfd4005)) {
                mstore(0, 1)
                revert(0, 32)
            }
            let fp := mload(0x40)
            let inp := fp
            let out := add(fp, 0x100)
            let mid := add(fp, 0x140)
            let vals := add(fp, 0x180)
            let firsts := add(vals, 0x4000)
            let tbl := add(firsts, 0x4000)
            mstore(0x40, add(tbl, 0x8000))
            // first block: header[0..128], t = 128, f = 0
            mstore(inp, shl(224, 12))
            mstore(add(inp, 4), H0A)
            mstore(add(inp, 36), H0B)
            calldatacopy(add(inp, 68), off, 128)
            mstore(add(inp, 196), shl(248, 128))
            if iszero(staticcall(gas(), 9, inp, 213, add(inp, 4), 64)) {
                mstore(0, 2)
                revert(0, 32)
            }
            mstore(mid, mload(add(inp, 4)))
            mstore(add(mid, 32), mload(add(inp, 36)))
            // final block template: header[128..140] || LE32(g) || 0..., t = 144, f = 1
            let w0 := and(calldataload(add(off, 128)), shl(160, 0xffffffffffffffffffffffff))
            mstore(add(inp, 100), 0)
            mstore(add(inp, 132), 0)
            mstore(add(inp, 164), 0)
            mstore(add(inp, 196), shl(248, 144))
            mstore8(add(inp, 212), 1)
            let sol := add(off, 143)
            for { let j := 0 } lt(j, 512) { j := add(j, 1) } {
                let bp := mul(j, 21)
                let idx := and(shr(sub(235, and(bp, 7)), calldataload(add(sol, shr(3, bp)))), 0x1fffff)
                // distinct indices: open addressing over 1,024 slots
                let key := add(idx, 1)
                let s := and(idx, 1023)
                for {} 1 {} {
                    let slot := add(tbl, shl(5, s))
                    let e := mload(slot)
                    if iszero(e) {
                        mstore(slot, key)
                        break
                    }
                    if eq(e, key) {
                        mstore(0, 3)
                        revert(0, 32)
                    }
                    s := and(add(s, 1), 1023)
                }
                let g := shr(1, idx)
                let gle := or(or(shl(152, and(g, 0xff)), shl(144, and(shr(8, g), 0xff))), shl(136, shr(16, g)))
                mstore(add(inp, 68), or(w0, gle))
                mstore(add(inp, 4), mload(mid))
                mstore(add(inp, 36), mload(add(mid, 32)))
                pop(staticcall(gas(), 9, inp, 213, out, 64))
                let hv := and(mload(add(out, mul(and(idx, 1), 25))), not(0xffffffffffffff))
                mstore(add(vals, shl(5, j)), hv)
                mstore(add(firsts, shl(5, j)), idx)
            }
            let len := 512
            for { let r := 1 } lt(r, 10) { r := add(r, 1) } {
                let half := shr(1, len)
                let sh := sub(256, mul(r, 20))
                if eq(r, 9) { sh := 56 }
                for { let a := 0 } lt(a, half) { a := add(a, 1) } {
                    let p := add(vals, shl(6, a))
                    let z := xor(mload(p), mload(add(p, 32)))
                    if shr(sh, z) {
                        mstore(0, 4)
                        revert(0, 32)
                    }
                    let q := add(firsts, shl(6, a))
                    let f0 := mload(q)
                    if iszero(lt(f0, mload(add(q, 32)))) {
                        mstore(0, 5)
                        revert(0, 32)
                    }
                    mstore(add(vals, shl(5, a)), z)
                    mstore(add(firsts, shl(5, a)), f0)
                }
                len := half
            }
        }
    }
}

library HeaderUtil {
    /// sha256d over calldata [off, off+len), returned as the little-endian integer (Bitcoin/Zcash block hash order).
    function sha256dLE(uint256 off, uint256 len) internal view returns (bytes32 h, uint256 asInt) {
        assembly {
            let fp := mload(0x40)
            calldatacopy(fp, off, len)
            if iszero(staticcall(gas(), 2, fp, len, fp, 32)) { revert(0, 0) }
            if iszero(staticcall(gas(), 2, fp, 32, fp, 32)) { revert(0, 0) }
            h := mload(fp)
        }
        // byte-reverse
        uint256 v = uint256(h);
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

    function le32(uint256 off) internal pure returns (uint256 x) {
        assembly {
            let w := shr(224, calldataload(off))
            x := or(or(shr(24, w), and(shr(8, w), 0xff00)), or(and(shl(8, w), 0xff0000), and(shl(24, w), 0xff000000)))
        }
    }

    function target(uint256 bits) internal pure returns (uint256) {
        uint256 e = bits >> 24;
        uint256 m = bits & 0xffffff;
        return e <= 3 ? m >> (8 * (3 - e)) : m << (8 * (e - 3));
    }

    function work(uint256 t) internal pure returns (uint256) {
        return (~t / (t + 1)) + 1;
    }
}

/// Zcash full-header relay core: Equihash + sha256d + target + parent link + cumulative work + most-work tip.
/// (The DigiShield difficulty check and MTP are measured separately in DaaProbe.)
contract ZcashRelayProbe {
    mapping(bytes32 => uint256) public rec; // height(32) | time(32) | bits(32) | work(160)
    bytes32 public tip;

    constructor(bytes32 seedHash, uint256 seedRec) {
        rec[seedHash] = seedRec;
        tip = seedHash;
    }

    function submit(bytes calldata hdr) external {
        require(hdr.length == 1487);
        uint256 off;
        assembly { off := hdr.offset }
        Equihash200_9.verify(off);
        _link(off);
    }

    /// Same relay without Equihash (to isolate its cost).
    function submitNoPow(bytes calldata hdr) external {
        require(hdr.length == 1487);
        uint256 off;
        assembly { off := hdr.offset }
        _link(off);
    }

    function _link(uint256 off) internal {
        (bytes32 h, uint256 hi) = HeaderUtil.sha256dLE(off, 1487);
        bytes32 prev;
        assembly { prev := calldataload(add(off, 4)) }
        uint256 p = rec[prev];
        require(p != 0, "parent");
        require(rec[h] == 0, "dup");
        uint256 bits = HeaderUtil.le32(off + 104);
        uint256 t = HeaderUtil.target(bits);
        require(hi <= t, "pow");
        uint256 w = (p & ((1 << 160) - 1)) + HeaderUtil.work(t);
        uint256 r = (((p >> 224) + 1) << 224) | (HeaderUtil.le32(off + 100) << 192) | (bits << 160) | w;
        rec[h] = r;
        if (w > (rec[tip] & ((1 << 160) - 1))) tip = h;
    }
}
