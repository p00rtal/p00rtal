// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {console2} from "forge-std/console2.sol";
import {PrivatePoolV2X} from "../../src/multichain/PrivatePoolV2X.sol";
import {MultichainBase} from "../multichain/MultichainBase.sol";

/// The P2 verifier's split entry points (the p00l's ABI) and its one-transaction check.
interface IP2 {
    function NUM_PUBLIC_VALUES() external view returns (uint256);
    function verifyPart1(bytes calldata part1, uint256[] calldata publicValues) external view returns (bytes memory state);
    function verifyPart2(bytes32 stateHash, bytes calldata state, bytes calldata part2, uint256[] calldata publicValues)
        external
        view;
}

/// The visitor-p00l audit's harness (AUDIT-ethskills-multichain-visitor-2026-12-08). AI pre-audit
/// hygiene, not a professional audit. Local testing only.
///
/// The multichain harness's hub-only topology (A = OP-like spoke, B = Arbitrum-like spoke, the
/// hub on the local L1), with the REAL `PoolStarkVerifierP2` in place of the mock split
/// verifier: it is deployed from the 308f9baa artifact (never compiled here; read-only copy at
/// `out/mcpilot/PoolStarkVerifierP2.json`, initcode hash pinned below) and its runtime code is
/// etched at the mock's address, which every p00l took as its immutable verifier.
///
/// The proofs come from `crates/p00r-pool-wasm` (`tests_mc.rs`, `mc_visitor_audit_fixture`):
/// two visitors (V1, V2) each deposit on A, each exits to B (real P2 exit proofs, both executed by
/// VISITOR), and each claims its route note on B under the carried root (real P2 claim proofs,
/// paid out to PAID1 / PAID2). The fixture is `test/fixtures/stark/mc-visitor/` (fixture.json and the calls, *.bin).
abstract contract VisitorBase is MultichainBase {
    address internal constant VISITOR = address(0xAA1AA);
    address internal constant PAID1 = address(0xBB1BB);
    address internal constant PAID2 = address(0xBB2BB);
    address internal constant MALLORY = address(0xbad);
    bytes32 internal constant P2_INITCODE_HASH = 0x113fa50f7108e42a63780740dddfb5c38c7c695687ace3200cae3d8e6669cd18;
    string internal constant DIR = "test/fixtures/stark/mc-visitor/";
    string internal constant FIX = "test/fixtures/stark/mc-visitor/fixture.json";

    uint256 internal constant P = 2013265921;

    IP2 internal p2;

    /// A spend's two calls, decoded.
    struct Spend {
        PrivatePoolV2X.TxArgs t1;
        PrivatePoolV2X.ExtHead h;
        PrivatePoolV2X.TxArgs t2;
        PrivatePoolV2X.ExtData e;
        PrivatePoolV2X.Exit x;
        bool isExit;
    }

    function _setUpVisitor() internal {
        _deployHubOnly();
        bytes memory init = vm.getCode("out/mcpilot/PoolStarkVerifierP2.json");
        assertEq(keccak256(init), P2_INITCODE_HASH, "the 308f9baa artifact");
        address real;
        assembly ("memory-safe") {
            real := create(0, add(init, 0x20), mload(init))
        }
        require(real != address(0), "P2 create");
        vm.etch(address(verifier), real.code);
        p2 = IP2(address(verifier));
        assertEq(p2.NUM_PUBLIC_VALUES(), 58);
    }

    /// Fixture inputs the Rust generator needs (run `test_dumpInputs` with -vv).
    function _dumpInputs() internal view {
        console2.log("chainA", A);
        console2.log("chainB", B);
        console2.log("poolA", address(pool[A]));
        console2.log("outboxA", address(outbox[A]));
        console2.log("poolB", address(pool[B]));
        console2.log("idA0", ids[A][0]);
        console2.log("idA1", ids[A][1]);
        console2.log("idB0", ids[B][0]);
        console2.log("VISITOR", VISITOR);
    }

    /// The fixture's small fields (read from disk at each use: nothing large in storage).
    function _fix() internal view returns (string memory) {
        return vm.readFile(FIX);
    }

    function _num(string memory k) internal view returns (uint256) {
        return vm.parseJsonUint(_fix(), k);
    }

    function _hex(string memory k) internal view returns (bytes memory) {
        return vm.parseJsonBytes(_fix(), k);
    }

    /// A spend's call `<key>.calldata<n>.bin` (`key` without the leading dot).
    function _calldata(string memory key, string memory n) internal view returns (bytes memory) {
        return vm.readFileBinary(string.concat(DIR, key, ".calldata", n, ".bin"));
    }

    /// The visitors' deposits on A (leaves 2 and 3, after the harness's two float deposits).
    function _visitorDeposits() internal {
        vm.chainId(A);
        string memory fix = _fix();
        uint96 amt = uint96(_num(".depositAmount"));
        vm.prank(HOLDER);
        tk[A][0].transfer(VISITOR, 2 * uint256(amt));
        vm.startPrank(VISITOR);
        tk[A][0].approve(address(pool[A]), type(uint256).max);
        pool[A].deposit(ids[A][0], amt, _num(".v1.p"), _hex(".v1.ct"));
        pool[A].deposit(ids[A][0], amt, _num(".v2.p"), _hex(".v2.ct"));
        vm.stopPrank();
        _collect();
    }

    function _slice(bytes memory b, uint256 from) internal pure returns (bytes memory r) {
        uint256 n = b.length - from;
        r = new bytes(n);
        assembly ("memory-safe") {
            mcopy(add(r, 0x20), add(add(b, 0x20), from), n)
        }
    }

    /// Decodes a spend's two calldatas (`calldata1`, `calldata2` of the wallet module).
    function _spendOf(string memory key) internal view returns (Spend memory s) {
        bytes memory c1 = _calldata(key, "1");
        bytes memory c2 = _calldata(key, "2");
        bytes4 sel1 = bytes4(c1);
        s.isExit = sel1 == PrivatePoolV2X.transactPart1Exit.selector;
        if (s.isExit) {
            (s.t1, s.h, s.x) = abi.decode(_slice(c1, 4), (PrivatePoolV2X.TxArgs, PrivatePoolV2X.ExtHead, PrivatePoolV2X.Exit));
            (s.t2, s.e,,) =
                abi.decode(_slice(c2, 4), (PrivatePoolV2X.TxArgs, PrivatePoolV2X.ExtData, PrivatePoolV2X.Exit, bytes));
        } else {
            require(sel1 == PrivatePoolV2X.transactPart1.selector, "selector");
            (s.t1, s.h) = abi.decode(_slice(c1, 4), (PrivatePoolV2X.TxArgs, PrivatePoolV2X.ExtHead));
            (s.t2, s.e,) = abi.decode(_slice(c2, 4), (PrivatePoolV2X.TxArgs, PrivatePoolV2X.ExtData, bytes));
        }
    }

    function _ext1(PrivatePoolV2X p, Spend memory s) internal view returns (uint256) {
        return s.isExit ? p.exitHashHead(s.h, s.x) : p.extHashHead(s.h);
    }

    function _ext2(PrivatePoolV2X p, Spend memory s) internal view returns (uint256) {
        return s.isExit ? p.exitHash(s.e, s.x) : p.extHash(s.e);
    }

    function _outs(PrivatePoolV2X.ExtHead memory h) internal pure returns (uint256 o0, uint256 o1) {
        o0 = uint256(h.withdraw0) + (h.feeSlot == 0 ? h.fee : 0);
        o1 = uint256(h.withdraw1) + (h.feeSlot == 1 ? h.fee : 0);
    }

    function _pv1(PrivatePoolV2X p, Spend memory s) internal view returns (uint256[] memory) {
        (uint256 o0, uint256 o1) = _outs(s.h);
        return p.publicValues(s.t1, o0, o1, _ext1(p, s));
    }

    function _pv2(PrivatePoolV2X p, Spend memory s) internal view returns (uint256[] memory) {
        (uint256 o0, uint256 o1) = _outs(_head(s.e));
        return p.publicValues(s.t2, o0, o1, _ext2(p, s));
    }

    /// The relayer's preflight (`part1State`, a view of `verifyPart1`).
    function _state(PrivatePoolV2X p, Spend memory s) internal view returns (bytes memory) {
        return p.part1State(s.t1, s.h, _ext1(p, s));
    }

    /// Part 1 from `sender`. Low-level so a fuzz case can see a revert.
    function _p1(PrivatePoolV2X p, Spend memory s, address sender) internal returns (bool ok) {
        vm.prank(sender);
        if (s.isExit) (ok,) = address(p).call(abi.encodeCall(p.transactPart1Exit, (s.t1, s.h, s.x)));
        else (ok,) = address(p).call(abi.encodeCall(p.transactPart1, (s.t1, s.h)));
    }

    /// Part 1 from `sender` with the preflight's state.
    function _part1(PrivatePoolV2X p, Spend memory s, address sender) internal returns (bool ok, bytes memory state) {
        state = _state(p, s);
        vm.prank(sender);
        if (s.isExit) (ok,) = address(p).call(abi.encodeCall(p.transactPart1Exit, (s.t1, s.h, s.x)));
        else (ok,) = address(p).call(abi.encodeCall(p.transactPart1, (s.t1, s.h)));
    }

    function _part2(PrivatePoolV2X p, Spend memory s, bytes memory state, address sender) internal returns (bool ok) {
        vm.prank(sender);
        if (s.isExit) (ok,) = address(p).call(abi.encodeCall(p.transactPart2Exit, (s.t2, s.e, s.x, state)));
        else (ok,) = address(p).call(abi.encodeCall(p.transactPart2, (s.t2, s.e, state)));
    }

    /// Both parts, honestly, from VISITOR; asserts both land.
    function _run(PrivatePoolV2X p, Spend memory s) internal {
        (bool ok, bytes memory state) = _part1(p, s, VISITOR);
        assertTrue(ok, "honest part 1");
        assertTrue(_part2(p, s, state, VISITOR), "honest part 2");
        _collect();
    }

    /// Both exits on A, the route root carried to B (A -> hub -> B), and the claim delay passed.
    function _landExitsAndCarry() internal {
        vm.chainId(A);
        _run(pool[A], _spendOf("e1"));
        _run(pool[A], _spendOf("e2"));
        _carry(A, B);
        vm.chainId(B);
        (,, uint64 at) = pool[B].currentForeignRoot(0);
        vm.warp(uint256(at) + CLAIM_WAIT);
    }

    /// A claim's TxArgs name the carried root's slot (`rootIndex` is not a public value).
    function _claimSpend(string memory key) internal view returns (Spend memory s) {
        s = _spendOf(key);
        (uint256 root, uint256 ri,) = pool[B].currentForeignRoot(0);
        assertEq(root, s.t1.root, "the carried root is the claim's");
        s.t1.rootIndex = ri;
        s.t2.rootIndex = ri;
    }

    // ------------------------------------------------------------------ mutations

    uint256 internal constant N_FIELDS = 22;

    /// A value different from `old` (and, for an address, nonzero).
    function _other(uint256 old, uint256 val, uint256 bits) internal pure returns (uint256 r) {
        uint256 mask = bits == 256 ? type(uint256).max : (uint256(1) << bits) - 1;
        r = val & mask;
        if (r == old) r = (old ^ 1) & mask;
    }

    /// Field `f` of a part's TxArgs, its ExtHead and the Exit tuple, changed to (something derived
    /// from) `val`. Fields 18..21 are the exit's; for a claim they wrap to 0..3. Time fields keep
    /// the window open so the change reaches the proof check. Returns the sender to use (the new
    /// executor when the executor changes).
    function _mutHead(
        PrivatePoolV2X.TxArgs memory t,
        PrivatePoolV2X.ExtHead memory h,
        PrivatePoolV2X.Exit memory x,
        bool isExit,
        uint256 f,
        uint256 val
    ) internal view returns (address sender) {
        sender = VISITOR;
        f = f % N_FIELDS;
        if (!isExit && f >= 18) f -= 18;
        if (f == 0) t.root = _other(t.root, val, 256);
        else if (f == 1) t.nullifiers[0] = _other(t.nullifiers[0], val, 256);
        else if (f == 2) t.nullifiers[1] = _other(t.nullifiers[1], val, 256);
        else if (f == 3) t.commitments[0] = _other(t.commitments[0], val, 256);
        else if (f == 4) t.commitments[1] = _other(t.commitments[1], val, 256);
        else if (f == 5) t.slotAssets[0] = uint32(_other(t.slotAssets[0], val, 32));
        else if (f == 6) t.slotAssets[1] = uint32(_other(t.slotAssets[1], val, 32));
        else if (f == 7) h.recipient = address(uint160(_other(uint160(h.recipient), val | 1, 160)));
        else if (f == 8) {
            h.executor = address(uint160(_other(uint160(h.executor), val | 1, 160)));
            sender = h.executor;
        } else if (f == 9) h.withdraw0 = uint96(_other(h.withdraw0, val, 40));
        else if (f == 10) h.withdraw1 = uint96(_other(h.withdraw1, val, 40));
        else if (f == 11) h.fee = uint96(_other(h.fee, val, 40));
        else if (f == 12) h.feeSlot = uint8(_other(h.feeSlot, val, 1));
        else if (f == 13) h.gasDrop = uint96(_other(h.gasDrop, val, 40));
        else if (f == 14) h.validAfter = uint64(_other(h.validAfter, val % (block.timestamp + 1), 64));
        else if (f == 15) h.deadline = uint64(_other(h.deadline, block.timestamp + 1 + val % (1 << 32), 64));
        else if (f == 16) h.ciphertextHash0 = bytes32(_other(uint256(h.ciphertextHash0), val, 256));
        else if (f == 17) h.ciphertextHash1 = bytes32(_other(uint256(h.ciphertextHash1), val, 256));
        else if (f == 18) x.destChainId = _other(x.destChainId, val, 256);
        else if (f == 19) x.destPool = address(uint160(_other(uint160(x.destPool), val | 1, 160)));
        else if (f == 20) x.pB = _other(x.pB, val, 256);
        else x.carryFee = uint96(_other(x.carryFee, val, 40));
    }

    /// As `_mutHead` on part 2's ExtData (a ciphertext change flips one byte of it).
    function _mutData(
        PrivatePoolV2X.TxArgs memory t,
        PrivatePoolV2X.ExtData memory e,
        PrivatePoolV2X.Exit memory x,
        bool isExit,
        uint256 f,
        uint256 val
    ) internal view returns (address sender) {
        f = f % N_FIELDS;
        if (!isExit && f >= 18) f -= 18;
        if (f == 16 || f == 17) {
            bytes memory c = f == 16 ? e.ciphertext0 : e.ciphertext1;
            uint256 pos = val % c.length;
            c[pos] = bytes1(uint8(c[pos]) ^ uint8(1 + (val >> 128) % 255));
            return VISITOR;
        }
        PrivatePoolV2X.ExtHead memory h = _head(e);
        sender = _mutHead(t, h, x, isExit, f, val);
        (e.recipient, e.executor, e.withdraw0, e.withdraw1, e.fee, e.feeSlot, e.gasDrop, e.validAfter, e.deadline) =
            (h.recipient, h.executor, h.withdraw0, h.withdraw1, h.fee, h.feeSlot, h.gasDrop, h.validAfter, h.deadline);
    }

    function _flip(bytes memory b, uint256 pos, uint256 x) internal pure returns (bytes memory r) {
        r = bytes.concat(b);
        pos = pos % r.length;
        r[pos] = bytes1(uint8(r[pos]) ^ uint8(1 + x % 255));
    }

    /// Word `w` (32-byte aligned, the last partial word included) replaced by `val` (changed).
    function _word(bytes memory b, uint256 w, uint256 val) internal pure returns (bytes memory r) {
        r = bytes.concat(b);
        uint256 nw = (r.length + 31) / 32;
        uint256 off = (w % nw) * 32;
        uint256 end = off + 32 > r.length ? r.length : off + 32;
        bool changed;
        for (uint256 i = off; i < end; ++i) {
            bytes1 nb = bytes1(uint8(val >> (8 * (31 - (i - off)))));
            if (nb != r[i]) changed = true;
            r[i] = nb;
        }
        if (!changed) r[off] = bytes1(uint8(r[off]) ^ 1);
    }
}
