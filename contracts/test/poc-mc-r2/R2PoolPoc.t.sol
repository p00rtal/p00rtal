// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {PrivatePoolV2X} from "../../src/multichain/PrivatePoolV2X.sol";
import {P00lOutbox} from "../../src/multichain/P00lOutbox.sol";
import {MultichainBase} from "../multichain/MultichainBase.sol";

/// A gas-drop recipient whose owner can make it refuse ETH after the relayer simulated part 2.
contract ToggleRecipient {
    bool public refuse;

    function set(bool r) external {
        refuse = r;
    }

    receive() external payable {
        if (refuse) revert("no");
    }
}

/// Audit R-2 (ethskills pre-audit hygiene, local testing): PoCs for PrivatePoolV2X.
/// Run: FOUNDRY_PROFILE=multichain FOUNDRY_TEST=test/poc-mc-r2 forge test --match-path test/poc-mc-r2/R2PoolPoc.t.sol
contract R2PoolPocTest is MultichainBase {
    function setUp() public {
        _deployAll();
    }

    // ------------------------------------------------------------------ helpers

    /// Whether any slot of route `route`'s foreign ring on `c` holds a root a claim may use now.
    function _anyClaimable(uint256 c, uint8 route) internal view returns (bool) {
        PrivatePoolV2X p = pool[c];
        for (uint256 s; s < 64; ++s) {
            uint256 r = p.foreignRoots(route, s);
            uint64 at = p.foreignAt(route, s);
            if (r != 0 && vm.getBlockTimestamp() >= uint256(at) + CLAIM_DELAY) return true;
        }
        return false;
    }

    function _claimPart1(uint256 c, uint256 root, uint256 ri) internal {
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, 0);
        t.proof = abi.encode("claim", ++ctr);
        vm.prank(RELAYER);
        pool[c].transactPart1(t, _head(_ext(address(0), 0, 0)));
    }

    // ------------------------------------------------------------------ R2-01: ring starvation

    /// R2-01 (inbox view): 64 accepted roots inside one claim delay evict every root before it is
    /// old enough; while that rate holds, no claim on the route can begin.
    function test_R2_01_foreignRingStarvesClaims() public {
        vm.chainId(A);
        uint8 route = _rt(A, L1);
        // The victim's route note is in root 1000 (leafCount 1).
        vm.prank(address(inbox[A]));
        pool[A].recordForeignRoot(route, 1000, 1);
        (, uint256 victimRi,) = pool[A].currentForeignRoot(route);
        // One new root every 9 s (600 s / 64 = 9.375 s), for 20 claim delays.
        uint256 rounds = 64 * 20;
        for (uint256 k = 1; k <= rounds; ++k) {
            vm.warp(vm.getBlockTimestamp() + 9);
            vm.prank(address(inbox[A]));
            pool[A].recordForeignRoot(route, 1000 + k, uint64(1 + k));
            assertFalse(_anyClaimable(A, route), "a ring root became claimable");
        }
        // The victim's root is gone; the newest (which covers the note) is too young.
        vm.expectRevert(PrivatePoolV2X.UnknownRoot.selector);
        this.claimPart1Ext(A, 1000, victimRi);
        (uint256 root, uint256 ri,) = pool[A].currentForeignRoot(route);
        vm.expectRevert(PrivatePoolV2X.RootTooYoung.selector);
        this.claimPart1Ext(A, root, ri);
        // Oldest slot still in the ring: too young as well.
        uint256 oldestSlot = (pool[A].foreignSeq(route) + 1) % 64;
        uint256 oldest = pool[A].foreignRoots(route, oldestSlot);
        uint256 oldestRi = pool[A].FOREIGN_FLAG() | (uint256(route) << 128) | oldestSlot;
        vm.expectRevert(PrivatePoolV2X.RootTooYoung.selector);
        this.claimPart1Ext(A, oldest, oldestRi);
        emit log_named_uint("claim delays starved", rounds / 64);
        // The attack stops: 600 s later the newest root is claimable.
        vm.warp(vm.getBlockTimestamp() + CLAIM_DELAY);
        _claimPart1(A, root, ri);
    }

    function claimPart1Ext(uint256 c, uint256 root, uint256 ri) external {
        _claimPart1(c, root, ri);
    }

    /// R2-01 (end to end): real exits L1 -> A of the smallest denomination, each pushed and
    /// delivered, 9 s apart: the route's ring on A never holds a claimable root.
    function test_R2_01_realExitsStarveClaims() public {
        uint8 route = _rt(A, L1);
        // The victim exits first.
        _exit(L1, A, 0, D0b, 0, 0);
        _carry(L1, A);
        uint256 victimRoot = outbox[L1].rootOf(A);
        (, uint256 victimRi,) = pool[A].currentForeignRoot(route);
        // The griefer: 130 exits of D0a (1 unit), each its own root (two claim delays).
        for (uint256 k; k < 130; ++k) {
            vm.warp(vm.getBlockTimestamp() + 9);
            _exit(L1, A, 0, D0a, 0, 0);
            _carry(L1, A);
            assertFalse(_anyClaimable(A, route), "a ring root became claimable");
        }
        assertEq(pool[A].foreignSeq(route), 131, "131 roots accepted");
        vm.chainId(A);
        vm.expectRevert(PrivatePoolV2X.UnknownRoot.selector);
        this.claimPart1Ext(A, victimRoot, victimRi);
        (uint256 root, uint256 ri,) = pool[A].currentForeignRoot(route);
        vm.expectRevert(PrivatePoolV2X.RootTooYoung.selector);
        this.claimPart1Ext(A, root, ri);
    }

    // ------------------------------------------------------------------ R2-02: inbound over the cap

    /// R2-02: inbound credit is exempt from `poolCap`; once arrivals push `totals` to the cap,
    /// every deposit on the destination is refused until withdrawals bring it down.
    function test_R2_02_inboundAtCapBlocksDeposits() public {
        vm.chainId(A);
        // Exactly what the inbox does on acceptance: mint, then credit (cap 1e13).
        vm.startPrank(address(inbox[A]));
        tk[A][0].mint(address(pool[A]), 1e13);
        pool[A].creditInbound(ids[A][0], 1e13);
        tk[A][0].mint(USER, 1e6);
        vm.stopPrank();
        vm.startPrank(USER);
        tk[A][0].approve(address(pool[A]), 1e6);
        vm.expectRevert(PrivatePoolV2X.PoolCapExceeded.selector);
        pool[A].deposit(ids[A][0], 1e6, _fresh(), new bytes(1185));
        vm.stopPrank();
    }

    // ------------------------------------------------------------------ R2-03: plain spend to the outbox

    /// R2-03: an ordinary withdrawal may name the outbox as recipient: the tokens reach the outbox
    /// with no `record`, no route note and no burn, and nothing can ever move them.
    function test_R2_03_plainWithdrawalToOutboxStrandsTokens() public {
        vm.chainId(L1);
        (uint256 root, uint256 ri) = pool[L1].currentRoot();
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, ids[L1][0]);
        PrivatePoolV2X.ExtData memory e = _ext(address(outbox[L1]), D0b, 0);
        _spend(L1, t, e, false, _noExit());
        assertEq(tk[L1][0].balanceOf(address(outbox[L1])), D0b, "stranded in the outbox");
        assertEq(outbox[L1].leafCountOf(A), 0, "no route note to A");
        assertEq(outbox[L1].leafCountOf(B), 0, "no route note to B");
        assertEq(outbox[L1].burnedOut(A, 0) + outbox[L1].burnedOut(B, 0), 0, "nothing burned");
    }

    // ------------------------------------------------------------------ R2-04: no part 2 preflight

    /// R2-04: `PrivatePoolV2Split.checkPart2` (the relayer's part 2 preflight and gas price before
    /// part 1) is absent, and part 2 itself cannot be simulated before part 1 lands.
    function test_R2_04_noCheckPart2Preflight() public {
        vm.chainId(L1);
        (uint256 root, uint256 ri) = pool[L1].currentRoot();
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, ids[L1][0]);
        PrivatePoolV2X.ExtData memory e = _ext(USER, 1e6, 0);
        t.proof = hex"01";
        bytes4 sel = bytes4(
            keccak256(
                "checkPart2((bytes,uint256,uint256,uint256[2],uint256[2],uint32[2]),(address,address,uint96,uint96,uint96,uint8,uint96,uint64,uint64,bytes,bytes),bytes)"
            )
        );
        (bool ok,) = address(pool[L1]).staticcall(abi.encodeWithSelector(sel, t, e, hex"00"));
        assertFalse(ok, "no checkPart2");
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.NoPending.selector);
        pool[L1].transactPart2(t, e, abi.encode(keccak256(t.proof), bytes32(0)));
    }

    // ------------------------------------------------------------------ R2-05: pause between the parts

    /// R2-05: a pause that lands between an exit's part 1 and part 2 refuses part 2 (checkExit and
    /// record re-run); the notes stay locked until `until`, the relayer's part 1 gas is lost.
    function test_R2_05_pauseBetweenPartsStopsExitPart2() public {
        vm.chainId(L1);
        (uint256 root, uint256 ri) = pool[L1].currentRoot();
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, ids[L1][0]);
        PrivatePoolV2X.ExtData memory e = _ext(address(outbox[L1]), D0a + 10, 0);
        PrivatePoolV2X.Exit memory x = PrivatePoolV2X.Exit(A, address(pool[A]), _fresh(), 10);
        bytes memory part1 = abi.encode("p1", ++ctr);
        t.proof = part1;
        PrivatePoolV2X.ExtHead memory h = _head(e);
        bytes memory state = pool[L1].part1State(t, h, pool[L1].exitHashHead(h, x));
        vm.prank(RELAYER);
        pool[L1].transactPart1Exit(t, h, x);
        sw.set(true);
        t.proof = abi.encode(keccak256(part1));
        vm.prank(RELAYER);
        vm.expectRevert(P00lOutbox.ExitsPaused.selector);
        pool[L1].transactPart2Exit(t, e, x, state);
        assertEq(pool[L1].lockedUntil(t.nullifiers[0]), T0 + 120, "locked until part 1's until");
    }

    // ------------------------------------------------------------------ R2-06: gas-drop recipient

    /// R2-06 (inherited from PrivatePoolV2Split): the owner's gas-drop recipient refuses ETH after
    /// part 1; part 2 reverts (GasDropFailed) and the relayer has paid part 1 for nothing.
    function test_R2_06_gasDropRecipientRevertsPart2() public {
        vm.chainId(L1);
        ToggleRecipient r = new ToggleRecipient();
        (uint256 root, uint256 ri) = pool[L1].currentRoot();
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, ids[L1][0]);
        PrivatePoolV2X.ExtData memory e = _ext(address(r), 1e6, 1e3);
        e.gasDrop = 1e15;
        bytes memory part1 = abi.encode("p1", ++ctr);
        t.proof = part1;
        PrivatePoolV2X.ExtHead memory h = _head(e);
        bytes memory state = pool[L1].part1State(t, h, pool[L1].extHashHead(h));
        vm.prank(RELAYER);
        pool[L1].transactPart1(t, h);
        r.set(true);
        t.proof = abi.encode(keccak256(part1));
        vm.deal(RELAYER, 1e15);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.GasDropFailed.selector);
        pool[L1].transactPart2{value: 1e15}(t, e, state);
        assertEq(tk[L1][0].balanceOf(RELAYER), 0, "relayer unpaid");
    }

    // ------------------------------------------------------------------ confirmations (no finding)

    /// C-1: an ordinary part 1 whose recipient is the outbox cannot be finished as an exit (the
    /// 13-word and the 18-word extHash differ), the reverse of the repo's test.
    function test_C1_plainPart1CannotFinishAsExit() public {
        vm.chainId(L1);
        (uint256 root, uint256 ri) = pool[L1].currentRoot();
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, ids[L1][0]);
        PrivatePoolV2X.ExtData memory e = _ext(address(outbox[L1]), D0a + 10, 0);
        PrivatePoolV2X.Exit memory x = PrivatePoolV2X.Exit(A, address(pool[A]), _fresh(), 10);
        bytes memory part1 = abi.encode("p1", ++ctr);
        t.proof = part1;
        PrivatePoolV2X.ExtHead memory h = _head(e);
        bytes memory state = pool[L1].part1State(t, h, pool[L1].extHashHead(h));
        vm.prank(RELAYER);
        pool[L1].transactPart1(t, h);
        t.proof = abi.encode(keccak256(part1));
        vm.prank(RELAYER);
        vm.expectRevert();
        pool[L1].transactPart2Exit(t, e, x, state);
        assertEq(outbox[L1].leafCountOf(A), 0);
    }

    /// C-2: one nullifier set for local spends and claims: a claim's nullifier refuses a later
    /// local spend that shows it, and the reverse.
    function test_C2_localAndForeignShareTheNullifierSet() public {
        _exit(L1, A, 0, D0b, 0, 0);
        _carry(L1, A);
        (uint256 nf,,) = _claim(A, L1, 0, 0, false);
        vm.chainId(A);
        (uint256 root, uint256 ri) = pool[A].currentRoot();
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, 0);
        t.nullifiers[1] = nf;
        t.proof = hex"03";
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.NullifierSpent.selector);
        pool[A].transactPart1(t, _head(_ext(address(0), 0, 0)));
        // Reverse: a local spend's nullifier refuses a claim showing it.
        t = _txArgs(root, ri, 0);
        uint256 localNf = t.nullifiers[0];
        _spend(A, t, _ext(address(0), 0, 0), false, _noExit());
        (uint256 froot, uint256 fri,) = pool[A].currentForeignRoot(_rt(A, L1));
        t = _txArgs(froot, fri, 0);
        t.nullifiers[0] = localNf;
        t.proof = hex"04";
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.NullifierSpent.selector);
        pool[A].transactPart1(t, _head(_ext(address(0), 0, 0)));
    }
}
