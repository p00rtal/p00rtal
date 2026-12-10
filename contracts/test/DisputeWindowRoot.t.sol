// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {EntrySwitch} from "../src/EntrySwitch.sol";
import {DisputeWindowRoot} from "../src/DisputeWindowRoot.sol";
import {DeployWorkRoot} from "../script/DeployWorkRoot.s.sol";

/// Spec v0.11.1 item 124: the dispute-window root (§7.4 option (b)). A root is final only after
/// its window passes with no dispute; any one bonded dispute voids it for good.
contract DisputeWindowRootTest is Test {
    DisputeWindowRoot internal r;
    address internal poster = makeAddr("root-poster");
    address internal watcher = makeAddr("watcher");
    uint64 internal constant WINDOW = 7 days;
    uint256 internal constant BOND = 0.02 ether;
    bytes32 internal constant ROOT = keccak256("root 1");

    function setUp() public {
        vm.warp(1_800_000_000);
        r = new DisputeWindowRoot(poster, WINDOW, BOND);
        vm.deal(watcher, 10 ether);
    }

    function _post(uint64 epoch, bytes32 root, uint256 w) internal {
        vm.prank(poster);
        r.post(epoch, root, w);
    }

    function _dispute(uint64 epoch) internal {
        vm.prank(watcher);
        r.dispute{value: BOND}(epoch);
    }

    function test_constructor_refuses_zeroes() public {
        vm.expectRevert(DisputeWindowRoot.ZeroAddress.selector);
        new DisputeWindowRoot(address(0), WINDOW, BOND);
        vm.expectRevert(DisputeWindowRoot.BadParams.selector);
        new DisputeWindowRoot(poster, 0, BOND);
        vm.expectRevert(DisputeWindowRoot.BadParams.selector);
        new DisputeWindowRoot(poster, WINDOW, 0);
    }

    /// The deploy script refuses a root source that answers `publisher()` on the public chains
    /// (item 112): this one must not answer it.
    function test_not_a_publisher_only_root() public view {
        (bool ok, bytes memory ret) = address(r).staticcall(abi.encodeWithSignature("publisher()"));
        assertFalse(ok && ret.length == 32, "answers publisher()");
    }

    function test_only_the_poster_posts() public {
        vm.prank(watcher);
        vm.expectRevert(DisputeWindowRoot.NotPoster.selector);
        r.post(1, ROOT, 10);
    }

    function test_post_rules() public {
        vm.startPrank(poster);
        vm.expectRevert(DisputeWindowRoot.BadRoot.selector);
        r.post(0, ROOT, 10); // epoch 0 is "none" for the switch
        vm.expectRevert(DisputeWindowRoot.BadRoot.selector);
        r.post(1, bytes32(0), 10);
        vm.expectRevert(DisputeWindowRoot.BadRoot.selector);
        r.post(1, ROOT, 0);
        r.post(2, ROOT, 10);
        vm.expectRevert(DisputeWindowRoot.BadRoot.selector);
        r.post(2, ROOT, 10); // never twice
        vm.expectRevert(DisputeWindowRoot.BadRoot.selector);
        r.post(1, ROOT, 10); // never backwards
        r.post(3, keccak256("root 3"), 11); // while 2 is still pending: weekly posts overlap the window
        vm.stopPrank();
        assertEq(r.latestPosted(), 3);
        assertEq(r.latestEpoch(), 0, "nothing final");
    }

    /// Pending until exactly `postedAt + window`: one second before, `finalize` reverts; at the limit
    /// it passes and the switch's `latestEpoch` moves.
    function test_final_only_at_the_window() public {
        _post(1, ROOT, 10);
        uint256 t0 = block.timestamp;
        (bytes32 root, uint256 w, bool fin) = r.rootOf(1);
        assertEq(root, ROOT);
        assertEq(w, 10);
        assertFalse(fin);
        vm.warp(t0 + WINDOW - 1);
        vm.expectRevert(DisputeWindowRoot.NotFinalizable.selector);
        r.finalize(1);
        vm.warp(t0 + WINDOW);
        vm.prank(makeAddr("anyone"));
        r.finalize(1);
        (,, fin) = r.rootOf(1);
        assertTrue(fin);
        assertEq(r.latestEpoch(), 1);
        vm.expectRevert(DisputeWindowRoot.NotFinalizable.selector);
        r.finalize(1); // once
        vm.expectRevert(DisputeWindowRoot.NotFinalizable.selector);
        r.finalize(9); // never posted
    }

    /// A dispute is open until one second before the window ends, and closed at the limit.
    function test_dispute_until_the_window() public {
        _post(1, ROOT, 10);
        _post(2, keccak256("root 2"), 10);
        uint256 t0 = block.timestamp;
        vm.warp(t0 + WINDOW - 1);
        _dispute(1);
        vm.warp(t0 + WINDOW);
        vm.prank(watcher);
        vm.expectRevert(DisputeWindowRoot.NotDisputable.selector);
        r.dispute{value: BOND}(2);
        r.finalize(2);
        assertEq(r.latestEpoch(), 2);
    }

    function test_a_disputed_root_never_finalizes() public {
        _post(1, ROOT, 10);
        _dispute(1);
        (bytes32 root,, bool fin) = r.rootOf(1);
        assertEq(root, ROOT, "kept for the record");
        assertFalse(fin);
        assertTrue(r.disputed(1));
        vm.warp(block.timestamp + 365 days);
        vm.expectRevert(DisputeWindowRoot.NotFinalizable.selector);
        r.finalize(1);
        assertEq(r.latestEpoch(), 0);
        vm.prank(watcher);
        vm.expectRevert(DisputeWindowRoot.NotDisputable.selector);
        r.dispute{value: BOND}(1); // once
    }

    /// The bond is exact: one wei under or over is refused, and nothing moves.
    function test_dispute_bond_is_exact() public {
        _post(1, ROOT, 10);
        vm.startPrank(watcher);
        vm.expectRevert(DisputeWindowRoot.WrongBond.selector);
        r.dispute{value: BOND - 1}(1);
        vm.expectRevert(DisputeWindowRoot.WrongBond.selector);
        r.dispute{value: BOND + 1}(1);
        vm.stopPrank();
        assertFalse(r.disputed(1));
        assertEq(address(r).balance, 0);
        vm.prank(watcher);
        vm.expectRevert(DisputeWindowRoot.NotDisputable.selector);
        r.dispute{value: BOND}(7); // never posted
    }

    /// Custody: every bond paid stays in the contract (burned), which has no function that sends
    /// ETH; plain transfers are refused.
    function test_bonds_are_burned_fuzz(uint8 n) public {
        n = uint8(bound(n, 1, 20));
        for (uint64 e = 1; e <= n; ++e) {
            _post(e, keccak256(abi.encode(e)), e);
            _dispute(e);
        }
        assertEq(address(r).balance, uint256(n) * BOND);
        assertEq(watcher.balance, 10 ether - uint256(n) * BOND);
        assertEq(r.latestEpoch(), 0);
        vm.prank(watcher);
        (bool ok,) = address(r).call{value: 1}("");
        assertFalse(ok, "no receive");
    }

    /// Finality is monotonic: a pending older root can't finalize once a newer one has, so
    /// `latestEpoch` never goes back.
    function test_finalize_is_monotonic() public {
        _post(1, ROOT, 10);
        vm.warp(block.timestamp + 1 hours);
        _post(2, keccak256("root 2"), 20);
        vm.warp(block.timestamp + WINDOW);
        r.finalize(2);
        vm.expectRevert(DisputeWindowRoot.NotFinalizable.selector);
        r.finalize(1);
        assertEq(r.latestEpoch(), 2);
    }

    /// Any interleaving of posts, disputes, waits and finalizations: `latestEpoch` never decreases,
    /// it is always a finalized, undisputed epoch (or 0), and the bonds held equal the disputes.
    function test_sequence_fuzz(uint256 seed) public {
        uint64 lastFinal;
        uint256 disputes;
        for (uint256 i; i < 40; ++i) {
            uint256 op = uint256(keccak256(abi.encode(seed, i))) % 4;
            uint64 e = uint64(uint256(keccak256(abi.encode(seed, i, "e"))) % (r.latestPosted() + 2));
            if (op == 0) {
                _post(r.latestPosted() + 1, keccak256(abi.encode(seed, i)), 1 + i);
            } else if (op == 1) {
                vm.prank(watcher);
                try r.dispute{value: BOND}(e) {
                    ++disputes;
                } catch {}
            } else if (op == 2) {
                vm.warp(block.timestamp + bound(uint256(keccak256(abi.encode(seed, i, "t"))), 0, 4 days));
            } else {
                try r.finalize(e) {} catch {}
            }
            uint64 le = r.latestEpoch();
            assertGe(le, lastFinal, "monotonic");
            lastFinal = le;
            if (le != 0) {
                (,, bool fin) = r.rootOf(le);
                assertTrue(fin);
                assertFalse(r.disputed(le));
            }
        }
        assertEq(address(r).balance, disputes * BOND);
    }

    /// The switch counts a trigger's vote against the last FINAL root: while a newer one is pending
    /// it keeps the older one, a disputed root is never used, and with no final root at all there
    /// is no electorate (the pause fails open at W0).
    function test_entry_switch_reads_only_final_roots() public {
        address safe = makeAddr("switch-safe");
        EntrySwitch sw = new EntrySwitch(safe, r, address(0));
        vm.prank(safe);
        sw.trigger(0, keccak256("a"));
        (bytes32 vr, uint256 vw,,) = sw.vote(0, 1);
        assertEq(vr, bytes32(0), "no final root: no electorate");
        assertEq(vw, 0);

        _post(1, ROOT, 10);
        vm.warp(block.timestamp + WINDOW);
        r.finalize(1);
        _post(2, keccak256("root 2"), 20); // pending
        _post(3, keccak256("root 3"), 30);
        _dispute(3); // void
        vm.warp(block.timestamp + 31 days); // the budget refills
        vm.prank(safe);
        sw.trigger(0, keccak256("b"));
        (vr, vw,,) = sw.vote(0, 2);
        assertEq(vr, ROOT, "the last final root, not the pending or the disputed one");
        assertEq(vw, 10);
    }
}

/// The deploy script's checks (pure, so no shared process environment).
contract DeployWorkRootTest is Test {
    DeployWorkRoot internal d = new DeployWorkRoot();
    address internal poster = makeAddr("root-poster");
    address internal safe = makeAddr("switch-safe");

    function test_window_floor_on_public_chains() public {
        uint256[6] memory pub = [uint256(84532), 11155111, 421614, 1, 8453, 42161];
        for (uint256 i; i < pub.length; ++i) {
            d.check(pub[i], poster, safe, 7 days, 1);
            vm.expectRevert(bytes("ROOT_DISPUTE_WINDOW: at least 7 days on public chains"));
            d.check(pub[i], poster, safe, 7 days - 1, 1);
        }
        d.check(31337, poster, safe, 1, 1); // local and private chains: any window
        d.check(1882206322, poster, safe, 1, 1);
    }

    function test_refusals() public {
        vm.expectRevert(bytes("ROOT_POSTER is zero"));
        d.check(84532, address(0), safe, 7 days, 1);
        vm.expectRevert(bytes("ROOT_POSTER must differ from SWITCH_SAFE (a Safe could ratify its own pause)"));
        d.check(84532, safe, safe, 7 days, 1);
        vm.expectRevert(bytes("ROOT_DISPUTE_BOND: at least 1 wei"));
        d.check(84532, poster, safe, 7 days, 0);
        vm.expectRevert(bytes("ROOT_DISPUTE_WINDOW: 1..2^64-1 s"));
        d.check(31337, poster, safe, 0, 1);
        vm.expectRevert(bytes("ROOT_DISPUTE_WINDOW: 1..2^64-1 s"));
        d.check(31337, poster, safe, uint256(type(uint64).max) + 1, 1);
        d.check(31337, poster, safe, type(uint64).max, 1);
    }
}
