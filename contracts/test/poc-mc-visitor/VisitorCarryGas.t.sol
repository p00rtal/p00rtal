// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {R3Lib} from "../../src/registry/R3Lib.sol";
import {RootMsg} from "../../src/multichain/P00lLib.sol";
import {MultichainBase} from "../multichain/MultichainBase.sol";

/// The carry path a visitor can trigger (exit, then anyone's push, finalize, forward): the gas the
/// destination inbox's `receiveRoot` takes on a route's FIRST root, when every asset of the
/// route moved with a carry fee and the forwarder is not the pusher (two fee mints per asset, all
/// first writes), against the 500,000 gas the CLI (`FORWARD_GAS_TO_L2`) and the house
/// (`MCP_MIN_GAS_TO_L2`) buy for the hub's forward. Mock verifier (the proof is not what is
/// measured). AI pre-audit hygiene (AUDIT-ethskills-multichain-visitor-2026-12-08).
contract VisitorCarryGas is MultichainBase {
    uint256 internal constant FORWARD_GAS = 500_000;

    function setUp() public {
        _deployHubOnly();
    }

    /// Exits A -> B of the first `n` assets with a carry fee, push (CARRIER), finalize, and the
    /// hub's forward naming FORWARDER after the exclusive hour; returns the inbox call's gas.
    function _firstRootGas(uint256 n) internal returns (uint256 used, bool okAt500k) {
        uint96[2] memory den = [D0a, D1a];
        for (uint256 ai; ai < n; ++ai) {
            _exit(A, B, ai, den[ai], 1000, 0);
        }
        uint256 q = queue.length;
        _push(A, B, CARRIER);
        assertTrue(_deliver(q), "finalized at the hub");
        RootMsg memory m = _rootMsgOf(q);
        vm.warp(vm.getBlockTimestamp() + 1 hours + 1);
        _forward(m, FORWARDER);
        Msg memory d = queue[queue.length - 1];
        vm.chainId(d.dest);
        uint256 snap = vm.snapshotState();
        vm.prank(R3Lib.aliasOf(d.from));
        (okAt500k,) = d.to.call{gas: FORWARD_GAS}(d.data);
        vm.revertToState(snap);
        vm.prank(R3Lib.aliasOf(d.from));
        uint256 g = gasleft();
        (bool ok,) = d.to.call(d.data);
        used = g - gasleft();
        assertTrue(ok, "unbounded delivery");
    }

    function test_firstRootGas_oneAsset() public {
        (uint256 used, bool ok) = _firstRootGas(1);
        emit log_named_uint("inbox first root, 1 asset + fees (gas)", used);
        assertTrue(ok);
    }

    function test_firstRootGas_twoAssets() public {
        (uint256 used, bool ok) = _firstRootGas(2);
        emit log_named_uint("inbox first root, 2 assets + fees (gas)", used);
        emit log_named_uint("fits 500k", ok ? 1 : 0);
        // A later root, both assets again, a fresh pusher and forwarder (new fee balances): what a
        // griefer can repeat once the route's sums exist.
        for (uint256 ai; ai < 2; ++ai) {
            _exit(A, B, ai, ai == 0 ? D0a : D1a, 1000, 0);
        }
        uint256 q = queue.length;
        _push(A, B, address(0xf2e5));
        assertTrue(_deliver(q));
        RootMsg memory m = _rootMsgOf(q);
        vm.warp(vm.getBlockTimestamp() + 1 hours + 1);
        _forward(m, address(0xf2e6));
        Msg memory d = queue[queue.length - 1];
        vm.chainId(d.dest);
        vm.prank(R3Lib.aliasOf(d.from));
        uint256 g = gasleft();
        (ok,) = d.to.call(d.data);
        emit log_named_uint("inbox later root, 2 assets + fees, fresh carriers (gas)", g - gasleft());
        assertTrue(ok);
    }
}
