// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {TestZZEC} from "../../src/TestZZEC.sol";
import {ZcashLightClient} from "../../src/ZcashLightClient.sol";
import {IZcashProofVerifier} from "../../src/interfaces/IZcashProofVerifier.sol";
import {IWorkRewards} from "../../src/interfaces/IWorkRewards.sol";
import {MockZcashProofVerifier} from "../mocks/MockZcashProofVerifier.sol";
import {ParamsFile} from "../ParamsFile.sol";

/// Audit v0.11 M-1: the R3 PoC (`an internal record`) and the
/// verifier's short-window variant (`V_R3_ShortWindows.t.sol`) against the light client each demo
/// params file deploys. Both PoCs open with a post claiming 2^128 - 2 of chain work, which no
/// honest branch can ever outweigh. With the file's MAX_BLOCK_WORK that post reverts `BadWork`,
/// so the PoCs fail; what a griefer can still claim is at most MAX_BLOCK_WORK a block, which our
/// chain out-works in a bounded time (the FORK retirement then needs a branch heavier than the tip).
///
/// The bound (both files, the arithmetic in basetest.env): a p00rpriv block at difficulty D
/// (`getdifficulty`, relative to the 2^252 - 1 floor) has work 2^256 / (2^252 / D) = 16 D, and at
/// the 25 s target D = 25 R / 16 for a total rate of R Sol/s, so a block's work is 25 R.
contract MaxBlockWorkStallTest is Test {
    uint32 internal constant GENESIS = 1_000_000;
    uint256 internal constant GENESIS_WORK = 1e20;

    TestZZEC internal token;
    MockZcashProofVerifier internal verifier;
    address internal griefer = makeAddr("griefer");
    address internal house = makeAddr("house");

    function setUp() public {
        token = new TestZZEC();
        verifier = new MockZcashProofVerifier();
        vm.deal(griefer, 1_000 ether);
        vm.deal(house, 1_000 ether);
        vm.fee(1 gwei);
    }

    function _u(string memory file, string memory k) internal view returns (uint256) {
        return vm.parseUint(ParamsFile.get(file, k));
    }

    /// The light client as `Deploy.s.sol` builds it from `file` (the fields the PoCs exercise).
    function _lc(string memory file) internal returns (ZcashLightClient) {
        uint64 cw = uint64(_u(file, "CHALLENGE_WINDOW"));
        uint64 rw = uint64(_u(file, "RESPOND_WINDOW"));
        uint64 lrw = uint64(_u(file, "LATE_RESPOND_WINDOW"));
        ZcashLightClient.Params memory p = ZcashLightClient.Params({
            zZEC: IERC20(address(token)),
            verifier: IZcashProofVerifier(address(verifier)),
            treasury: makeAddr("treasury"),
            maxHeight: uint32(_u(file, "MAX_HEIGHT")),
            depth: uint32(_u(file, "CHECKPOINT_DEPTH")),
            checkpointBond: _u(file, "CP_BOND"),
            challengerBond: _u(file, "CP_CHALLENGER_BOND"),
            challengeWindow: cw,
            respondWindow: rw,
            poolDrainBlocks: 7 days / 25,
            epochBps: 1_000,
            rewards: IWorkRewards(address(0)),
            disputeBuffer: uint64(_u(file, "DISPUTE_BUFFER")),
            escrow: address(0),
            lateRespondWindow: lrw,
            timeSlack: 2 hours,
            maxSpan: uint32(_u(file, "MAX_CHECKPOINT_SPAN")),
            challengerBondGas: 800_000,
            genesisChainWork: GENESIS_WORK,
            maxBlockWork: _u(file, "MAX_BLOCK_WORK"),
            burnMint: address(0),
            conflictWindow: uint64(_u(file, "CONFLICT_WINDOW")),
            challengePenaltyCap: uint8(_u(file, "CHALLENGE_PENALTY_CAP")),
            workerGate: address(0)
        });
        return new ZcashLightClient(p, GENESIS, keccak256("g"), keccak256("gr"));
    }

    function _poc(string memory file) internal {
        ZcashLightClient lc = _lc(file);
        uint256 bound = lc.maxBlockWork();
        assertGt(bound, 0, "MAX_BLOCK_WORK is set");

        // The PoCs' first move: a bogus post claiming (almost) the most work possible. Refused.
        uint256 maxWork = type(uint128).max - 1;
        uint256 gb = lc.postBond(maxWork);
        vm.prank(griefer);
        vm.expectRevert(ZcashLightClient.BadWork.selector);
        lc.postCheckpoint{value: gb}(GENESIS + 48, keccak256("bogus"), bytes32(uint256(1)), maxWork);

        // The most a griefer can still claim over 48 blocks, and one unit more: refused.
        uint256 most = GENESIS_WORK + 48 * bound;
        gb = lc.postBond(most + 1);
        vm.prank(griefer);
        vm.expectRevert(ZcashLightClient.BadWork.selector);
        lc.postCheckpoint{value: gb}(GENESIS + 48, keccak256("bogus"), bytes32(uint256(1)), most + 1);

        // The house's honest post at the most hashrate the bound allows (R = bound / 25 Sol/s) lands.
        uint256 hb = lc.postBond(most);
        vm.prank(house);
        lc.postCheckpoint{value: hb}(GENESIS + 48, keccak256("real"), bytes32(uint256(2)), most);

        // A bogus tip claiming the bound over the whole span is out-worked by our chain within
        // span x bound / w blocks; at the measured 1.85 Sol/s (w = 25 x 1.85 = 46.25), at most:
        uint256 span = lc.maxSpan();
        uint256 blocksAtMeasured = span * bound * 100 / 4625;
        emit log_named_uint("blocks for p00rpriv at 1.85 Sol/s to out-work a bogus full span", blocksAtMeasured);
        assertLt(blocksAtMeasured * 25, 365 days, "recoverable by a FORK retirement within a year at the slowest rate");
    }

    function test_M1_basetest_refuses_the_max_work_post() public {
        _poc(ParamsFile.BASETEST);
    }

    function test_M1_basetest_15h_refuses_the_max_work_post() public {
        _poc(ParamsFile.BASETEST_15H);
    }

    /// Both files carry the same bound (it depends on our chain, not on the windows).
    function test_M1_one_bound_for_both_files() public view {
        assertEq(_u(ParamsFile.BASETEST, "MAX_BLOCK_WORK"), _u(ParamsFile.BASETEST_15H, "MAX_BLOCK_WORK"));
    }
}
