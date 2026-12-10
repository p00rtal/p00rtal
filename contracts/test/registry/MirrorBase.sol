// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {ZZecL2} from "../../src/registry/ZZecL2.sol";
import {CheckpointRelay} from "../../src/registry/CheckpointRelay.sol";
import {CheckpointMirror} from "../../src/registry/CheckpointMirror.sol";
import {ILightClientSource, ICheckpointMirror} from "../../src/registry/interfaces/IMirror.sol";
import {Lanes, QueueOpPortal, QueueArbInbox, MockLightClient, CheckpointRelayPinned} from "./LaneMocks.sol";

/// Sepolia's light client, its relay, and a mirror on Base Sepolia (OP deposit) and on Arbitrum
/// Sepolia (retryable), in one EVM: `vm.chainId` switches the chain, the queue mocks alias the
/// relay's address, and `Lanes` delivers each message from that alias on its chain.
abstract contract MirrorBase is Lanes {
    uint256 internal constant L1 = R3Lib.SEPOLIA;
    uint256 internal constant B = R3Lib.BASE_SEPOLIA;
    uint256 internal constant A = R3Lib.ARBITRUM_SEPOLIA;
    uint32 internal constant DEPTH = 3;
    uint32 internal constant MAX_H = 3_000_000;
    uint32 internal constant GEN_H = 100;
    uint64 internal constant MIN_GAS = 300_000;
    uint256 internal constant MAX_SUB = 1e12;
    uint256 internal constant MAX_FEE = 1e8;
    uint256 internal constant DRAIN = 1_000;
    uint16 internal constant EPOCH_BPS = 500;
    uint256 internal constant PUSH_CAP = 50_000;

    MockLightClient internal lc;
    QueueOpPortal internal portal;
    QueueArbInbox internal inbox;
    CheckpointRelay internal relay;
    CheckpointMirror internal mb;
    CheckpointMirror internal ma;
    ZZecL2 internal tokB;
    ZZecL2 internal tokA;
    address internal escrowB = makeAddr("escrowB");
    address internal escrowA = makeAddr("escrowA");
    address internal verifier = makeAddr("verifier");
    address internal treasury = makeAddr("treasury");
    address internal keeper = makeAddr("keeper");
    uint64 internal lastId;

    function _deploy() internal {
        vm.chainId(L1);
        lc = new MockLightClient(DEPTH, MAX_H, GEN_H);
        portal = new QueueOpPortal();
        inbox = new QueueArbInbox();
        uint64 n = vm.getNonce(address(this));
        address relayAddr = vm.computeCreateAddress(address(this), n + 4);
        vm.chainId(B);
        tokB = new ZZecL2(address(this));
        mb = new CheckpointMirror(_cfg(B, relayAddr, address(tokB), escrowB));
        vm.chainId(A);
        tokA = new ZZecL2(address(this));
        ma = new CheckpointMirror(_cfg(A, relayAddr, address(tokA), escrowA));
        vm.chainId(L1);
        relay = new CheckpointRelayPinned(
            ILightClientSource(address(lc)),
            CheckpointRelay.Route(B, address(mb), CheckpointRelay.Kind.OP_PORTAL, address(portal), MIN_GAS),
            CheckpointRelay.Route(A, address(ma), CheckpointRelay.Kind.ARB_INBOX, address(inbox), MIN_GAS)
        );
        assertEq(address(relay), relayAddr, "predicted relay");
        vm.deal(keeper, 1_000 ether);
    }

    function _cfg(uint256 dest, address relayAddr, address token, address escrow)
        internal
        view
        returns (CheckpointMirror.Config memory c)
    {
        dest;
        c = CheckpointMirror.Config({
            srcChainId: L1,
            relay: relayAddr,
            l1LightClient: address(lc),
            depth: DEPTH,
            maxHeight: MAX_H,
            zZEC: IERC20(token),
            verifier: verifier,
            treasury: treasury,
            rewards: address(0),
            workerGate: address(0),
            escrow: escrow,
            poolDrainBlocks: DRAIN,
            epochBps: EPOCH_BPS,
            pushCap: PUSH_CAP
        });
    }

    function _m(uint256 dest) internal view returns (CheckpointMirror) {
        return dest == B ? mb : ma;
    }

    function _tok(uint256 dest) internal view returns (ZZecL2) {
        return dest == B ? tokB : tokA;
    }

    function _arbValue() internal pure returns (uint256) {
        return MAX_SUB + uint256(MIN_GAS) * MAX_FEE;
    }

    /// Queue the push of `id` to `dest`; returns its queue index.
    function _queuePush(uint256 dest, uint64 id, address ben) internal returns (uint256 i) {
        vm.chainId(L1);
        vm.prank(keeper);
        if (dest == B) {
            relay.push(B, id, ben, MIN_GAS, 0, 0);
            i = portal.length() - 1;
        } else {
            relay.push{value: _arbValue()}(A, id, ben, MIN_GAS, MAX_SUB, MAX_FEE);
            i = inbox.length() - 1;
        }
    }

    function _queueGenesis(uint256 dest) internal returns (uint256 i) {
        vm.chainId(L1);
        vm.prank(keeper);
        if (dest == B) {
            relay.pushGenesis(B, keeper, MIN_GAS, 0, 0);
            i = portal.length() - 1;
        } else {
            relay.pushGenesis{value: _arbValue()}(A, keeper, MIN_GAS, MAX_SUB, MAX_FEE);
            i = inbox.length() - 1;
        }
    }

    function _queueRetirement(uint256 dest) internal returns (uint256 i) {
        vm.chainId(L1);
        vm.prank(keeper);
        if (dest == B) {
            relay.pushRetirement(B, keeper, MIN_GAS, 0, 0);
            i = portal.length() - 1;
        } else {
            relay.pushRetirement{value: _arbValue()}(A, keeper, MIN_GAS, MAX_SUB, MAX_FEE);
            i = inbox.length() - 1;
        }
    }

    /// Run queued message `i` to `dest` as the rollup would (deposit, or the ticket's auto-redeem).
    function _run(uint256 dest, uint256 i) internal returns (bool) {
        return dest == B ? _runDeposit(portal, i, B) : _autoRedeem(inbox, i, A);
    }

    function _pushRun(uint256 dest, uint64 id, address ben) internal returns (bool ok) {
        ok = _run(dest, _queuePush(dest, id, ben));
    }

    function _live() internal {
        assertTrue(_run(B, _queueGenesis(B)), "genesis B");
        assertTrue(_run(A, _queueGenesis(A)), "genesis A");
    }

    /// Finalize the next checkpoint on L1, `gap` blocks above the tip.
    function _final(uint32 gap) internal returns (uint64 id) {
        id = ++lastId;
        uint32 h = lc.heightOf(lc.tipId()) + gap;
        lc.finalize(id, h, keccak256(abi.encode("hash", id)), keccak256(abi.encode("root", id)));
    }

    function _fundPool(uint256 dest, uint256 amount) internal {
        ZZecL2 t = _tok(dest);
        CheckpointMirror m = _m(dest);
        vm.chainId(dest);
        t.mint(address(this), amount);
        t.approve(address(m), amount);
        m.fundPool(amount);
        vm.chainId(L1);
    }

    /// A retirement message's empty `lastGood` checkpoint (the record alone).
    function _noGood() internal pure returns (CheckpointMirror.Entry memory) {}

    function _noGoodI() internal pure returns (ICheckpointMirror.Entry memory) {}
}
