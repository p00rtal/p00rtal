// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Base} from "../Base.t.sol";
import {Handler} from "../Invariants.t.sol";
import {P00rtalEscrowBase} from "../../src/P00rtalEscrowBase.sol";
import {deployEscrow} from "../../script/EscrowDeploy.sol";

/// v0.08 C-5 queues (audit H-1 / M-3), with both caps on, under the repo's full escrow handler
/// (claims, squats, fronts, intents, disputes, voids, checkpoint disputes).
/// - Safety: the zZEC settled is at most the anchor capacity the light client's proven blocks
///   cover since genesis, `capacityAt(tip + depth) - capacityAt(genesis)`, and at most
///   `settleCapPerHour` per hour since deployment plus one fill.
/// - Every settled claim had its places covered when it settled, and the queue ends are past
///   every claim's places.
contract QueueInvariants is Base {
    Handler internal h;
    uint256 internal t0;
    uint256 internal constant RATE = 600e8; // settleCapPerHour (>= MAX_FILL)

    function setUp() public override {
        late = LATE;
        super.setUp();
        P00rtalEscrowBase.Params memory p = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        p.anchorCapBps = 5_000;
        p.subsidyZat = 10e8; // 5 ZEC of capacity per block, so the handler's claims do settle
        p.settleCapPerHour = RATE;
        escrow = deployEscrow(p);
        t0 = vm.getBlockTimestamp();
        h = new Handler(token, lc, escrow, verifier);
        targetContract(address(h));
    }

    function _settled() internal view returns (uint256 sum) {
        uint256 n = h.fillCount();
        for (uint256 i; i < n; ++i) {
            P00rtalEscrowBase.Fill memory f = escrow.getFill(h.fillIds(i));
            if (f.status == P00rtalEscrowBase.FillStatus.Settled) sum += f.amount;
        }
    }

    function invariant_settled_within_proven_capacity() public view {
        uint256 cap = escrow.capacityAt(uint256(lc.tipHeight()) + DEPTH) - escrow.capacityAt(GENESIS);
        assertLe(_settled(), cap, "settled more than the proven blocks cover");
    }

    function invariant_settled_within_rate() public view {
        assertLe(_settled(), ((vm.getBlockTimestamp() - t0) * RATE) / 1 hours + MAX_FILL, "settled above the rate");
    }

    function invariant_places_covered_and_queues_ahead() public view {
        (uint256 capQueue, uint256 slotEnd) = escrow.queueEnds();
        uint256 capNow = escrow.capacityAt(uint256(lc.tipHeight()) + DEPTH);
        uint256 n = h.fillCount();
        for (uint256 i; i < n; ++i) {
            uint256 id = h.fillIds(i);
            P00rtalEscrowBase.Fill memory f = escrow.getFill(id);
            (uint256 capEnd, uint256 notBefore) = escrow.claimSlot(id);
            assertLe(capEnd, capQueue, "a claim past the queue end");
            assertLe(notBefore, slotEnd, "a slot past the queue end");
            if (f.status == P00rtalEscrowBase.FillStatus.Settled) {
                assertLe(capEnd, capNow, "settled before its capacity");
                assertLe(notBefore, vm.getBlockTimestamp(), "settled before its slot");
            }
        }
    }
}
