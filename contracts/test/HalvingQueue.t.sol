// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Base} from "./Base.t.sol";
import {BurnMintBase} from "./BurnMintBase.sol";
import {ZZEC} from "../src/ZZEC.sol";
import {BurnMint} from "../src/BurnMint.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {P00rtalEscrow} from "../src/P00rtalEscrow.sol";
import {P00rtalEscrowBase, IRotationHook} from "../src/P00rtalEscrowBase.sol";
import {P00rtalEscrowExt} from "../src/P00rtalEscrowExt.sol";
import {P00rtalEscrowExt2} from "../src/P00rtalEscrowExt2.sol";
import {PowBudget} from "../src/lib/PowBudget.sol";
import {ZcashSubsidy} from "../src/lib/ZcashSubsidy.sol";
import {deployEscrow} from "../script/EscrowDeploy.sol";

/// v0.11 §2.0 in the escrow: the κ row and the schedule in the constructor (every refusal at its limit
/// and one past it), the capacity accrual and the settle rate across halvings.
contract HalvingQueueTest is Base {
    bytes internal constant DATA = hex"c0ffee";
    uint64 internal constant S0 = 1e8; // scaled: 1 ZEC a block, so the halved rates are whole numbers
    uint32 internal constant H_NEXT = GENESIS + 200;
    uint32 internal constant IV = 200;
    uint32 internal constant LC_MAX = H_NEXT + 4 * IV; // the furthest the schedule allows
    uint16 internal constant K = 3_624;
    uint256 internal constant FILL = 10e8;

    function setUp() public override {
        super.setUp();
        ZcashLightClient.Params memory lp_ = _lcParams();
        lp_.maxHeight = LC_MAX;
        lc = new ZcashLightClient(lp_, GENESIS, GENESIS_HASH, keccak256("root-genesis"));
        escrow = deployEscrow(_p(K, S0, H_NEXT, IV));
    }

    /// The suite's escrow: κ, the schedule, the deploy's settle cap (κ × 144 blocks an hour × s0).
    function _p(uint16 k, uint64 s0, uint32 hNext, uint32 iv) internal view returns (P00rtalEscrowBase.Params memory p) {
        p = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        p.anchorCapBps = k;
        p.subsidyZat = s0;
        p.nextHalvingHeight = hNext;
        p.halvingInterval = iv;
        p.maxFill = FILL;
        p.initialFillCap = FILL;
        p.settleCapPerHour = s0 == 0 ? 0 : (uint256(k) * 144 * s0) / 10_000;
        if (p.settleCapPerHour > 0 && p.settleCapPerHour < FILL) p.settleCapPerHour = FILL;
    }

    function _expect(P00rtalEscrowBase.Params memory p, bytes4 sel) internal {
        _chainRow(p);
        address x = address(new P00rtalEscrowExt(p));
        if (sel != bytes4(0)) vm.expectRevert(sel);
        new P00rtalEscrow(p, x);
    }

    /// v0.11 step 5: a public chain's escrow carries its A15 and R6 rows (`EscrowRows`), so the
    /// κ rows are checked on an escrow that would deploy there.
    function _chainRow(P00rtalEscrowBase.Params memory p) internal view {
        uint256 id = block.chainid;
        bool l1 = id == 1 || id == 11_155_111;
        if (!l1 && id != 8453 && id != 84_532 && id != 42_161 && id != 421_614) return;
        p.feeCapOn = l1;
        p.feeCapTipWei = id == 1 ? 200_000_000 : l1 ? 1 gwei : 0;
        p.rotationConfig = P00rtalEscrowBase.RotationConfig(l1 ? 105 : 75, 0.01 ether, 1 hours, 10_000);
        address core = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        p.rotation = IRotationHook(vm.computeCreateAddress(core, 1));
    }

    // ------------------------------------------------------------------ constructor: κ (X1)

    function test_kappa_local_up_to_the_total() public {
        _expect(_p(6_000, S0, H_NEXT, IV), bytes4(0));
        _expect(_p(6_001, S0, H_NEXT, IV), PowBudget.WrongSlice.selector);
        _expect(_p(0, 0, 0, 0), bytes4(0)); // no anchor queue, no schedule (local only)
    }

    function test_kappa_rows_by_chain_id() public {
        uint256[6] memory ids = [uint256(1), 11155111, 8453, 84532, 42161, 421614];
        uint16[6] memory row = [uint16(3_624), 3_624, 1_500, 1_500, 375, 375];
        for (uint256 i; i < ids.length; ++i) {
            vm.chainId(ids[i]);
            _expect(_p(row[i], S0, H_NEXT, IV), bytes4(0));
            _expect(_p(row[i] + 1, S0, H_NEXT, IV), PowBudget.WrongSlice.selector);
            _expect(_p(row[i] - 1, S0, H_NEXT, IV), PowBudget.WrongSlice.selector);
            _expect(_p(0, 0, 0, 0), PowBudget.WrongSlice.selector); // the queue can't be off there
        }
        uint256[3] memory none = [uint256(10), 42170, 11155420];
        for (uint256 i; i < none.length; ++i) {
            vm.chainId(none[i]);
            _expect(_p(K, S0, H_NEXT, IV), PowBudget.NoBudgetRow.selector);
            _expect(_p(0, 0, 0, 0), PowBudget.NoBudgetRow.selector);
        }
    }

    /// v0.11 step 5: every public chain's escrow runs a rotation (R6), checked like its κ row.
    function test_public_chain_needs_a_rotation() public {
        uint256[6] memory ids = [uint256(1), 11155111, 8453, 84532, 42161, 421614];
        uint16[6] memory row = [uint16(3_624), 3_624, 1_500, 1_500, 375, 375];
        for (uint256 i; i < ids.length; ++i) {
            vm.chainId(ids[i]);
            P00rtalEscrowBase.Params memory p = _p(row[i], S0, H_NEXT, IV);
            _chainRow(p);
            p.rotation = IRotationHook(address(0));
            address x = address(new P00rtalEscrowExt(p));
            vm.expectRevert(P00rtalEscrowBase.BadParams.selector);
            new P00rtalEscrow(p, x);
        }
    }

    // ------------------------------------------------------------------ constructor: the schedule

    function test_schedule_least_s0() public {
        _expect(_p(K, 32, H_NEXT, IV), bytes4(0));
        _expect(_p(K, 31, H_NEXT, IV), P00rtalEscrowBase.BadParams.selector);
    }

    /// An interval holds the light client's depth, so every height a queue reads is one the model is exact on.
    function test_schedule_interval_at_least_depth() public {
        uint32 hn = LC_MAX - 4 * DEPTH; // keeps maxHeight within the 4 intervals
        _expect(_p(K, S0, hn, DEPTH), bytes4(0));
        hn = LC_MAX - 4 * (DEPTH - 1);
        _expect(_p(K, S0, hn, DEPTH - 1), P00rtalEscrowBase.BadParams.selector);
    }

    /// The light client ends within MAX_HALVINGS intervals of the halving: at the limit, and one block past it.
    function test_schedule_max_height_within_four_intervals() public {
        _expect(_p(K, S0, H_NEXT, IV), bytes4(0)); // LC_MAX == H_NEXT + 4 × IV
        _expect(_p(K, S0, H_NEXT - 1, IV), P00rtalEscrowBase.BadParams.selector);
        _expect(_p(K, S0, H_NEXT + 1, IV - 1), P00rtalEscrowBase.BadParams.selector);
    }

    /// Without a subsidy (κ 0, local only) the schedule is not read.
    function test_schedule_unchecked_without_a_subsidy() public {
        P00rtalEscrowBase.Params memory p = _p(0, 0, 0, 0);
        p.nextHalvingHeight = 7;
        p.halvingInterval = 0;
        _expect(p, bytes4(0));
    }

    // ------------------------------------------------------------------ views

    function test_views() public view {
        P00rtalEscrowExt2 x = P00rtalEscrowExt2(address(escrow));
        assertEq(escrow.subsidyZat(), S0);
        assertEq(x.nextHalvingHeight(), H_NEXT);
        assertEq(x.halvingInterval(), IV);
        assertEq(x.subsidyAt(H_NEXT - 1), S0);
        assertEq(x.subsidyAt(H_NEXT), S0 / 2);
        assertEq(x.subsidyAt(H_NEXT + IV), S0 / 4);
        assertEq(x.subsidyAt(LC_MAX + DEPTH), S0 / 32, "the tail rate, past the 4th halving");
    }

    // ------------------------------------------------------------------ capacity and rate across halvings

    /// The capacity a block adds halves at each boundary: κ × s0 / 10^4, then half, a quarter, ...
    function test_capacity_accrual_halves_per_block() public view {
        uint256 full = (uint256(K) * S0) / 10_000; // 28,380,000 zat
        assertEq(escrow.capacityAt(H_NEXT) - escrow.capacityAt(H_NEXT - 1), full);
        for (uint256 k = 1; k <= 5; ++k) {
            uint256 b = H_NEXT + (k - 1) * IV; // the first block at s0 >> k
            assertEq(escrow.capacityAt(b + 1) - escrow.capacityAt(b), full >> k, "first block of the interval");
            assertEq(escrow.capacityAt(b + IV) - escrow.capacityAt(b + IV - 1), full >> k, "last block");
        }
    }

    /// A claim's settle slot is ceil(amount × 1 h × s0 / (cap × subsidyAt(tip))): 881 s at s0, 1,762 s after the
    /// first halving, 3,524 s after the second. So the hourly bound halves with the subsidy.
    function test_settle_slot_doubles_each_halving() public {
        uint256 cap = escrow.settleCapPerHour();
        assertEq(cap, 5_218_560_000); // 3,624 bps x 144 x 1 ZEC / 10^4 (M3's L1 row on a local chain)
        uint256[3] memory want = [uint256(690), 1_380, 2_760];
        uint32[3] memory tipBefore = [GENESIS, H_NEXT + 10, H_NEXT + IV + 10];
        for (uint256 i; i < 3; ++i) {
            if (lc.tipHeight() < tipBefore[i]) _checkpoint(tipBefore[i]);
            uint256 len = _claimSlotLength(i);
            uint256 sub = P00rtalEscrowExt2(address(escrow)).subsidyAt(lc.tipHeight());
            assertEq(sub, S0 >> i);
            assertEq(len, (FILL * 1 hours * S0 + cap * sub - 1) / (cap * sub), "the formula");
            assertEq(len, want[i]);
        }
    }

    /// Opens, reserves, anchors and claims one fill with the queue's clock idle; returns its slot's length.
    function _claimSlotLength(uint256 i) internal returns (uint256) {
        (, uint256 slotEnd) = escrow.queueEnds();
        if (slotEnd >= vm.getBlockTimestamp()) vm.warp(slotEnd + 1);
        bytes32 id = _open(_order(lp, FILL, FILL));
        uint256 f = _reserve(user, id, FILL);
        uint64 cp = _anchorFor(f);
        bytes32 tag = _ftag(keccak256(abi.encode("halving", i)));
        _markPaymentTrue(f, cp, 1, tag, DATA);
        vm.prank(user);
        escrow.claim(f, cp, 1, tag, DATA);
        (, uint256 end) = escrow.queueEnds();
        (, uint256 notBefore) = escrow.claimSlot(f);
        assertEq(notBefore, vm.getBlockTimestamp(), "the slot starts now (idle queue)");
        return end - notBefore;
    }
}

/// The same rules in BurnMint (B6's side): the mint slice by chain id and the schedule in the constructor.
contract HalvingMintTest is BurnMintBase {
    /// Deploys token, light client and mint as `_deploy` does, expecting `sel` (0: success) from the mint.
    function _try(BurnMint.Params memory p, bytes4 sel) internal {
        uint256 n = vm.getNonce(address(this));
        zz = new ZZEC(computeCreateAddress(address(this), n + 2));
        lc = new ZcashLightClient(_lcParams(), GENESIS, keccak256("genesis"), keccak256("root-genesis"));
        p.zZEC = zz;
        p.lightClient = lc;
        p.verifier = verifier;
        if (sel != bytes4(0)) vm.expectRevert(sel);
        new BurnMint(p);
    }

    function test_mint_slice_local_up_to_the_total() public {
        BurnMint.Params memory p = _params();
        p.anchorCapBps = 6_000;
        _try(p, bytes4(0));
        p.anchorCapBps = 6_001;
        _try(p, PowBudget.WrongSlice.selector);
    }

    function test_mint_slice_on_the_l1_rows() public {
        uint256[2] memory ids = [uint256(1), 11155111];
        for (uint256 i; i < 2; ++i) {
            vm.chainId(ids[i]);
            BurnMint.Params memory p = _params();
            p.allowedLanes = 4; // Lane Z (Ethereum mainnet's only lane; Sepolia takes it too)
            p.anchorCapBps = 500;
            _try(p, PowBudget.WrongSlice.selector);
            p.anchorCapBps = 502;
            _try(p, PowBudget.WrongSlice.selector);
        }
        // Sepolia deploys at its row (Ethereum mainnet then needs its L1 guards, `BurnMint.t`).
        vm.chainId(11155111);
        BurnMint.Params memory q = _params();
        assertEq(q.anchorCapBps, 501);
        _try(q, bytes4(0));
    }

    function test_mint_schedule_refusals() public {
        BurnMint.Params memory p = _params();
        p.subsidyZat = 32;
        _try(p, bytes4(0));
        p.subsidyZat = 31;
        _try(p, BurnMint.BadParams.selector);
        // interval >= depth, with maxHeight kept within the 4 intervals.
        p = _params();
        p.halvingInterval = DEPTH;
        p.nextHalvingHeight = MAX_HEIGHT - 4 * DEPTH;
        _try(p, bytes4(0));
        p.halvingInterval = DEPTH - 1;
        p.nextHalvingHeight = MAX_HEIGHT - 4 * (DEPTH - 1);
        _try(p, BurnMint.BadParams.selector);
        // maxHeight == hNext + 4 × interval passes, one block past is refused.
        p = _params();
        p.halvingInterval = 1_000;
        p.nextHalvingHeight = MAX_HEIGHT - 4_000;
        _try(p, bytes4(0));
        p.nextHalvingHeight -= 1;
        _try(p, BurnMint.BadParams.selector);
    }

    /// The mint's PoW queue accrues at κ_mint × subsidyAt: a block after the halving adds half.
    function test_mint_capacity_halves() public {
        BurnMint.Params memory p = _params();
        p.nextHalvingHeight = GENESIS + 100;
        p.halvingInterval = 250_000; // GENESIS + 100 + 4 × 250,000 >= MAX_HEIGHT
        _try(p, bytes4(0));
        BurnMint m = BurnMint(computeCreateAddress(address(this), vm.getNonce(address(this)) - 1));
        uint256 h = GENESIS + 100;
        uint256 before = m.capacityAt(h) - m.capacityAt(h - 1);
        uint256 afterH = m.capacityAt(h + 1) - m.capacityAt(h);
        // Within the floor's 1 zat (κ × s0 / 10^4 is not whole here).
        assertApproxEqAbs(before, (uint256(KAPPA) * SUBSIDY) / 10_000, 1);
        assertApproxEqAbs(afterH, (uint256(KAPPA) * (SUBSIDY / 2)) / 10_000, 1);
        assertEq(m.nextHalvingHeight(), GENESIS + 100);
        assertEq(m.halvingInterval(), 250_000);
        assertEq(ZcashSubsidy.subsidyAt(h, SUBSIDY, h, 250_000), SUBSIDY / 2);
    }
}
