// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {TestZZEC} from "../src/TestZZEC.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {P00rtalEscrow} from "../src/P00rtalEscrow.sol";
import {P00rtalEscrowBase, IRotationHook} from "../src/P00rtalEscrowBase.sol";
import {P00rtalEscrowExt} from "../src/P00rtalEscrowExt.sol";
import {P00rtalEscrowExt2} from "../src/P00rtalEscrowExt2.sol";
import {deployEscrow} from "../script/EscrowDeploy.sol";
import {IZcashProofVerifier} from "../src/interfaces/IZcashProofVerifier.sol";
import {IEntrySwitch} from "../src/interfaces/IEntrySwitch.sol";
import {IWorkRewards} from "../src/interfaces/IWorkRewards.sol";
import {MockZcashProofVerifier} from "./mocks/MockZcashProofVerifier.sol";

abstract contract Base is Test {
    TestZZEC internal token;
    MockZcashProofVerifier internal verifier;
    ZcashLightClient internal lc;
    P00rtalEscrow internal escrow;

    address internal treasury = makeAddr("treasury");
    address internal user = makeAddr("user");
    address internal lp = makeAddr("lp");
    address internal worker = makeAddr("worker");
    address internal watcher = makeAddr("watcher");
    address internal overflowSink = makeAddr("overflow");

    uint32 internal constant GENESIS = 1_000_000;
    bytes32 internal constant GENESIS_HASH = keccak256("genesis");
    uint32 internal constant MAX_HEIGHT = 2_000_000;
    /// v0.11 subsidy schedule: Zcash mainnet's row (`tools/econ/subsidy.py`). The tests' heights sit
    /// below it, so a constant subsidy unless a suite moves the halving (`HalvingQueue.t`).
    uint32 internal constant NEXT_HALVING = 6_132_390;
    uint32 internal constant HALVING_INTERVAL = 5_040_000;
    uint32 internal constant CONF = 24;
    uint32 internal constant DEPTH = 10;
    uint256 internal constant MAX_FILL = 500e8;
    /// The lead `_reserve` picks: hPay = tip + PAY_WINDOW (inside [MIN_PAY_LEAD, MAX_PAY_WINDOW]).
    uint32 internal constant PAY_WINDOW = 40;
    uint32 internal constant MIN_PAY_LEAD = 10; // = DEPTH
    uint32 internal constant MAX_PAY_WINDOW = 440;
    uint16 internal constant FILL_BOND_BPS = 500; // 5% zZEC bond per fill
    uint64 internal constant BUFFER = 3 days; // payout dispute buffer

    uint256 internal constant CP_BOND = 0.01 ether;
    uint256 internal constant CP_CH_BOND = 0.005 ether;
    uint256 internal constant FILL_BOND = 0.02 ether;
    uint256 internal constant CL_CH_BOND = 0.005 ether;
    uint64 internal constant WINDOW = 1 hours;
    uint64 internal constant RESPOND = 6 hours;
    uint64 internal constant LATE = 66 hours; // C-1 stage 2 (the deploy default)
    uint64 internal constant DISPUTE = RESPOND + LATE; // a challenge is slashable after this, with `late = LATE`
    uint64 internal constant TIME_SLACK = 2 hours;
    uint64 internal constant BACKSTOP = 45 days; // the C-2 deploy default (v0.11.1 item 94; was 30 days)
    uint64 internal constant GRACE = WINDOW + RESPOND; // the least the escrow accepts
    uint16 internal constant FEE_BPS = 30;
    uint256 internal constant TREASURY_CAP = 25e8; // 25 ZEC per 30-day epoch
    uint16 internal constant PREMIUM_SHARE_BPS = 1_500; // the deploy default: 15% of a premium
    uint16 internal constant MAX_PREMIUM_BPS = 500; // the v0.09 deploy default (v0.10 test chains: 2500)
    uint16 internal constant REWARD_PREMIUM_CAP_BPS = 500; // v0.10 Cap A, the deploy default
    /// v0.10 Cap B and Cap A the suite deploys with. A = B = 5% by default, the v0.09 single cap,
    /// so suites written before the split keep their numbers; split suites set them in setUp.
    uint16 internal capB = MAX_PREMIUM_BPS;
    uint16 internal capA = REWARD_PREMIUM_CAP_BPS;

    uint256 internal nonce;
    /// The late respond window (C-1 stage 2) the suite deploys with. 0 by default, so suites
    /// written for one respond window keep their timing; the C-1 suites (light client, escrow
    /// v0.07, invariants) set it to `LATE` before `super.setUp()`.
    uint64 internal late;
    /// The fee-share / points dispute buffer the suite deploys with (`BUFFER` by default).
    uint64 internal buffer = BUFFER;

    /// Pallas base-field modulus (P00rtalEscrowBase.PALLAS_P): Lane P tags must be canonical.
    uint256 internal constant PALLAS_P = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001;

    /// A canonical field-element tag (valid on every lane).
    function _ftag(bytes32 seed) internal pure returns (bytes32) {
        return bytes32(uint256(seed) % PALLAS_P);
    }

    function setUp() public virtual {
        token = new TestZZEC();
        verifier = new MockZcashProofVerifier();
        lc = new ZcashLightClient(_lcParams(), GENESIS, GENESIS_HASH, keccak256("root-genesis"));
        escrow = _deployEscrow(FEE_BPS);

        for (uint256 i; i < 5; ++i) {
            address a = [user, lp, worker, watcher, treasury][i];
            vm.deal(a, 100 ether);
        }
        deal(address(token), user, 1_000e8);
        deal(address(token), lp, 1_000e8);
        deal(address(token), worker, 100e8); // sponsors post zZEC bonds
    }

    function _deployEscrow(uint16 feeBps) internal returns (P00rtalEscrow) {
        return _deployEscrow(feeBps, 7);
    }

    function _deployEscrow(uint16 feeBps, uint8 lanes) internal returns (P00rtalEscrow) {
        return _deployEscrow(feeBps, lanes, PREMIUM_SHARE_BPS);
    }

    function _deployEscrow(uint16 feeBps, uint8 lanes, uint16 premiumShareBps) internal returns (P00rtalEscrow) {
        return deployEscrow(_escParams(feeBps, lanes, premiumShareBps));
    }

    /// The light client the tests run: windows as the escrow's, chain work = height above
    /// genesis (`_post`), spans unbounded in practice, the challenge bond at its floor.
    function _lcParams() internal view returns (ZcashLightClient.Params memory) {
        return ZcashLightClient.Params({
            zZEC: IERC20(address(token)),
            verifier: IZcashProofVerifier(address(verifier)),
            treasury: treasury,
            maxHeight: MAX_HEIGHT,
            depth: DEPTH,
            checkpointBond: CP_BOND,
            challengerBond: CP_CH_BOND,
            challengeWindow: WINDOW,
            respondWindow: RESPOND,
            poolDrainBlocks: 24_192, // a week of 25 s blocks
            epochBps: 1_000, // ≤10% of the pool per checkpoint
            rewards: IWorkRewards(address(0)),
            disputeBuffer: buffer,
            escrow: address(0),
            lateRespondWindow: late,
            timeSlack: TIME_SLACK,
            maxSpan: 1_000_000,
            challengerBondGas: 0,
            genesisChainWork: GENESIS,
            maxBlockWork: 0,
            burnMint: address(0),
            conflictWindow: 2 * WINDOW + RESPOND + late, // item 117: the deploy default
            challengePenaltyCap: 6, // A12d: MAX_PENALTY, the mainnet behaviour
            workerGate: address(0) // B19: no worker gate
        });
    }

    /// The escrow the tests run: C-5 caps off (their own tests turn them on), no exit discount.
    function _escParams(uint16 feeBps, uint8 lanes, uint16 premiumShareBps)
        internal
        view
        returns (P00rtalEscrowBase.Params memory)
    {
        return P00rtalEscrowBase.Params({
            zZEC: IERC20(address(token)),
            lightClient: lc,
            verifier: IZcashProofVerifier(address(verifier)),
            treasury: treasury,
            protocolFeeBps: feeBps,
            fillBond: FILL_BOND,
            fillBondBps: FILL_BOND_BPS,
            challengerBond: CL_CH_BOND,
            challengeWindow: WINDOW,
            respondWindow: RESPOND,
            claimGrace: GRACE,
            confirmations: CONF,
            minPayLead: MIN_PAY_LEAD,
            maxPayWindow: MAX_PAY_WINDOW,
            fillBackstopDelay: BACKSTOP,
            maxFill: MAX_FILL,
            treasuryCapPerEpoch: TREASURY_CAP,
            overflow: overflowSink,
            rewards: IWorkRewards(address(0)),
            allowedLanes: lanes,
            premiumShareBps: premiumShareBps,
            lateRespondWindow: late,
            sponsorHeadStart: WINDOW,
            anchorCapBps: 0,
            subsidyZat: 0,
            // v0.11 schedule: the mainnet row, so a test that sets `subsidyZat` gets the real halving
            nextHalvingHeight: NEXT_HALVING,
            halvingInterval: HALVING_INTERVAL,
            settleCapPerHour: 0,
            challengerBondGas: 0,
            maxPremiumBps: capB,
            exitDiscountThresholdBps: 0,
            exitDiscountBps: 0,
            governance: address(0), // no raises: the cap is maxFill from the start
            fillCapDelay: 0,
            initialFillCap: MAX_FILL,
            rewardPremiumCapBps: capA,
            entrySwitch: IEntrySwitch(address(0)),
            rotation: IRotationHook(address(0)),
            rotationConfig: P00rtalEscrowBase.RotationConfig(0, 0, 0, 0),
            leafWait: 600,
            feeCapTipWei: 0,
            feeCapOn: false
        });
    }

    /// Expects the escrow constructor to refuse `p` (its extension is built first, outside the
    /// expected revert).
    function _expectBadParams(P00rtalEscrowBase.Params memory p) internal {
        address x = address(new P00rtalEscrowExt(p));
        vm.expectRevert(P00rtalEscrowBase.BadParams.selector);
        new P00rtalEscrow(p, x);
    }

    /// The escrow's extension functions (front, intents, open), called at the escrow's address.
    function _x() internal view returns (P00rtalEscrowExt) {
        return P00rtalEscrowExt(address(escrow));
    }

    /// The second extension's functions (release, nonces, governance, views), at the escrow.
    function _x2() internal view returns (P00rtalEscrowExt2) {
        return P00rtalEscrowExt2(address(escrow));
    }

    // ------------------------------------------------------------ helpers

    function _post(address who, uint32 height) internal returns (uint64 id) {
        vm.prank(who);
        id = _postWork(who, height, height);
    }

    /// Posts with cumulative chain work `work` (the tests' convention: work = height), paying the
    /// bond it needs (`postBond`: doubled for a takeover of a live leader).
    function _postWork(address who, uint32 height, uint256 work) internal returns (uint64 id) {
        uint256 bond = lc.postBond(work);
        vm.prank(who);
        id = lc.postCheckpoint{value: bond}(height, keccak256(abi.encode("blk", height)), _root(height), work);
    }

    function _root(uint32 height) internal pure returns (bytes32) {
        return keccak256(abi.encode("root", height));
    }

    function _finalizeAfterWindow(uint64 id) internal {
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        lc.finalizeCheckpoint(id);
    }

    function _checkpoint(uint32 height) internal returns (uint64 id) {
        id = _post(worker, height);
        _finalizeAfterWindow(id);
    }

    function _order(address locker, uint256 amount, uint256 minFill)
        internal
        returns (P00rtalEscrowBase.Order memory o)
    {
        o = P00rtalEscrowBase.Order({
            direction: locker == user ? 0 : 1,
            locker: locker,
            taker: address(0),
            amount: amount,
            minFill: minFill,
            recvRoot: keccak256(abi.encode("recv", ++nonce)),
            expiry: uint64(vm.getBlockTimestamp() + 7 days),
            nonce: nonce,
            agent: address(0)
        });
    }

    function _open(P00rtalEscrowBase.Order memory o) internal returns (bytes32 id) {
        vm.startPrank(o.locker);
        token.approve(address(escrow), o.amount);
        id = _x().open(o);
        vm.stopPrank();
    }

    /// The zZEC bond the current escrow takes for a fill of `amount`.
    function _zb(uint256 amount) internal view returns (uint256) {
        return escrow.fillZzecBond(amount);
    }

    /// The default payment deadline: PAY_WINDOW blocks above the light-client tip, or the
    /// escrow's minimum lead if that is larger (the deploy defaults).
    function _hPay() internal view returns (uint32) {
        uint32 lead = escrow.minPayLead() > PAY_WINDOW ? escrow.minPayLead() : PAY_WINDOW;
        return lc.tipHeight() + lead;
    }

    /// Reserve as `filler` (approving its zZEC bond first) with the default deadline.
    function _reserve(address filler, bytes32 id, uint256 amount) internal returns (uint256 fillId) {
        uint32 h = _hPay();
        uint256 bond = escrow.fillBond();
        vm.startPrank(filler);
        token.approve(address(escrow), type(uint256).max);
        fillId = escrow.reserve{value: bond}(id, amount, h);
        vm.stopPrank();
    }

    function _reserveFor(address sponsor, bytes32 id, uint256 amount, address beneficiary)
        internal
        returns (uint256 fillId)
    {
        uint32 h = _hPay();
        uint256 bond = escrow.fillBond();
        vm.startPrank(sponsor);
        token.approve(address(escrow), type(uint256).max);
        fillId = escrow.reserveFor{value: bond}(id, amount, beneficiary, h);
        vm.stopPrank();
    }

    /// `amount`'s smallest allowed minFill: 256 fills of it cover the offer.
    function _minFillFor(uint256 amount) internal pure returns (uint256) {
        return (amount + 255) / 256;
    }

    /// Closes claims for `fillId` the normal way (before the order expires): finalizes a
    /// checkpoint above its hProof and waits out the claim grace.
    function _closeClaims(uint256 fillId) internal {
        _checkpoint(escrow.getFill(fillId).hProof + 1);
        vm.warp(vm.getBlockTimestamp() + GRACE + 1);
    }

    /// Finalizes a checkpoint deep enough that a payment at the fill's hPay is CONF-confirmed.
    function _anchorFor(uint256 fillId) internal returns (uint64) {
        return _checkpoint(escrow.getFill(fillId).hPay + CONF);
    }

    function _markPaymentTrue(uint256 fillId, uint64 cpId, uint8 lane, bytes32 tag, bytes memory data) internal {
        verifier.setTrue(verifier.paymentKey(escrow.paymentStatement(fillId, cpId, lane, tag, keccak256(data))), true);
    }

    /// Audit L-6: `who` commits to answering `fillId`'s challenge with `proof`, one block before
    /// it answers, so the challenger's bond is its (an uncommitted answer pays the claim's poster).
    function _commitClaimAnswer(address who, uint256 fillId, bytes memory proof) internal {
        vm.prank(who);
        _x2().commitResponse(keccak256(abi.encode(fillId, who, keccak256(proof))));
        vm.roll(vm.getBlockNumber() + 1);
    }

    /// The light client's counterpart of `_commitClaimAnswer`.
    function _commitCheckpointAnswer(address who, uint64 id, bytes memory proof) internal {
        vm.prank(who);
        lc.commitResponse(keccak256(abi.encode(id, who, keccak256(proof))));
        vm.roll(vm.getBlockNumber() + 1);
    }

    /// v0.11 commit-reveal: the salt the tests' committed challenges reveal.
    bytes32 internal constant CH_SALT = keccak256("p00rtal.test.challenge.salt");

    /// v0.11: `who` commits to challenging checkpoint `id` with CH_SALT one block before it reveals,
    /// so its seat is committed (paid on a slash).
    function _commitCpChallenge(address who, uint64 id) internal {
        bytes32 c = keccak256(abi.encode(lc.SCOPE_CP(), id, who, CH_SALT)); // before the prank
        vm.prank(who);
        lc.commitChallenge(c);
        vm.roll(vm.getBlockNumber() + 1);
    }

    /// The escrow's counterpart of `_commitCpChallenge`.
    function _commitClaimChallenge(address who, uint256 fillId) internal {
        bytes32 c = keccak256(abi.encode(_x2().SCOPE_CLAIM(), fillId, who, CH_SALT)); // before the prank
        vm.prank(who);
        _x2().commitChallenge(c);
        vm.roll(vm.getBlockNumber() + 1);
    }

    function _markCheckpointTrue(uint64 id) internal {
        verifier.setTrue(verifier.checkpointKey(lc.checkpointStatement(id)), true);
    }
}
