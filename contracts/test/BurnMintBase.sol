// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ZZEC} from "../src/ZZEC.sol";
import {BurnMint} from "../src/BurnMint.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {IZcashProofVerifier} from "../src/interfaces/IZcashProofVerifier.sol";
import {IEntrySwitch} from "../src/interfaces/IEntrySwitch.sol";
import {IWorkRewards} from "../src/interfaces/IWorkRewards.sol";
import {MockZcashProofVerifier} from "./mocks/MockZcashProofVerifier.sol";
import {PowBudget} from "../src/lib/PowBudget.sol";
import {BatchHelpers} from "./BatchHelpers.sol";

/// The proof-of-burn suites' setup: the real zZEC (minter predicted), the light client on it, and
/// the mint. Chain work = height, as in `Base`. Defaults are the deploy defaults scaled where a
/// test needs room: κ_mint 25%, the NU7 subsidy, a 1 ZEC/day cap rising to at most 200 ZEC/day.
abstract contract BurnMintBase is Test, BatchHelpers {
    ZZEC internal zz;
    MockZcashProofVerifier internal verifier;
    ZcashLightClient internal lc;
    BurnMint internal bm;

    address internal governance = makeAddr("governance");
    address internal treasury = makeAddr("treasury");
    address internal poster = makeAddr("poster");
    address internal alice = makeAddr("alice");
    address internal mallory = makeAddr("mallory");
    address internal watcher = makeAddr("watcher");
    address internal cpPoster = makeAddr("cp-poster");

    uint32 internal constant GENESIS = 1_000_000;
    uint32 internal constant MAX_HEIGHT = 2_000_000;
    uint32 internal constant DEPTH = 10;
    uint32 internal constant CONF = 24;
    uint64 internal constant CP_WINDOW = 1 hours;
    uint64 internal constant WINDOW = 1 days; // the mint challenge window (deploy default)
    uint64 internal constant RESPOND = 6 hours;
    uint64 internal constant LATE = 66 hours;
    uint256 internal constant CP_BOND = 0.01 ether;
    uint256 internal constant BOND = 0.02 ether;
    uint256 internal constant CH_BOND = 0.02 ether;
    uint256 internal constant MAX_MINT = 10e8;
    uint16 internal constant KAPPA = 2_500;
    uint64 internal constant SUBSIDY = 52_083_333;
    /// v0.11 schedule: Zcash mainnet's row; the suites' heights sit below the halving unless moved.
    uint32 internal constant NEXT_HALVING = 6_132_390;
    uint32 internal constant HALVING_INTERVAL = 5_040_000;
    uint256 internal constant DAY0 = 1e8;
    uint256 internal constant DAY_MAX = 200e8;
    uint64 internal constant DELAY = 7 days;
    uint256 internal constant PALLAS_P = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001;
    bytes32 internal constant ROOT = bytes32(uint256(0x1234_5678_9abc_def0) << 128 | 0x42);
    bytes internal constant PROOF = hex"c0ffee";

    uint32 internal tipH;

    function setUp() public virtual {
        vm.warp(1_800_000_000);
        verifier = new MockZcashProofVerifier();
        _deploy(_params());
        vm.deal(poster, 100 ether);
        vm.deal(mallory, 100 ether);
        vm.deal(watcher, 100 ether);
        vm.deal(cpPoster, 100 ether);
        vm.deal(alice, 1 ether);
        // A first final checkpoint with room for confirmed burns.
        _advance(100);
    }

    /// Deploys token, light client and mint in that order (the mint's address is predicted).
    function _deploy(BurnMint.Params memory p) internal {
        uint256 n = vm.getNonce(address(this));
        zz = new ZZEC(computeCreateAddress(address(this), n + 2)); // n
        ZcashLightClient.Params memory lp = _lcParams();
        lp.burnMint = computeCreateAddress(address(this), n + 2); // v0.11 R2-09: may retire on a burn spend
        lc = new ZcashLightClient(lp, GENESIS, keccak256("genesis"), keccak256("root-genesis")); // n + 1
        tipH = GENESIS;
        p.zZEC = zz;
        p.lightClient = lc;
        p.verifier = verifier;
        bm = new BurnMint(p); // n + 2
        c8Root = bm.C8_EMPTY_ROOT();
        c8Size = 1;
    }

    function _lcParams() internal view virtual returns (ZcashLightClient.Params memory) {
        return ZcashLightClient.Params({
            zZEC: IERC20(address(zz)),
            verifier: IZcashProofVerifier(address(verifier)),
            treasury: treasury,
            maxHeight: MAX_HEIGHT,
            depth: DEPTH,
            checkpointBond: CP_BOND,
            challengerBond: 0.005 ether,
            challengeWindow: CP_WINDOW,
            respondWindow: RESPOND,
            poolDrainBlocks: 24_192,
            epochBps: 1_000,
            rewards: IWorkRewards(address(0)),
            disputeBuffer: 3 days,
            escrow: address(0),
            lateRespondWindow: LATE,
            timeSlack: 2 hours,
            maxSpan: 1_000_000,
            challengerBondGas: 0,
            genesisChainWork: GENESIS,
            maxBlockWork: 0,
            burnMint: address(0),
            conflictWindow: 2 * CP_WINDOW + RESPOND + LATE, // item 117: the deploy default
            challengePenaltyCap: 6, // A12d: MAX_PENALTY, the mainnet behaviour
            workerGate: address(0) // B19: no worker gate
        });
    }

    /// v0.11: the mint slice of the chain's budget row where it has one (Ethereum and Sepolia:
    /// 501, `PowBudget`); the suite's KAPPA on local and private chains.
    function _kappa() internal view returns (uint16) {
        (, uint16 m, bool known) = PowBudget.row(block.chainid);
        return known ? m : KAPPA;
    }

    function _params() internal view returns (BurnMint.Params memory) {
        return BurnMint.Params({
            zZEC: ZZEC(address(0)),
            lightClient: ZcashLightClient(address(0)),
            verifier: IZcashProofVerifier(address(0)),
            pool: 1,
            burnRecvRoot: ROOT,
            allowedLanes: 6,
            confirmations: CONF,
            mintBond: BOND,
            challengerBond: CH_BOND,
            challengerBondGas: 0,
            challengeWindow: WINDOW,
            respondWindow: RESPOND,
            lateRespondWindow: LATE,
            maxMint: MAX_MINT,
            anchorCapBps: _kappa(),
            subsidyZat: SUBSIDY,
            nextHalvingHeight: NEXT_HALVING,
            halvingInterval: HALVING_INTERVAL,
            initialDailyMintCap: DAY0,
            maxDailyMintCap: DAY_MAX,
            governance: governance,
            mintCapDelay: DELAY,
            entrySwitch: IEntrySwitch(address(0)),
            predecessor: BurnMint(address(0)),
            predecessorEpoch: 0,
            batchLeader: address(0),
            leaderSilence: 0
        });
    }

    // ------------------------------------------------------------------ light client

    function _post(uint32 height) internal returns (uint64 id) {
        uint256 bond = lc.postBond(height);
        vm.prank(cpPoster);
        id = lc.postCheckpoint{value: bond}(
            height, keccak256(abi.encode("blk", height)), keccak256(abi.encode("root", height)), height
        );
    }

    /// Posts and finalizes a checkpoint `blocks` above the tip (warps the checkpoint window).
    function _advance(uint32 blocks) internal returns (uint64 id) {
        tipH += blocks;
        id = _post(tipH);
        vm.warp(vm.getBlockTimestamp() + CP_WINDOW);
        lc.finalizeCheckpoint(id);
    }

    function _tipId() internal view returns (uint64) {
        return lc.tipId();
    }

    // ------------------------------------------------------------------ burns and claims

    /// A canonical field-element tag.
    function _tag(bytes32 seed) internal pure returns (bytes32) {
        return bytes32((uint256(seed) % (PALLAS_P - 1)) + 1);
    }

    function _claim(address who, uint64 cp, uint8 lane, address recipient, uint256 amount, uint256 nonce, bytes32 tag)
        internal
        returns (uint256 id)
    {
        vm.prank(who);
        id = bm.claimMint{value: BOND}(cp, lane, recipient, amount, nonce, tag, PROOF);
    }

    /// Lane P claim by `poster` on the tip.
    function _claim(address recipient, uint256 amount, bytes32 tag) internal returns (uint256) {
        return _claim(poster, _tipId(), 1, recipient, amount, 7, tag);
    }

    /// The burn behind claim `id` is real: its exact statement verifies.
    function _real(uint256 id) internal {
        verifier.setTrue(verifier.paymentKey(bm.mintStatement(id)), true);
    }

    /// v0.11 commit-reveal: the salt the tests' committed challenges reveal.
    bytes32 internal constant CH_SALT = keccak256("p00rtal.test.challenge.salt");

    /// `who` commits to challenging mint `id` with CH_SALT one block before it reveals.
    function _commitMintChallenge(address who, uint256 id) internal {
        bytes32 c = keccak256(abi.encode(bm.SCOPE_MINT(), id, who, CH_SALT)); // before the prank
        vm.prank(who);
        bm.commitChallenge(c);
        vm.roll(vm.getBlockNumber() + 1);
    }

    /// `who` commits to challenging checkpoint `id` with CH_SALT one block before it reveals.
    function _commitCpChallenge(address who, uint64 id) internal {
        bytes32 c = keccak256(abi.encode(lc.SCOPE_CP(), id, who, CH_SALT)); // before the prank
        vm.prank(who);
        lc.commitChallenge(c);
        vm.roll(vm.getBlockNumber() + 1);
    }

    /// A committed challenge by the watcher.
    function _challenge(uint256 id) internal {
        uint256 b = bm.challengeBond();
        _commitMintChallenge(watcher, id);
        vm.prank(watcher);
        bm.challengeMint{value: b}(id, CH_SALT);
    }

    function _status(uint256 id) internal view returns (BurnMint.Status) {
        return bm.getMint(id).status;
    }

    // ------------------------------------------------------------------ v0.11 batches (C-2, C-8)

    /// The suite's view of the tag set. The truth-table mock checks no tree, so each step's new
    /// root is any fresh value (`MockC8Verifier` checks the tree's rules, in the fuzz and
    /// invariant suites).
    bytes32 internal c8Root;
    uint64 internal c8Size;

    /// A burn's item on the tip checkpoint.
    function _item(address r, uint256 amount, uint256 nonce, bytes32 tag) internal view returns (BurnMint.MintItem memory) {
        return _itemAt(bm, r, amount, nonce, _tipId(), tag);
    }

    function _items1(BurnMint.MintItem memory it) internal pure returns (BurnMint.MintItem[] memory a) {
        a = new BurnMint.MintItem[](1);
        a[0] = it;
    }

    function _nextRoot(uint256 n) internal view returns (bytes32) {
        return keccak256(abi.encode("c8-step", c8Root, c8Size, n));
    }

    /// Marks the batch (from the current set to `newRoot`) proven.
    function _proveBatch(BurnMint.MintItem[] memory items, bytes32 newRoot) internal {
        verifier.setTrue(
            verifier.paymentsKey(_statements(bm, items), IZcashProofVerifier.C8Values(c8Root, c8Size, newRoot)), true
        );
    }

    /// Proves and submits a batch on the current set, as `who`.
    function _batch(address who, BurnMint.MintItem[] memory items) internal returns (uint256 id, bool minted) {
        bytes32 nr = _nextRoot(items.length);
        _proveBatch(items, nr);
        vm.prank(who);
        (id, minted) = bm.claimMints(items, c8Size, c8Root, nr, PROOF);
        c8Root = nr;
        c8Size += uint64(items.length);
    }

    /// Supply == minted, and burned == minted + queued.
    function _supplyHolds() internal view {
        // v0.11.1 item 95 (b): `totalMinted` counts the credits too, which mint in a successor.
        assertEq(
            zz.totalSupply() + bm.totalCredited(),
            bm.totalMinted() + bm.migrated() + bm.creditMinted(),
            "supply + credited != minted + migrated + credit minted"
        );
        assertEq(
            bm.totalBurned(), bm.totalMinted() + bm.totalQueued() + bm.voidedOnRetire(), "burned != minted + queued + voided"
        );
    }
}
