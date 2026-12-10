// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {BurnMintBase} from "./BurnMintBase.sol";
import {ZZEC} from "../src/ZZEC.sol";
import {BurnMint} from "../src/BurnMint.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {IZcashProofVerifier} from "../src/interfaces/IZcashProofVerifier.sol";
import {PreBetaAttestedVerifier} from "../src/PreBetaAttestedVerifier.sol";

/// Proof-of-burn issuance (v0.09): the token, the mint's claim and dispute path, acceptance, the
/// two queues and the daily-cap timelock.
contract BurnMintTest is BurnMintBase {
    // ------------------------------------------------------------------ token

    function test_token_minter_only_and_8_decimals() public {
        assertEq(zz.decimals(), 8);
        assertEq(zz.minter(), address(bm));
        assertEq(zz.name(), "zZEC");
        assertEq(zz.totalSupply(), 0, "genesis: no zZEC");
        vm.expectRevert(ZZEC.NotMinter.selector);
        zz.mint(alice, 1);
        vm.prank(governance);
        vm.expectRevert(ZZEC.NotMinter.selector);
        zz.mint(alice, 1);
        vm.expectRevert(ZZEC.ZeroMinter.selector);
        new ZZEC(address(0));
    }

    // ------------------------------------------------------------------ constructor

    function test_constructor_wiring_and_domain() public view {
        assertEq(bm.burnDomain(), keccak256(abi.encode("p00rtal-burn-v1", block.chainid, address(bm), uint8(1))));
        assertEq(bm.burnRecvRoot(), ROOT);
        assertEq(bm.startHeight(), GENESIS, "the tip at deployment");
        assertEq(bm.dailyMintCap(), DAY0);
        assertEq(bm.dayCapacity(), DAY0 + (uint256(CP_WINDOW) * DAY0) / 1 days, "the bucket starts full");
        assertEq(address(bm.zZEC()), address(zz));
        assertEq(address(bm.verifier()), address(verifier));
        assertEq(
            bm.mintBinding(alice, 5e8, 9),
            keccak256(abi.encode("p00rtal-mint", block.chainid, address(bm), alice, uint256(5e8), uint256(9)))
        );
    }

    function _expectBad(BurnMint.Params memory p) internal {
        uint256 n = vm.getNonce(address(this));
        ZZEC t = new ZZEC(computeCreateAddress(address(this), n + 2));
        ZcashLightClient.Params memory lp = _lcParams();
        lp.zZEC = t;
        ZcashLightClient l = new ZcashLightClient(lp, GENESIS, keccak256("g"), keccak256("r"));
        p.zZEC = t;
        p.lightClient = l;
        if (address(p.verifier) == address(0)) p.verifier = verifier;
        vm.expectRevert(BurnMint.BadParams.selector);
        new BurnMint(p);
    }

    function test_constructor_refuses_bad_params() public {
        BurnMint.Params memory p;
        p = _params();
        p.pool = 2; // Tachyon burns wait for ZIP 209
        _expectBad(p);
        p = _params();
        p.burnRecvRoot = 0;
        _expectBad(p);
        p = _params();
        p.burnRecvRoot = bytes32(PALLAS_P);
        _expectBad(p);
        p = _params();
        p.allowedLanes = 1; // Lane T: a burn address is shielded
        _expectBad(p);
        p = _params();
        p.allowedLanes = 0;
        _expectBad(p);
        p = _params();
        p.confirmations = DEPTH - 1;
        _expectBad(p);
        p = _params();
        p.mintBond = 0;
        _expectBad(p);
        p = _params();
        p.challengerBondGas = 10_000_001;
        _expectBad(p);
        p = _params();
        p.anchorCapBps = 0; // the PoW cap has no off switch
        _expectBad(p);
        p = _params();
        p.anchorCapBps = 10_001;
        _expectBad(p);
        p = _params();
        p.subsidyZat = 0;
        _expectBad(p);
        p = _params();
        p.initialDailyMintCap = 0; // nor the daily cap
        _expectBad(p);
        p = _params();
        p.initialDailyMintCap = DAY_MAX + 1;
        _expectBad(p);
        p = _params();
        p.maxDailyMintCap = uint256(type(uint64).max) + 1;
        _expectBad(p);
        p = _params();
        p.governance = address(0); // a cap that can rise needs governance
        _expectBad(p);
        p = _params();
        p.mintCapDelay = 1 days - 1;
        _expectBad(p);
        p = _params();
        p.maxMint = 0;
        _expectBad(p);
        p = _params();
        p.challengeWindow = 0;
        _expectBad(p);
        // A verifier other than the light client's.
        p = _params();
        p.verifier =
            IZcashProofVerifier(address(new PreBetaAttestedVerifier(_one(), 1, uint64(block.timestamp + 1 days))));
        _expectBad(p);
    }

    function _one() internal returns (address[] memory s) {
        s = new address[](1);
        s[0] = makeAddr("attester");
    }

    function test_constructor_refuses_a_token_it_doesnt_mint() public {
        ZZEC other = new ZZEC(alice);
        ZcashLightClient.Params memory lp = _lcParams();
        lp.zZEC = other;
        ZcashLightClient l = new ZcashLightClient(lp, GENESIS, keccak256("g"), keccak256("r"));
        BurnMint.Params memory p = _params();
        p.zZEC = other;
        p.lightClient = l;
        p.verifier = verifier;
        vm.expectRevert(BurnMint.BadParams.selector);
        new BurnMint(p);
    }

    /// zZEC is minted only on L1: L2 mainnets and testnets, and other mainnets, are refused.
    function test_constructor_chain_classes() public {
        uint256[8] memory refused = [uint256(42161), 42170, 8453, 10, 421614, 84532, 11155420, 137];
        for (uint256 i; i < refused.length; ++i) {
            vm.chainId(refused[i]);
            BurnMint.Params memory p = _params();
            p.zZEC = zz;
            p.lightClient = lc;
            p.verifier = verifier;
            vm.expectRevert(BurnMint.WrongChain.selector);
            new BurnMint(p);
        }
        // Sepolia, anvil and a private chain deploy (the token check then fails, as the minter
        // is the suite's mint: the chain check comes first).
        uint256[3] memory ok = [uint256(11155111), 31337, 1882206322];
        for (uint256 i; i < ok.length; ++i) {
            vm.chainId(ok[i]);
            BurnMint.Params memory p = _params();
            p.zZEC = zz;
            p.lightClient = lc;
            p.verifier = verifier;
            vm.expectRevert(BurnMint.BadParams.selector);
            new BurnMint(p);
        }
    }

    /// On L1 the light client must bound work per block (M-4) and the verifier must not be the
    /// pre-beta attester contract.
    function test_constructor_l1_guards() public {
        vm.chainId(1);
        // v0.10 (R2-03): Lane P (alone or with Lane Z) is refused on Ethereum mainnet, even with
        // every other L1 rule met.
        for (uint8 lanes = 2; lanes <= 6; lanes += 4) {
            BurnMint.Params memory q = _l1Params(lanes);
            vm.expectRevert(BurnMint.LanePOnMainnet.selector);
            new BurnMint(q);
        }
        BurnMint.Params memory p = _params();
        p.allowedLanes = 4; // Lane Z only
        p.confirmations = DEPTH; // v0.11 C-3 (else BadParams before the L1 guards)
        // maxBlockWork 0 is refused on L1.
        _expectBad(p);
        // With the bound, a verifier answering the pre-beta ABI is refused.
        PreBetaAttestedVerifier pb;
        vm.chainId(1882206322);
        pb = new PreBetaAttestedVerifier(_one(), 1, uint64(block.timestamp + 1 days));
        vm.chainId(1);
        uint256 n = vm.getNonce(address(this));
        ZZEC t = new ZZEC(computeCreateAddress(address(this), n + 2));
        ZcashLightClient.Params memory lp = _lcParams();
        lp.zZEC = t;
        lp.verifier = pb;
        lp.maxBlockWork = 1e12;
        ZcashLightClient l = new ZcashLightClient(lp, GENESIS, keccak256("g"), keccak256("r"));
        p.zZEC = t;
        p.lightClient = l;
        p.verifier = pb;
        vm.expectRevert(BurnMint.TrustedVerifier.selector);
        new BurnMint(p);
        // The same with a plain verifier deploys.
        n = vm.getNonce(address(this));
        t = new ZZEC(computeCreateAddress(address(this), n + 2));
        lp.zZEC = t;
        lp.verifier = verifier;
        l = new ZcashLightClient(lp, GENESIS, keccak256("g"), keccak256("r"));
        p.zZEC = t;
        p.lightClient = l;
        p.verifier = verifier;
        BurnMint ok = new BurnMint(p);
        assertEq(ok.burnDomain(), keccak256(abi.encode("p00rtal-burn-v1", uint256(1), address(ok), uint8(1))));
        assertEq(ok.allowedLanes(), 4);
    }

    /// A token, a light client with the work bound and the mint's params, for the next creation.
    function _l1Params(uint8 lanes) internal returns (BurnMint.Params memory p) {
        uint256 n = vm.getNonce(address(this));
        ZZEC t = new ZZEC(computeCreateAddress(address(this), n + 2));
        ZcashLightClient.Params memory lp = _lcParams();
        lp.zZEC = t;
        lp.maxBlockWork = 1e12;
        p = _params();
        p.zZEC = t;
        p.lightClient = new ZcashLightClient(lp, GENESIS, keccak256("g"), keccak256("r"));
        p.verifier = verifier;
        p.allowedLanes = lanes;
    }

    /// Lane P stays allowed on Sepolia, anvil and private chains (v0.10 refuses it only on L1).
    function test_lane_p_allowed_off_mainnet() public {
        uint256[3] memory ids = [uint256(11155111), 31337, 1882206322];
        for (uint256 i; i < ids.length; ++i) {
            vm.chainId(ids[i]);
            BurnMint.Params memory p = _params();
            uint256 n = vm.getNonce(address(this));
            ZZEC t = new ZZEC(computeCreateAddress(address(this), n + 2));
            ZcashLightClient.Params memory lp = _lcParams();
            lp.zZEC = t;
            lp.verifier = verifier;
            ZcashLightClient l = new ZcashLightClient(lp, GENESIS, keccak256("g"), keccak256("r"));
            p.zZEC = t;
            p.lightClient = l;
            p.verifier = verifier;
            p.allowedLanes = 2;
            assertEq(new BurnMint(p).allowedLanes(), 2);
        }
    }

    // ------------------------------------------------------------------ the happy path

    function test_mint_after_window() public {
        uint256 id = _claim(alice, 1e8, _tag("burn-1"));
        assertEq(uint8(_status(id)), uint8(BurnMint.Status.Pending));
        assertEq(poster.balance, 100 ether - BOND);
        vm.expectRevert(BurnMint.BadStatus.selector); // still in its window
        bm.finalizeMint(id);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertTrue(bm.finalizeMint(id));
        assertEq(zz.balanceOf(alice), 1e8, "1 zatoshi = 1 base unit");
        assertEq(bm.totalMinted(), 1e8);
        assertEq(bm.totalBurned(), 1e8);
        assertEq(bm.totalQueued(), 0);
        assertEq(bm.mintOfTag(_tag("burn-1")), id);
        assertEq(bm.ethCredit(poster), BOND, "bond back at acceptance");
        _supplyHolds();
        // Withdraw.
        vm.prank(poster);
        bm.withdrawEth(payable(poster));
        assertEq(poster.balance, 100 ether);
        vm.prank(poster);
        vm.expectRevert(BurnMint.ZeroAddress.selector);
        bm.withdrawEth(payable(address(0)));
        // Done: a second finalize has nothing to do.
        vm.expectRevert(BurnMint.BadStatus.selector);
        bm.finalizeMint(id);
    }

    function test_statement_binds_the_burn_address_and_the_memo() public {
        uint64 cp = _tipId();
        uint256 id = _claim(alice, 3e8, _tag("s"));
        IZcashProofVerifier.PaymentStatement memory s = bm.mintStatement(id);
        (uint32 h, bytes32 bh, bytes32 root) = lc.finalCheckpoint(cp);
        assertEq(s.orderId, bm.burnDomain());
        assertEq(s.fillId, id);
        assertEq(s.recvRoot, ROOT, "the burn address is the receiver");
        assertEq(s.leafIndex, 0);
        assertEq(s.amount, 3e8);
        assertEq(s.minHeight, GENESIS);
        assertEq(s.maxHeight, h - CONF);
        assertEq(s.claimant, alice);
        assertEq(s.beneficiary, alice);
        assertEq(s.fillBinding, bm.mintBinding(alice, 3e8, 7));
        assertEq(s.paymentTag, _tag("s"));
        assertEq(s.anchorHeight, h);
        assertEq(s.anchorBlockHash, bh);
        assertEq(s.ironwoodRoot, root);
        assertEq(s.lane, 1);
        assertEq(s.dataHash, keccak256(PROOF));
        vm.expectRevert(BurnMint.BadStatus.selector);
        bm.mintStatement(99);
    }

    /// v0.11: a Lane Z burn mints only through a batch (here of one), proven on arrival; the
    /// single claim path refuses Lane Z (C-8: one path into the tag set).
    function test_lane_z_mints_as_a_batch_of_one() public {
        bytes32 tag = _tag("z");
        uint64 cp = _tipId();
        vm.expectRevert(BurnMint.LaneNotAllowed.selector);
        _claim(poster, cp, 2, alice, 2e8, 7, tag);
        BurnMint.MintItem[] memory items = _items1(_item(alice, 2e8, 7, tag));
        // The statement the batch asserts: the single path's, with no claim id and no Lane P data.
        IZcashProofVerifier.PaymentStatement memory s = _statements(bm, items)[0];
        (uint32 h, bytes32 bh, bytes32 root) = lc.finalCheckpoint(cp);
        assertEq(s.orderId, bm.burnDomain());
        assertEq(s.fillId, 0);
        assertEq(s.recvRoot, ROOT);
        assertEq(s.maxHeight, h - CONF);
        assertEq(s.fillBinding, bm.mintBinding(alice, 2e8, 7));
        assertEq(s.anchorBlockHash, bh);
        assertEq(s.ironwoodRoot, root);
        assertEq(s.lane, 2);
        assertEq(s.dataHash, 0);
        vm.prank(poster);
        vm.expectRevert(BurnMint.InvalidProof.selector);
        bm.claimMints(items, c8Size, c8Root, _nextRoot(1), PROOF);
        // Proven: accepted at once; the bucket holds 1 ZEC, so the 2 ZEC burn waits a day.
        (uint256 id, bool minted) = _batch(poster, items);
        assertFalse(minted);
        vm.expectRevert(BurnMint.DailyCapReached.selector);
        bm.finalizeBatch(id, items);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        bm.finalizeBatch(id, items);
        assertEq(zz.balanceOf(alice), 2e8);
        _supplyHolds();
    }

    function test_claim_input_checks() public {
        uint64 cp = _tipId();
        vm.startPrank(poster);
        vm.expectRevert(BurnMint.BadBond.selector);
        bm.claimMint{value: BOND - 1}(cp, 1, alice, 1, 1, _tag("a"), PROOF);
        vm.expectRevert(BurnMint.LaneNotAllowed.selector);
        bm.claimMint{value: BOND}(cp, 0, alice, 1, 1, _tag("a"), PROOF); // Lane T
        vm.expectRevert(BurnMint.LaneNotAllowed.selector);
        bm.claimMint{value: BOND}(cp, 3, alice, 1, 1, _tag("a"), PROOF);
        vm.expectRevert(BurnMint.BadRecipient.selector);
        bm.claimMint{value: BOND}(cp, 1, address(0), 1, 1, _tag("a"), PROOF);
        vm.expectRevert(BurnMint.BadRecipient.selector);
        bm.claimMint{value: BOND}(cp, 1, address(bm), 1, 1, _tag("a"), PROOF);
        vm.expectRevert(BurnMint.BadRecipient.selector);
        bm.claimMint{value: BOND}(cp, 1, address(zz), 1, 1, _tag("a"), PROOF);
        vm.expectRevert(BurnMint.BadAmount.selector);
        bm.claimMint{value: BOND}(cp, 1, alice, 0, 1, _tag("a"), PROOF);
        vm.expectRevert(BurnMint.BadAmount.selector);
        bm.claimMint{value: BOND}(cp, 1, alice, MAX_MINT + 1, 1, _tag("a"), PROOF);
        vm.expectRevert(BurnMint.BadPaymentTag.selector);
        bm.claimMint{value: BOND}(cp, 1, alice, 1, 1, bytes32(0), PROOF);
        vm.expectRevert(BurnMint.BadPaymentTag.selector);
        bm.claimMint{value: BOND}(cp, 1, alice, 1, 1, bytes32(PALLAS_P), PROOF);
        vm.expectRevert(BurnMint.DataTooLarge.selector);
        bm.claimMint{value: BOND}(cp, 1, alice, 1, 1, _tag("a"), new bytes(64 * 1024 + 1));
        vm.stopPrank();
    }

    /// The anchor must hold a confirmed burn: `CONF` blocks above the deployment tip.
    function test_anchor_too_shallow() public {
        _deploy(_params()); // a fresh deployment: the tip is the deployment tip
        uint64 cp = _advance(CONF - 1);
        vm.prank(poster);
        vm.expectRevert(BurnMint.TooEarly.selector);
        bm.claimMint{value: BOND}(cp, 1, alice, 1, 1, _tag("x"), PROOF);
        _advance(1);
        _claim(alice, 1, _tag("x"));
    }

    // ------------------------------------------------------------------ disputes

    function test_challenge_answered_by_committed_responder() public {
        uint256 id = _claim(alice, 1e8, _tag("c"));
        _real(id);
        _challenge(id);
        vm.expectRevert(BurnMint.BadStatus.selector);
        bm.finalizeMint(id);
        vm.expectRevert(BurnMint.WindowOpen.selector);
        bm.slashMint(id);
        address prover = makeAddr("prover");
        vm.prank(prover);
        bm.commitResponse(keccak256(abi.encode(id, prover, keccak256(PROOF))));
        vm.roll(block.number + 1);
        vm.warp(vm.getBlockTimestamp() + RESPOND + 1 hours); // the late stage still pays
        vm.prank(prover);
        bm.respondMint(id, PROOF);
        assertEq(bm.ethCredit(prover), CH_BOND, "the committed responder earns the challenger's bond");
        assertTrue(bm.finalizeMint(id));
        assertEq(zz.balanceOf(alice), 1e8);
        _supplyHolds();
    }

    function test_uncommitted_answer_pays_the_poster() public {
        uint256 id = _claim(alice, 1e8, _tag("c2"));
        _real(id);
        _challenge(id);
        vm.prank(mallory); // copies the proof, no commit
        bm.respondMint(id, PROOF);
        assertEq(bm.ethCredit(mallory), 0);
        assertEq(bm.ethCredit(poster), CH_BOND);
    }

    function test_respond_rules() public {
        uint256 id = _claim(alice, 1e8, _tag("r"));
        vm.expectRevert(BurnMint.BadStatus.selector);
        bm.respondMint(id, PROOF);
        _challenge(id);
        vm.expectRevert(BurnMint.InvalidProof.selector);
        bm.respondMint(id, PROOF); // false statement
        vm.warp(vm.getBlockTimestamp() + RESPOND + LATE + 1);
        _real(id);
        vm.expectRevert(BurnMint.WindowClosed.selector);
        bm.respondMint(id, PROOF);
    }

    function test_challenge_rules() public {
        uint256 id = _claim(alice, 1e8, _tag("cr"));
        vm.prank(watcher);
        vm.expectRevert(BurnMint.BadBond.selector);
        bm.challengeMint{value: CH_BOND - 1}(id, bytes32(0));
        // Gas-scaled: at a high basefee the bond rises.
        BurnMint.Params memory p = _params();
        p.challengerBondGas = 800_000;
        vm.fee(100 gwei);
        _deploy(p);
        assertEq(bm.challengeBond(), 800_000 * 100 gwei);
        vm.fee(0);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        vm.prank(watcher);
        vm.expectRevert(BurnMint.BadStatus.selector);
        bm.challengeMint{value: CH_BOND}(99, bytes32(0));
    }

    function test_challenge_window_closes() public {
        uint256 id = _claim(alice, 1e8, _tag("w"));
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        vm.prank(watcher);
        vm.expectRevert(BurnMint.WindowClosed.selector);
        bm.challengeMint{value: CH_BOND}(id, bytes32(0));
    }

    function test_unanswered_challenge_slashes() public {
        uint256 id = _claim(mallory, _tipId(), 1, mallory, 1e8, 1, _tag("lie"));
        _challenge(id);
        vm.warp(vm.getBlockTimestamp() + RESPOND + LATE + 1);
        bm.slashMint(id);
        assertEq(uint8(_status(id)), uint8(BurnMint.Status.Slashed));
        assertEq(bm.ethCredit(watcher), CH_BOND + BOND / 2, "half the bond plus its own");
        assertEq(bm.burnedEth(), BOND / 2);
        assertEq(bm.mintOfTag(_tag("lie")), 0, "the tag stays free");
        vm.expectRevert(BurnMint.BadStatus.selector);
        bm.finalizeMint(id);
        assertEq(bm.totalBurned(), 0);
        _supplyHolds();
    }

    // ------------------------------------------------------------------ acceptance and voids

    function test_tag_mints_once_and_copies_get_their_bond() public {
        bytes32 tag = _tag("dup");
        uint256 a = _claim(alice, 1e8, tag);
        uint256 copy = _claim(mallory, _tipId(), 1, alice, 1e8, 7, tag); // an exact copy
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertTrue(bm.finalizeMint(a));
        assertFalse(bm.finalizeMint(copy));
        assertEq(uint8(_status(copy)), uint8(BurnMint.Status.Voided));
        assertEq(bm.ethCredit(mallory), BOND, "an exact copy harmed nobody: its bond comes back");
        assertEq(zz.balanceOf(alice), 1e8, "minted once");
        uint64 cp = _tipId();
        vm.prank(poster);
        vm.expectRevert(BurnMint.PaymentTagUsed.selector);
        bm.claimMint{value: BOND}(cp, 1, alice, 1e8, 7, tag, PROOF);
        _supplyHolds();
    }

    function test_differing_unproven_duplicate_forfeits() public {
        bytes32 tag = _tag("dup2");
        uint256 a = _claim(alice, 1e8, tag);
        uint256 b = _claim(mallory, _tipId(), 1, mallory, 1e8, 7, tag);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        bm.finalizeMint(a);
        bm.finalizeMint(b);
        assertEq(bm.ethCredit(mallory), 0);
        assertEq(bm.burnedEth(), BOND);
        assertEq(zz.balanceOf(mallory), 0);
    }

    function test_proven_duplicate_gets_its_bond() public {
        bytes32 tag = _tag("dup3");
        uint256 a = _claim(alice, 1e8, tag);
        uint256 b = _claim(watcher, _tipId(), 1, alice, 1e8, 8, tag); // another nonce
        _real(b);
        _challenge(b);
        bm.respondMint(b, PROOF);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        bm.finalizeMint(a);
        bm.finalizeMint(b);
        assertEq(uint8(_status(b)), uint8(BurnMint.Status.Voided));
        assertEq(bm.ethCredit(watcher), BOND + CH_BOND); // its bond back, and its own challenge's
    }

    // ------------------------------------------------------------------ queues

    function test_daily_bucket_and_fifo() public {
        uint256 a = _claim(alice, 1e8, _tag("d1"));
        uint256 b = _claim(alice, 1e8, _tag("d2"));
        uint256 c = _claim(alice, 5e7, _tag("d3"));
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        uint256 cap0 = bm.dayCapacity();
        assertTrue(bm.finalizeMint(a), "one day's cap is available at once");
        assertFalse(bm.finalizeMint(b), "queued behind it");
        assertFalse(bm.finalizeMint(c));
        BurnMint.Mint memory mb = bm.getMint(b);
        BurnMint.Mint memory mc = bm.getMint(c);
        assertEq(mb.dayEnd, cap0 + 1e8);
        assertEq(mc.dayEnd, cap0 + 1e8 + 5e7, "FIFO: c ends after b");
        vm.expectRevert(BurnMint.DailyCapReached.selector);
        bm.finalizeMint(c);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        assertTrue(bm.finalizeMint(b));
        vm.expectRevert(BurnMint.DailyCapReached.selector);
        bm.finalizeMint(c);
        vm.warp(vm.getBlockTimestamp() + 12 hours);
        assertTrue(bm.finalizeMint(c));
        assertEq(zz.balanceOf(alice), 25e7);
        _supplyHolds();
    }

    function test_idle_capacity_is_not_banked() public {
        vm.warp(vm.getBlockTimestamp() + 30 days); // a month with no burns
        uint256 a = _claim(alice, 1e8, _tag("i1"));
        uint256 b = _claim(alice, 1e8, _tag("i2"));
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertTrue(bm.finalizeMint(a));
        assertFalse(bm.finalizeMint(b), "only one day deep, however long it idled");
    }

    function test_large_burn_waits_never_refused() public {
        uint256 id = _claim(alice, MAX_MINT, _tag("big")); // 10 ZEC at 1 ZEC/day
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertFalse(bm.finalizeMint(id));
        vm.warp(vm.getBlockTimestamp() + 9 days - 1);
        vm.expectRevert(BurnMint.DailyCapReached.selector);
        bm.finalizeMint(id);
        vm.warp(vm.getBlockTimestamp() + 1);
        assertTrue(bm.finalizeMint(id));
    }

    function test_pow_queue_waits_for_proven_blocks() public {
        // κ × subsidy per block = 0.13 ZEC; the tip checkpoint covers 100 blocks + depth 10 =
        // 14.3 ZEC above its parent. Lift the daily cap out of the way.
        BurnMint.Params memory p = _params();
        p.initialDailyMintCap = DAY_MAX;
        _deploy(p);
        _advance(100);
        uint64 cp = _tipId();
        uint256 room = bm.capacityAt(tipH + DEPTH) - bm.capacityAt(tipH - 100);
        assertApproxEqAbs(room, (uint256(KAPPA) * 110 * SUBSIDY) / 10_000, 1);
        uint256[2] memory ids;
        ids[0] = _claim(poster, cp, 1, alice, 10e8, 1, _tag("p1"));
        ids[1] = _claim(poster, cp, 1, alice, 10e8, 2, _tag("p2"));
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertTrue(bm.finalizeMint(ids[0]));
        assertFalse(bm.finalizeMint(ids[1]), "past the PoW behind the anchor");
        vm.expectRevert(BurnMint.AnchorCapReached.selector);
        bm.finalizeMint(ids[1]);
        (bool aOk, bool dOk) = bm.mintReady(ids[1]);
        assertFalse(aOk);
        assertTrue(dOk);
        _advance(50); // more proven blocks
        assertTrue(bm.finalizeMint(ids[1]));
    }

    // ------------------------------------------------------------------ daily cap timelock

    function test_daily_cap_ramp_1_5_50_200() public {
        vm.prank(alice);
        vm.expectRevert(BurnMint.NotGovernance.selector);
        bm.queueDailyMintCap(5e8);
        vm.startPrank(governance);
        vm.expectRevert(BurnMint.BadMintCap.selector);
        bm.queueDailyMintCap(DAY0); // not a raise
        vm.expectRevert(BurnMint.BadMintCap.selector);
        bm.queueDailyMintCap(DAY0 * 10 + 1); // more than ×10
        bm.queueDailyMintCap(5e8);
        vm.expectRevert(BurnMint.AlreadyQueued.selector);
        bm.queueDailyMintCap(6e8);
        vm.stopPrank();
        vm.expectRevert(BurnMint.TooEarly.selector);
        bm.executeDailyMintCap();
        vm.warp(vm.getBlockTimestamp() + DELAY);
        uint256 before = bm.dayCapacity();
        bm.executeDailyMintCap(); // anyone
        assertEq(bm.dailyMintCap(), 5e8);
        assertEq(bm.dayCapacity(), before, "continuous at the raise");
        vm.warp(vm.getBlockTimestamp() + 1 days);
        assertEq(bm.dayCapacity(), before + 5e8);
        vm.expectRevert(BurnMint.NothingQueued.selector);
        bm.executeDailyMintCap();

        vm.prank(governance);
        bm.queueDailyMintCap(50e8);
        vm.warp(vm.getBlockTimestamp() + DELAY + 14 days + 1);
        vm.expectRevert(BurnMint.Expired.selector);
        bm.executeDailyMintCap();
        vm.startPrank(governance);
        bm.cancelDailyMintCap();
        vm.expectRevert(BurnMint.NothingQueued.selector);
        bm.cancelDailyMintCap();
        bm.queueDailyMintCap(50e8);
        vm.stopPrank();
        vm.warp(vm.getBlockTimestamp() + DELAY);
        bm.executeDailyMintCap();
        vm.prank(governance);
        vm.expectRevert(BurnMint.BadMintCap.selector);
        bm.queueDailyMintCap(DAY_MAX + 1); // never above the immutable max
        vm.prank(governance);
        bm.queueDailyMintCap(DAY_MAX);
        vm.warp(vm.getBlockTimestamp() + DELAY);
        bm.executeDailyMintCap();
        assertEq(bm.dailyMintCap(), DAY_MAX);
        (uint256 cap, uint64 eta) = bm.pendingDailyMintCap();
        assertEq(cap, 0);
        assertEq(eta, 0);
    }

    function test_raise_speeds_the_queue() public {
        uint256 id = _claim(alice, MAX_MINT, _tag("speed"));
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertFalse(bm.finalizeMint(id)); // 9 days at 1 ZEC/day
        vm.prank(governance);
        bm.queueDailyMintCap(10e8);
        vm.warp(vm.getBlockTimestamp() + DELAY); // 7 days at 1 ZEC: 2 ZEC to go
        bm.executeDailyMintCap();
        vm.warp(vm.getBlockTimestamp() + 5 hours); // 10 ZEC/day: 2 ZEC in 4.8 h
        assertTrue(bm.finalizeMint(id));
    }

    function test_fixed_cap_needs_no_governance() public {
        BurnMint.Params memory p = _params();
        p.initialDailyMintCap = DAY_MAX;
        p.governance = address(0);
        p.mintCapDelay = 0;
        _deploy(p);
        vm.expectRevert(BurnMint.NotGovernance.selector);
        bm.queueDailyMintCap(DAY_MAX);
    }

    // ------------------------------------------------------------------ gas

    /// Gas of one mint: a Lane P claim with a 4,960-byte proof, then acceptance and mint. The
    /// first mint writes every counter from zero; later ones (`steady`) find them set.
    function test_gas_per_mint() public {
        bytes memory proof = new bytes(4_960);
        uint256[2] memory claimGas;
        uint256[2] memory finalizeGas;
        for (uint256 i; i < 2; ++i) {
            uint64 cp = _tipId();
            vm.prank(poster);
            uint256 g0 = gasleft();
            uint256 id = bm.claimMint{value: BOND}(cp, 1, alice, 1e8, i, _tag(bytes32(i + 1)), proof);
            claimGas[i] = g0 - gasleft();
            vm.warp(vm.getBlockTimestamp() + WINDOW);
            g0 = gasleft();
            assertTrue(bm.finalizeMint(id));
            finalizeGas[i] = g0 - gasleft();
        }
        emit log_named_uint("claimMint (4,960 B proof), execution gas", claimGas[0]);
        emit log_named_uint("finalizeMint, first mint (counters from zero)", finalizeGas[0]);
        emit log_named_uint("finalizeMint, steady state", finalizeGas[1]);
        assertLt(claimGas[1] + finalizeGas[1], 400_000);
    }
}
