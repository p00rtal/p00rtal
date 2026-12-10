// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {BurnMintBase} from "../BurnMintBase.sol";
import {BurnMint} from "../../src/BurnMint.sol";
import {ZcashLightClient} from "../../src/ZcashLightClient.sol";
import {IZcashProofVerifier} from "../../src/interfaces/IZcashProofVerifier.sol";

/// Attacks on proof-of-burn issuance. The mock verifier is the dispute verifier: a statement is
/// true only if the test marked it true (a real burn with exactly that binding). Watchers are
/// modelled as challenging every false claim; what an attacker gets is checked against that.
contract BurnMintAttacks is BurnMintBase {
    /// Replay: the same burn note (its payment tag) can't mint twice, whether claimed again after
    /// the mint, or twice in flight.
    function test_replay_a_burn_proof() public {
        bytes32 tag = _tag("note");
        uint256 id = _claim(alice, 1e8, tag);
        _real(id);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        bm.finalizeMint(id);
        uint64 cp = _tipId();
        // After the mint: refused at once, on any anchor, by anyone, with any binding.
        vm.prank(mallory);
        vm.expectRevert(BurnMint.PaymentTagUsed.selector);
        bm.claimMint{value: BOND}(cp, 1, alice, 1e8, 7, tag, PROOF);
        cp = _advance(50);
        vm.prank(mallory);
        vm.expectRevert(BurnMint.PaymentTagUsed.selector);
        bm.claimMint{value: BOND}(cp, 1, mallory, 1e8, 1, tag, PROOF);
        // A true replay in flight (proven, even): voided at acceptance, nothing minted.
        bytes32 tag2 = _tag("note2");
        uint256 a = _claim(alice, 1e8, tag2);
        _real(a);
        uint256 b = _claim(mallory, cp, 1, alice, 1e8, 7, tag2);
        _real(b);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertTrue(bm.finalizeMint(a));
        assertFalse(bm.finalizeMint(b));
        assertEq(zz.balanceOf(alice), 2e8, "two burns, two mints, never three");
        assertEq(bm.totalBurned(), 2e8);
        _supplyHolds();
    }

    /// A burn paid to another chain's (or deployment's) burn address can't satisfy this
    /// deployment's statement: its receiver is another root and its memo another binding.
    function test_burn_to_the_wrong_chains_address() public {
        // Chain B: the same code on a private chain, so another domain and another binding.
        BurnMint here = bm;
        vm.chainId(1882206322);
        BurnMint.Params memory p = _params();
        p.burnRecvRoot = bytes32(uint256(ROOT) + 1); // the root derived from chain B's domain
        _deploy(p);
        BurnMint there = bm;
        _advance(100);
        assertTrue(there.burnDomain() != here.burnDomain(), "per chain and deployment");
        assertTrue(there.mintBinding(alice, 1e8, 7) != here.mintBinding(alice, 1e8, 7));
        // The burn went to chain B's address with chain B's memo: B's statement is true.
        bytes32 tag = _tag("b-burn");
        uint256 idB = _claim(alice, 1e8, tag);
        _real(idB);
        // Proving it on chain A: A's statement names A's receiver and binding. It is false.
        vm.chainId(31337);
        bm = here;
        uint256 idA = _claimOn(here, alice, 1e8, tag);
        IZcashProofVerifier.PaymentStatement memory s = here.mintStatement(idA);
        assertEq(s.recvRoot, ROOT, "A's own burn address");
        assertTrue(s.fillBinding != there.mintBinding(alice, 1e8, 7));
        assertFalse(verifier.verifyPayment(s, PROOF), "nobody can prove it");
        // A watcher challenges, nobody can answer, it is slashed; nothing minted on A.
        uint256 b = here.challengeBond();
        _commitMintChallenge(watcher, idA);
        vm.prank(watcher);
        here.challengeMint{value: b}(idA, CH_SALT);
        vm.warp(vm.getBlockTimestamp() + RESPOND + LATE + 1);
        here.slashMint(idA);
        assertEq(here.totalMinted(), 0);
        assertEq(BurnMint(here).zZEC().totalSupply(), 0);
    }

    function _claimOn(BurnMint m, address recipient, uint256 amount, bytes32 tag) internal returns (uint256 id) {
        uint64 cp = m.lightClient().tipId();
        vm.prank(poster);
        id = m.claimMint{value: BOND}(cp, 1, recipient, amount, 7, tag, PROOF);
    }

    /// The memo binds the recipient: a claim of someone else's burn to the attacker is false,
    /// even posted first, and the honest claim still mints to the victim.
    function test_memo_recipient_swapped() public {
        bytes32 tag = _tag("victim-burn");
        uint64 cp = _tipId();
        // Mallory front-runs with herself as recipient (she can open the note: the viewing key
        // is public, and the Halo2 proof doesn't bind the memo).
        uint256 lie = _claim(mallory, cp, 1, mallory, 1e8, 7, tag);
        uint256 honest = _claim(alice, 1e8, tag);
        _real(honest);
        assertFalse(verifier.verifyPayment(bm.mintStatement(lie), PROOF));
        // A watcher decrypts the memo with the public viewing key and challenges the lie.
        _challenge(lie);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertTrue(bm.finalizeMint(honest));
        assertEq(zz.balanceOf(alice), 1e8);
        vm.expectRevert(BurnMint.BadStatus.selector);
        bm.finalizeMint(lie);
        vm.warp(vm.getBlockTimestamp() + RESPOND + LATE);
        bm.slashMint(lie);
        assertEq(zz.balanceOf(mallory), 0);
        // The amount and the nonce are bound too: a swapped amount is another statement.
        assertTrue(bm.mintBinding(alice, 2e8, 7) != bm.mintBinding(alice, 1e8, 7));
        assertTrue(bm.mintBinding(alice, 1e8, 8) != bm.mintBinding(alice, 1e8, 7));
        _supplyHolds();
    }

    /// The anchor must be final: a pending, a stale (orphaned) and a rejected checkpoint are all
    /// refused, so a forged checkpoint can't mint before watchers had their window.
    function test_unfinalized_or_orphaned_checkpoint() public {
        // Pending.
        tipH += 50;
        uint64 pending = _post(tipH);
        vm.prank(poster);
        vm.expectRevert(ZcashLightClient.NotFinal.selector);
        bm.claimMint{value: BOND}(pending, 1, alice, 1e8, 1, _tag("p"), PROOF);
        // Orphaned: a lighter sibling (another branch) stays behind when the leader finalizes.
        uint256 bond = lc.postBond(tipH - 1);
        vm.prank(mallory);
        uint64 sibling = lc.postCheckpoint{value: bond}(tipH, keccak256("fork"), keccak256("fork-root"), tipH - 1);
        vm.warp(vm.getBlockTimestamp() + CP_WINDOW);
        lc.finalizeCheckpoint(pending);
        lc.finalizeCheckpoint(sibling); // marked stale
        assertEq(uint8(lc.checkpoint(sibling).status), uint8(ZcashLightClient.Status.Stale));
        vm.prank(poster);
        vm.expectRevert(ZcashLightClient.NotFinal.selector);
        bm.claimMint{value: BOND}(sibling, 1, alice, 1e8, 1, _tag("o"), PROOF);
        // Rejected: a challenged checkpoint nobody can prove.
        tipH += 50;
        uint64 forged = _post(tipH);
        uint256 cb = lc.challengeBond();
        _commitCpChallenge(watcher, forged);
        vm.prank(watcher);
        lc.challengeCheckpoint{value: cb}(forged, CH_SALT);
        vm.warp(vm.getBlockTimestamp() + RESPOND + LATE + 1);
        lc.slashCheckpoint(forged);
        vm.prank(poster);
        vm.expectRevert(ZcashLightClient.NotFinal.selector);
        bm.claimMint{value: BOND}(forged, 1, alice, 1e8, 1, _tag("r"), PROOF);
        // A never-posted id.
        vm.prank(poster);
        vm.expectRevert(ZcashLightClient.NotFinal.selector);
        bm.claimMint{value: BOND}(999, 1, alice, 1e8, 1, _tag("n"), PROOF);
    }

    /// Griefing the queue: false claims never take queue space (they are slashed before
    /// acceptance), true copies of a burn are voided without taking space, and challenging honest
    /// claims costs the challenger its bond.
    function test_griefing_the_queue() public {
        uint64 cp = _tipId();
        // 20 false maxMint claims (200 ZEC, 200 days of the daily cap if they took places).
        uint256[] memory lies = new uint256[](20);
        for (uint256 i; i < lies.length; ++i) {
            lies[i] = _claim(mallory, cp, 1, mallory, MAX_MINT, i, _tag(bytes32(1000 + i)));
            _challenge(lies[i]);
        }
        // 10 true copies of one honest burn.
        bytes32 tag = _tag("honest");
        uint256 honest = _claim(alice, 1e8, tag);
        _real(honest);
        uint256[] memory copies = new uint256[](10);
        for (uint256 i; i < copies.length; ++i) {
            copies[i] = _claim(mallory, cp, 1, alice, 1e8, 7, tag);
        }
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertTrue(bm.finalizeMint(honest), "the honest mint goes first, at once");
        for (uint256 i; i < copies.length; ++i) {
            assertFalse(bm.finalizeMint(copies[i]));
        }
        (uint256 aq, uint256 dq) = (bm.anchorQueue(), bm.dayQueue());
        BurnMint.Mint memory hm = bm.getMint(honest);
        assertEq(aq, hm.anchorEnd, "no place taken after the honest mint");
        assertEq(dq, hm.dayEnd);
        // The next honest burn waits only for its own amount.
        uint256 next = _claim(alice, 1e8, _tag("next"));
        _real(next);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertTrue(bm.finalizeMint(next), "a day later: one day's cap, as if nobody had griefed");
        // The lies are slashed: mallory lost half of each bond.
        vm.warp(vm.getBlockTimestamp() + RESPOND + LATE);
        for (uint256 i; i < lies.length; ++i) {
            bm.slashMint(lies[i]);
        }
        assertEq(bm.burnedEth(), (lies.length * BOND) / 2);
        assertEq(bm.ethCredit(mallory), copies.length * BOND, "exact copies: bonds back, no gain");

        // Challenging an honest claim: a prover answers and takes the challenger's bond.
        uint256 c = _claim(alice, 1e8, _tag("c"));
        _real(c);
        _challenge(c);
        address prover = makeAddr("prover");
        vm.prank(prover);
        bm.commitResponse(keccak256(abi.encode(c, prover, keccak256(PROOF))));
        vm.roll(block.number + 1);
        vm.prank(prover);
        bm.respondMint(c, PROOF);
        assertEq(bm.ethCredit(prover), CH_BOND, "the griefer pays the prover");
        _supplyHolds();
    }

    /// If the burn proof were broken and nobody caught it (a false claim accepted), the caps bound
    /// what it mints: per day, the daily cap (one day deep at the start), and per fork, κ of the
    /// subsidy behind its anchor.
    function test_broken_proof_is_capped() public {
        uint64 cp = _tipId();
        uint256 t0 = vm.getBlockTimestamp();
        uint256 d0 = bm.dayCapacity();
        uint256[] memory ids = new uint256[](30);
        for (uint256 i; i < ids.length; ++i) {
            ids[i] = _claim(mallory, cp, 1, mallory, MAX_MINT, i, _tag(bytes32(5000 + i)));
        }
        vm.warp(t0 + WINDOW);
        for (uint256 day; day < 5; ++day) {
            _advance(200); // honest chain growth: the PoW queue is not what binds here
            for (uint256 i; i < ids.length; ++i) {
                if (bm.getMint(ids[i]).status != BurnMint.Status.Minted) {
                    try bm.finalizeMint(ids[i]) {} catch {}
                }
            }
            uint256 bound = bm.dayCapacity() - d0 + bm.dailyMintCap();
            assertLe(bm.totalMinted(), bound, "minted above the daily cap");
            vm.warp(vm.getBlockTimestamp() + 1 days);
        }
        assertLe(zz.balanceOf(mallory), 7e8, "about 1 ZEC a day, never 300 ZEC");
        _supplyHolds();
    }
}
