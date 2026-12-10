// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {TestZZEC} from "../src/TestZZEC.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {PreBetaAttestedVerifier as V} from "../src/PreBetaAttestedVerifier.sol";
import {IZcashProofVerifier as I} from "../src/interfaces/IZcashProofVerifier.sol";
import {IWorkRewards} from "../src/interfaces/IWorkRewards.sol";

/// The pre-beta trusted verifier (src/PreBetaAttestedVerifier.sol): M-of-N attestation, rotation
/// only by the set itself, expiry, chain binding, and statement binding.
contract PreBetaAttestedVerifierTest is Test {
    V internal v;
    address[] internal set3; // 2-of-3
    uint64 internal expiry;
    bytes internal constant PROOF = hex"01";

    function setUp() public {
        expiry = uint64(vm.getBlockTimestamp() + 30 days);
        set3 = _set(3, 0);
        v = new V(set3, 2, expiry);
    }

    // --------------------------------------------------------------- helpers

    /// `n` distinct addresses in strictly ascending order (the constructor's form).
    function _set(uint256 n, uint256 seed) internal pure returns (address[] memory a) {
        a = new address[](n);
        for (uint256 i; i < n; ++i) {
            a[i] = address(uint160(uint256(keccak256(abi.encode(seed, i)))));
        }
        for (uint256 i = 1; i < n; ++i) {
            for (uint256 j = i; j > 0 && a[j - 1] > a[j]; --j) {
                (a[j - 1], a[j]) = (a[j], a[j - 1]);
            }
        }
    }

    function _cp(uint256 seed) internal pure returns (I.CheckpointStatement memory s) {
        s = I.CheckpointStatement({
            parentHeight: uint32(seed),
            parentHash: keccak256(abi.encode("parent", seed)),
            height: uint32(seed) + 1,
            blockHash: keccak256(abi.encode("blk", seed)),
            ironwoodRoot: keccak256(abi.encode("root", seed)),
            depth: 6,
            parentChainWork: seed,
            chainWork: seed + 1,
            maxTime: uint64(seed) + 2 hours
        });
    }

    function _pay(uint256 seed) internal pure returns (I.PaymentStatement memory s) {
        s = I.PaymentStatement({
            orderId: keccak256(abi.encode("order", seed)),
            fillId: seed,
            recvRoot: keccak256(abi.encode("recv", seed)),
            leafIndex: 3,
            amount: 1e8,
            minHeight: 100,
            maxHeight: 200,
            claimant: address(0xC1),
            beneficiary: address(0xB1),
            fillBinding: keccak256(abi.encode("binding", seed)),
            paymentTag: keccak256(abi.encode("tag", seed)),
            anchorHeight: 210,
            anchorBlockHash: keccak256(abi.encode("anchor", seed)),
            ironwoodRoot: keccak256(abi.encode("iw", seed)),
            lane: 2,
            dataHash: keccak256(abi.encode("data", seed))
        });
    }

    function _attest(V ver, address who, bytes32 key) internal {
        vm.prank(who);
        ver.attest(key);
    }

    function _approve(V ver, address who, address[] memory set, uint8 t) internal {
        vm.prank(who);
        ver.approveRotation(set, t);
    }

    // --------------------------------------------------------------- constructor

    function test_constructor_installs_set() public view {
        assertEq(v.attesters(), set3);
        assertEq(v.threshold(), 2);
        assertEq(v.setVersion(), 0);
        assertEq(v.expiresAt(), expiry);
        assertEq(v.deployChainId(), block.chainid);
        for (uint256 i; i < 3; ++i) {
            assertTrue(v.isAttester(set3[i]));
        }
        assertFalse(v.isAttester(address(this)));
    }

    function test_constructor_refuses_mainnets() public {
        // v0.08 (audit M-5): Base, OP and every other known mainnet too, not only 1 / 42161 / 42170.
        uint256[8] memory ids = [uint256(1), 42161, 42170, 8453, 10, 137, 56, 324];
        for (uint256 i; i < ids.length; ++i) {
            vm.chainId(ids[i]);
            vm.expectRevert(V.MainnetChain.selector);
            new V(set3, 2, expiry);
        }
        vm.chainId(11155111); // a testnet is allowed (expiry keeps it from lingering)
        new V(set3, 2, expiry);
        vm.chainId(84532); // Base Sepolia
        new V(set3, 2, expiry);
        vm.chainId(1882206322); // the pre-beta's private chain
        new V(set3, 2, expiry);
    }

    function test_constructor_expiry_bounds() public {
        uint256 now_ = vm.getBlockTimestamp();
        uint256 max = v.MAX_LIFETIME();
        vm.expectRevert(V.BadExpiry.selector);
        new V(set3, 2, uint64(now_));
        vm.expectRevert(V.BadExpiry.selector);
        new V(set3, 2, uint64(now_ + max + 1));
        new V(set3, 2, uint64(now_ + 1));
        new V(set3, 2, uint64(now_ + max));
    }

    function test_constructor_rejects_bad_sets() public {
        address[] memory empty;
        vm.expectRevert(V.BadSet.selector);
        new V(empty, 1, expiry);

        address[] memory unsorted = _set(3, 0);
        (unsorted[0], unsorted[1]) = (unsorted[1], unsorted[0]);
        vm.expectRevert(V.BadSet.selector);
        new V(unsorted, 2, expiry);

        address[] memory dup = _set(3, 0);
        dup[2] = dup[1];
        vm.expectRevert(V.BadSet.selector);
        new V(dup, 2, expiry);

        address[] memory zero = _set(2, 0);
        zero[0] = address(0);
        vm.expectRevert(V.BadSet.selector);
        new V(zero, 2, expiry);

        vm.expectRevert(V.BadSet.selector);
        new V(_set(17, 0), 9, expiry);
        new V(_set(16, 0), 9, expiry);
    }

    // --------------------------------------------------------------- attestation

    function test_two_of_three() public {
        bytes32 key = v.checkpointKey(_cp(1));
        _attest(v, set3[0], key);
        assertFalse(v.isTrue(key), "one vote is not enough");
        assertFalse(v.verifyCheckpoint(_cp(1), PROOF));
        assertEq(v.votesFor(key), 1);

        vm.expectRevert(V.AlreadyVoted.selector);
        _attest(v, set3[0], key);

        vm.expectEmit(address(v));
        emit V.StatementTrue(key, 0);
        _attest(v, set3[2], key);
        assertTrue(v.verifyCheckpoint(_cp(1), PROOF));
        assertFalse(v.verifyCheckpoint(_cp(1), ""), "an empty proof never verifies (as the sim's)");

        vm.expectRevert(V.AlreadyTrue.selector);
        _attest(v, set3[1], key);
    }

    function test_single_oracle_is_the_sim_flow() public {
        address[] memory one = _set(1, 7);
        V solo = new V(one, 1, expiry);
        bytes32 key = solo.paymentKey(_pay(4));
        _attest(solo, one[0], key);
        assertTrue(solo.verifyPayment(_pay(4), PROOF));
    }

    function test_outsider_cannot_attest_or_rotate() public {
        bytes32 key = v.checkpointKey(_cp(1));
        vm.expectRevert(V.NotAttester.selector);
        v.attest(key);
        vm.expectRevert(V.NotAttester.selector);
        v.approveRotation(_set(3, 9), 2);
    }

    /// For n in [1, 16] and any majority threshold t: a statement is true exactly when t
    /// distinct members have attested it, whichever members and in whatever order.
    function testFuzz_threshold(uint256 n, uint256 t, uint256 k, uint256 seed) public {
        n = bound(n, 1, 16);
        t = bound(t, n / 2 + 1, n);
        k = bound(k, 0, n);
        address[] memory set = _set(n, seed);
        V ver = new V(set, uint8(t), expiry);
        bytes32 key = ver.paymentKey(_pay(seed));
        uint256 start = seed % n;
        for (uint256 i; i < k; ++i) {
            address who = set[(start + i) % n];
            if (i < t) {
                _attest(ver, who, key);
                assertEq(ver.isTrue(key), i + 1 >= t);
            } else {
                vm.expectRevert(V.AlreadyTrue.selector);
                _attest(ver, who, key);
            }
        }
        assertEq(ver.verifyPayment(_pay(seed), PROOF), k >= t);
    }

    /// Only strict majorities are accepted (two disjoint quorums could otherwise exist).
    function testFuzz_threshold_bounds(uint256 n, uint256 t) public {
        n = bound(n, 1, 16);
        t = bound(t, 0, 255);
        bool ok = t > n / 2 && t <= n;
        if (!ok) vm.expectRevert(V.BadSet.selector);
        new V(_set(n, n), uint8(t), expiry);
    }

    // --------------------------------------------------------------- statement binding

    /// An attestation for statement X never verifies a statement Y that differs in any field.
    function testFuzz_checkpoint_binding(uint256 seed, uint8 field, uint256 delta) public {
        delta = bound(delta, 1, type(uint32).max);
        I.CheckpointStatement memory x = _cp(seed % 1e9);
        bytes32 key = v.checkpointKey(x);
        _attest(v, set3[0], key);
        _attest(v, set3[1], key);
        assertTrue(v.verifyCheckpoint(x, PROOF));

        I.CheckpointStatement memory y = _cp(seed % 1e9);
        field = uint8(bound(field, 0, 5));
        if (field == 0) y.parentHeight = uint32(y.parentHeight + delta);
        if (field == 1) y.parentHash = bytes32(uint256(y.parentHash) ^ delta);
        if (field == 2) y.height = uint32(y.height + delta);
        if (field == 3) y.blockHash = bytes32(uint256(y.blockHash) ^ delta);
        if (field == 4) y.ironwoodRoot = bytes32(uint256(y.ironwoodRoot) ^ delta);
        if (field == 5) y.depth = uint32(y.depth + delta);
        assertFalse(v.verifyCheckpoint(y, PROOF));
    }

    function testFuzz_payment_binding(uint256 seed, uint8 field, uint256 delta) public {
        delta = bound(delta, 1, type(uint8).max);
        I.PaymentStatement memory x = _pay(seed);
        bytes32 key = v.paymentKey(x);
        _attest(v, set3[0], key);
        _attest(v, set3[1], key);
        assertTrue(v.verifyPayment(x, PROOF));

        I.PaymentStatement memory y = _pay(seed);
        field = uint8(bound(field, 0, 15));
        if (field == 0) y.orderId = bytes32(uint256(y.orderId) ^ delta);
        if (field == 1) y.fillId = y.fillId ^ delta;
        if (field == 2) y.recvRoot = bytes32(uint256(y.recvRoot) ^ delta);
        if (field == 3) y.leafIndex = uint16(y.leafIndex ^ delta);
        if (field == 4) y.amount = y.amount ^ delta;
        if (field == 5) y.minHeight = uint32(y.minHeight ^ delta);
        if (field == 6) y.maxHeight = uint32(y.maxHeight ^ delta);
        if (field == 7) y.claimant = address(uint160(y.claimant) ^ uint160(delta));
        if (field == 8) y.beneficiary = address(uint160(y.beneficiary) ^ uint160(delta));
        if (field == 9) y.fillBinding = bytes32(uint256(y.fillBinding) ^ delta);
        if (field == 10) y.paymentTag = bytes32(uint256(y.paymentTag) ^ delta);
        if (field == 11) y.anchorHeight = uint32(y.anchorHeight ^ delta);
        if (field == 12) y.anchorBlockHash = bytes32(uint256(y.anchorBlockHash) ^ delta);
        if (field == 13) y.ironwoodRoot = bytes32(uint256(y.ironwoodRoot) ^ delta);
        if (field == 14) y.lane = uint8(y.lane ^ delta);
        if (field == 15) y.dataHash = bytes32(uint256(y.dataHash) ^ delta);
        assertFalse(v.verifyPayment(y, PROOF));
    }

    /// Checkpoint and payment keys live in separate domains.
    function test_kinds_are_separate() public view {
        I.CheckpointStatement memory c = _cp(1);
        I.PaymentStatement memory p = _pay(1);
        assertNotEq(v.checkpointKey(c), v.paymentKey(p));
        // The tags are what separates them, not the field layout.
        assertNotEq(v.checkpointKey(c), keccak256(abi.encode(c)));
        assertNotEq(v.paymentKey(p), keccak256(abi.encode(p)));
    }

    // --------------------------------------------------------------- expiry and chain

    function test_expiry_rejects_everything() public {
        bytes32 key = v.checkpointKey(_cp(1));
        _attest(v, set3[0], key);
        _attest(v, set3[1], key);

        vm.warp(expiry - 1);
        assertTrue(v.verifyCheckpoint(_cp(1), PROOF), "live until expiresAt");

        vm.warp(expiry);
        assertFalse(v.verifyCheckpoint(_cp(1), PROOF), "a true statement no longer verifies");
        bytes32 other = v.checkpointKey(_cp(2));
        vm.expectRevert(V.Expired.selector);
        _attest(v, set3[0], other);
        vm.expectRevert(V.Expired.selector);
        _approve(v, set3[0], _set(3, 9), 2);
    }

    function test_wrong_chain_rejects_everything() public {
        bytes32 key = v.paymentKey(_pay(1));
        _attest(v, set3[0], key);
        _attest(v, set3[1], key);
        assertTrue(v.verifyPayment(_pay(1), PROOF));

        vm.chainId(block.chainid + 1); // e.g. a fork that changed its chain id
        assertFalse(v.verifyPayment(_pay(1), PROOF));
        bytes32 other = v.paymentKey(_pay(2));
        vm.expectRevert(V.WrongChain.selector);
        _attest(v, set3[0], other);
        vm.expectRevert(V.WrongChain.selector);
        _approve(v, set3[0], _set(3, 9), 2);
    }

    // --------------------------------------------------------------- rotation

    function test_rotation_by_the_set_only() public {
        address[] memory next = _set(5, 9);
        bytes32 truth = v.checkpointKey(_cp(1));
        _attest(v, set3[0], truth);
        _attest(v, set3[1], truth);
        bytes32 pending = v.checkpointKey(_cp(2));
        _attest(v, set3[0], pending);

        bytes32 id = v.rotationId(next, 3);
        _approve(v, set3[0], next, 3);
        assertEq(v.approvalsFor(id), 1);
        assertEq(v.setVersion(), 0, "one approval of 2 does not rotate");
        vm.expectRevert(V.AlreadyVoted.selector);
        _approve(v, set3[0], next, 3);

        vm.expectEmit(address(v));
        emit V.AttesterSetRotated(1, next, 3);
        _approve(v, set3[1], next, 3);
        assertEq(v.setVersion(), 1);
        assertEq(v.attesters(), next);
        assertEq(v.threshold(), 3);

        assertTrue(v.isTrue(truth), "a true statement stays true");
        assertEq(v.votesFor(pending), 0, "pending votes lapse");
        for (uint256 i; i < 3; ++i) {
            assertFalse(v.isAttester(set3[i]));
            vm.expectRevert(V.NotAttester.selector);
            _attest(v, set3[i], pending);
        }
        for (uint256 i; i < 3; ++i) {
            _attest(v, next[i], pending);
        }
        assertTrue(v.isTrue(pending));
    }

    function test_rotation_rejects_bad_sets() public {
        address[] memory next = _set(4, 9);
        vm.expectRevert(V.BadSet.selector);
        _approve(v, set3[0], next, 2); // 2 of 4 is not a majority
        address[] memory empty;
        vm.expectRevert(V.BadSet.selector);
        _approve(v, set3[0], empty, 1);
    }

    /// Approvals for a proposal made under one set don't count once the set has rotated.
    function test_stale_approvals_lapse() public {
        address[] memory a = _set(3, 9);
        address[] memory b = _set(3, 10);
        _approve(v, set3[0], b, 2); // pending
        _approve(v, set3[1], a, 2);
        _approve(v, set3[2], a, 2); // rotates to a
        assertEq(v.attesters(), a);
        // set3[0]'s approval of b was for version 0; a's members start from zero.
        bytes32 id = v.rotationId(b, 2);
        assertEq(v.approvalsFor(id), 0);
        _approve(v, a[0], b, 2);
        assertEq(v.attesters(), a);
        _approve(v, a[1], b, 2);
        assertEq(v.attesters(), b);
    }

    /// Any majority set rotates to any majority set exactly when `threshold` of its members
    /// approve; the new set then attests with its own threshold.
    function testFuzz_rotation(uint256 n, uint256 t, uint256 n2, uint256 t2, uint256 k, uint256 seed) public {
        n = bound(n, 1, 16);
        t = bound(t, n / 2 + 1, n);
        n2 = bound(n2, 1, 16);
        t2 = bound(t2, n2 / 2 + 1, n2);
        k = bound(k, 1, n);
        address[] memory set = _set(n, seed);
        address[] memory next = _set(n2, ~seed);
        V ver = new V(set, uint8(t), expiry);
        // The t-th approval rotates the set; after that the old members are no longer attesters.
        uint256 approvals = k < t ? k : t;
        for (uint256 i; i < approvals; ++i) {
            _approve(ver, set[i], next, uint8(t2));
        }
        bool rotated = k >= t;
        assertEq(ver.setVersion(), rotated ? 1 : 0);
        assertEq(ver.attesters(), rotated ? next : set);

        address[] memory live = rotated ? next : set;
        uint256 th = rotated ? t2 : t;
        bytes32 key = ver.checkpointKey(_cp(seed % 1e9));
        for (uint256 i; i < th; ++i) {
            assertFalse(ver.isTrue(key));
            _attest(ver, live[i], key);
        }
        assertTrue(ver.verifyCheckpoint(_cp(seed % 1e9), PROOF));
    }
}

/// The verifier wired into the real light client: a challenged true checkpoint is proven once the
/// set attests it, and slashed if the attesters never do (or the verifier has expired).
contract PreBetaVerifierLightClientTest is Test {
    V internal v;
    ZcashLightClient internal lc;
    address[] internal set3;
    address internal poster = makeAddr("poster");
    address internal challenger = makeAddr("challenger");
    uint32 internal constant GENESIS = 1_000_000;
    bytes32 internal constant GENESIS_HASH = keccak256("genesis");
    uint32 internal constant DEPTH = 6;
    uint64 internal constant WINDOW = 20 minutes;
    uint64 internal constant RESPOND = 2 hours;

    function setUp() public {
        set3 = new address[](3);
        set3[0] = address(0xA1);
        set3[1] = address(0xA2);
        set3[2] = address(0xA3);
        v = new V(set3, 2, uint64(vm.getBlockTimestamp() + 30 days));
        lc = new ZcashLightClient(
            ZcashLightClient.Params({
                zZEC: IERC20(address(new TestZZEC())),
                verifier: I(address(v)),
                treasury: makeAddr("treasury"),
                maxHeight: 2_000_000,
                depth: DEPTH,
                checkpointBond: 0.01 ether,
                challengerBond: 0.02 ether,
                challengeWindow: WINDOW,
                respondWindow: RESPOND,
                poolDrainBlocks: 24_192,
                epochBps: 1_000,
                rewards: IWorkRewards(address(0)),
                disputeBuffer: 1 days,
                escrow: address(0),
                lateRespondWindow: 22 hours,
                timeSlack: 2 hours,
                maxSpan: 1_000,
                challengerBondGas: 0,
                genesisChainWork: GENESIS,
                maxBlockWork: 0,
                burnMint: address(0),
                conflictWindow: 2 * WINDOW + RESPOND + 22 hours, // item 117: the deploy default
                challengePenaltyCap: 6, // A12d: MAX_PENALTY, the mainnet behaviour
                workerGate: address(0) // B19: no worker gate
            }),
            GENESIS,
            GENESIS_HASH,
            keccak256("root-genesis")
        );
        vm.deal(poster, 1 ether);
        vm.deal(challenger, 1 ether);
    }

    function _postAndChallenge() internal returns (uint64 id, I.CheckpointStatement memory s) {
        uint32 h = GENESIS + 50;
        vm.prank(poster);
        id = lc.postCheckpoint{value: 0.01 ether}(h, keccak256("blk"), keccak256("root"), h);
        s = lc.checkpointStatement(id);
        assertEq(s.parentChainWork, GENESIS);
        assertEq(s.chainWork, h);
        assertEq(s.maxTime, vm.getBlockTimestamp() + 2 hours);
        vm.prank(challenger);
        lc.challengeCheckpoint{value: 0.02 ether}(id, bytes32(0)); // uncommitted: accepted all the same
    }

    function test_true_checkpoint_is_proven() public {
        (uint64 id, I.CheckpointStatement memory s) = _postAndChallenge();
        bytes32 key = v.checkpointKey(s);
        vm.prank(set3[0]);
        v.attest(key);
        vm.expectRevert(ZcashLightClient.InvalidProof.selector);
        lc.respondCheckpoint(id, hex"01"); // 1 of 2
        vm.prank(set3[1]);
        v.attest(key);
        lc.respondCheckpoint(id, hex"01");
        assertEq(uint8(lc.checkpoint(id).status), uint8(ZcashLightClient.Status.Proven));
    }

    function test_after_expiry_a_true_checkpoint_cannot_be_proven() public {
        vm.warp(v.expiresAt() - 10 minutes);
        (uint64 id, I.CheckpointStatement memory s) = _postAndChallenge();
        bytes32 key = v.checkpointKey(s);
        vm.prank(set3[0]);
        v.attest(key);
        vm.prank(set3[1]);
        v.attest(key);
        vm.warp(v.expiresAt());
        vm.expectRevert(ZcashLightClient.InvalidProof.selector);
        lc.respondCheckpoint(id, hex"01");
        vm.warp(vm.getBlockTimestamp() + RESPOND + 22 hours + 1); // both stages
        lc.slashCheckpoint(id);
        assertEq(uint8(lc.checkpoint(id).status), uint8(ZcashLightClient.Status.Rejected));
    }
}

/// One call of each kind, for the gas table (`forge test --match-contract PreBetaVerifierGas --isolate --gas-report`).
contract PreBetaVerifierGas is Test {
    function test_gas_probe() public {
        address[] memory one = new address[](1);
        one[0] = address(0xA1);
        address[] memory three = new address[](3);
        (three[0], three[1], three[2]) = (address(0xA1), address(0xA2), address(0xA3));
        address[] memory five = new address[](5);
        for (uint256 i; i < 5; ++i) {
            five[i] = address(uint160(0xB1 + i));
        }
        uint64 exp = uint64(vm.getBlockTimestamp() + 30 days);
        V solo = new V(one, 1, exp);
        V v = new V(three, 2, exp);

        I.CheckpointStatement memory c =
            I.CheckpointStatement(1, keccak256("p"), 2, keccak256("b"), keccak256("r"), 6, 1, 2, 100);
        bytes32 soloKey = solo.checkpointKey(c);
        vm.prank(one[0]);
        solo.attest(soloKey); // 1-of-1: the sim/pre-beta oracle flow
        solo.verifyCheckpoint(c, hex"01");

        bytes32 key = v.checkpointKey(c);
        vm.prank(three[0]);
        v.attest(key); // 2-of-3, first vote
        vm.prank(three[1]);
        v.attest(key); // 2-of-3, deciding vote
        v.verifyCheckpoint(c, hex"01");

        I.PaymentStatement memory p;
        p.fillId = 1;
        p.lane = 2;
        bytes32 pkey = v.paymentKey(p);
        vm.prank(three[0]);
        v.attest(pkey);
        vm.prank(three[1]);
        v.attest(pkey);
        v.verifyPayment(p, hex"01");

        vm.prank(three[0]);
        v.approveRotation(five, 3);
        vm.prank(three[1]);
        v.approveRotation(five, 3); // 3 -> 5 attesters
        assertEq(v.attesters(), five);
    }
}
