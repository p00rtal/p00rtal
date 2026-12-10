// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {TesterRegistry} from "../src/TesterRegistry.sol";
import {DeployRegistry} from "../script/DeployRegistry.s.sol";

/// Signs with an EIP-712 digest computed here from the spec, not with the contract's own helper,
/// so a wrong domain or type string in the contract fails the tests instead of agreeing with them.
abstract contract RegistrySigner is Test {
    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant REGISTER_TYPEHASH =
        keccak256("Register(address workerKey,bytes32 claimCommitment,uint64 nonce,uint64 deadline)");

    function _digest(uint256 chainId, address registry, address key, bytes32 c, uint64 nonce, uint64 deadline)
        internal
        pure
        returns (bytes32)
    {
        bytes32 domain = keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("p00rtal-tester-registry"), keccak256("1"), chainId, registry)
        );
        bytes32 s = keccak256(abi.encode(REGISTER_TYPEHASH, key, c, nonce, deadline));
        return keccak256(abi.encodePacked("\x19\x01", domain, s));
    }

    function _signDigest(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _sig(uint256 pk, TesterRegistry reg, bytes32 c, uint64 nonce, uint64 deadline)
        internal
        view
        returns (bytes memory)
    {
        return _signDigest(pk, _digest(block.chainid, address(reg), vm.addr(pk), c, nonce, deadline));
    }

    function _pk(uint256 seed) internal pure returns (uint256) {
        return bound(seed, 1, SECP256K1_N - 1);
    }
}

/// An ERC-1271 wallet that approves every signature: the registry must not accept it.
contract YesWallet {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0x1626ba7e;
    }
}

contract TesterRegistryTest is RegistrySigner {
    TesterRegistry internal reg;
    uint256 internal constant PK = 0xA11CE;
    address internal key;
    address internal relay = makeAddr("relay");
    uint256 internal t0;
    uint64 internal freezeAt;
    uint64 internal dl;
    bytes32 internal constant C1 = keccak256("commitment 1");
    bytes32 internal constant C2 = keccak256("commitment 2");

    function setUp() public {
        vm.warp(1_700_000_000);
        t0 = vm.getBlockTimestamp();
        freezeAt = uint64(t0 + 120 days);
        dl = uint64(t0 + 1 days);
        reg = new TesterRegistry(freezeAt, new address[](0));
        key = vm.addr(PK);
    }

    function _record(address k) internal view returns (bytes32 c, uint64 n) {
        (c, n) = reg.recordOf(k);
    }

    // ---- unit ----

    function test_anyone_submits_and_the_record_is_set() public {
        bytes memory sig = _sig(PK, reg, C1, 1, dl);
        vm.expectEmit(address(reg));
        emit TesterRegistry.Registered(key, C1, 1);
        vm.prank(relay); // no Sepolia ETH needed by the key
        reg.register(key, C1, 1, dl, sig);
        (bytes32 c, uint64 n) = _record(key);
        assertEq(c, C1);
        assertEq(n, 1);
        assertEq(key.balance, 0);
    }

    /// Published house keys can't register, so they never get a testnet claim leaf.
    function test_house_keys_cannot_register() public {
        address[] memory house = new address[](1);
        house[0] = key;
        TesterRegistry r2 = new TesterRegistry(freezeAt, house);
        assertTrue(r2.isExcluded(key));
        assertEq(r2.excludedCount(), 1);
        bytes memory sig = _sig(PK, r2, C1, 1, dl);
        vm.expectRevert(TesterRegistry.Excluded.selector);
        r2.register(key, C1, 1, dl, sig);
        address[] memory bad = new address[](1);
        vm.expectRevert(TesterRegistry.BadParams.selector);
        new TesterRegistry(freezeAt, bad);
    }

    function test_client_helpers_match_the_spec() public {
        assertEq(reg.registerDigest(key, C1, 7, dl), _digest(block.chainid, address(reg), key, C1, 7, dl));
        address a = makeAddr("claim");
        bytes32 salt = keccak256("salt");
        assertEq(reg.commitmentOf(a, salt), keccak256(abi.encode(a, salt)));
    }

    function test_newest_nonce_wins_in_any_order() public {
        bytes memory older = _sig(PK, reg, C1, 1, dl);
        bytes memory newer = _sig(PK, reg, C2, 5, dl);
        reg.register(key, C2, 5, dl, newer); // the relay lands the newer one first
        vm.expectRevert(TesterRegistry.StaleNonce.selector);
        reg.register(key, C1, 1, dl, older); // a withheld older signature cannot roll it back
        (bytes32 c, uint64 n) = _record(key);
        assertEq(c, C2);
        assertEq(n, 5);
    }

    function test_replay_of_the_same_signature_reverts() public {
        bytes memory sig = _sig(PK, reg, C1, 3, dl);
        reg.register(key, C1, 3, dl, sig);
        vm.expectRevert(TesterRegistry.StaleNonce.selector);
        reg.register(key, C1, 3, dl, sig);
    }

    function test_max_nonce_seals_the_record() public {
        reg.register(key, C1, type(uint64).max, dl, _sig(PK, reg, C1, type(uint64).max, dl));
        bytes memory sig = _sig(PK, reg, C2, type(uint64).max, dl);
        vm.expectRevert(TesterRegistry.StaleNonce.selector);
        reg.register(key, C2, type(uint64).max, dl, sig);
    }

    function test_first_nonce_must_be_positive() public {
        bytes memory sig = _sig(PK, reg, C1, 0, dl);
        vm.expectRevert(TesterRegistry.StaleNonce.selector);
        reg.register(key, C1, 0, dl, sig);
    }

    function test_freeze_boundary() public {
        uint64 far = freezeAt + 1 days;
        bytes memory a = _sig(PK, reg, C1, 1, far);
        bytes memory b = _sig(PK, reg, C2, 2, far);
        vm.warp(freezeAt - 1);
        assertFalse(reg.frozen());
        reg.register(key, C1, 1, far, a);
        vm.warp(freezeAt);
        assertTrue(reg.frozen());
        vm.expectRevert(TesterRegistry.Frozen.selector);
        reg.register(key, C2, 2, far, b);
        (bytes32 c,) = _record(key);
        assertEq(c, C1, "the snapshot is the state at freezeAt");
    }

    function test_deadline_boundary() public {
        bytes memory sig = _sig(PK, reg, C1, 1, dl);
        vm.warp(dl + 1);
        vm.expectRevert(TesterRegistry.Expired.selector);
        reg.register(key, C1, 1, dl, sig);
        vm.warp(dl);
        reg.register(key, C1, 1, dl, sig);
    }

    function test_rejects_zero_key_and_zero_commitment() public {
        bytes memory sig = _sig(PK, reg, bytes32(0), 1, dl);
        vm.expectRevert(TesterRegistry.BadParams.selector);
        reg.register(key, bytes32(0), 1, dl, sig);
        vm.expectRevert(TesterRegistry.BadParams.selector);
        reg.register(address(0), C1, 1, dl, hex"");
    }

    function test_rejects_another_keys_signature() public {
        bytes memory sig = _sig(0xB0B, reg, C1, 1, dl);
        vm.expectRevert(TesterRegistry.BadSignature.selector);
        reg.register(key, C1, 1, dl, sig);
    }

    function test_rejects_malleable_high_s_twin() public {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(PK, _digest(block.chainid, address(reg), key, C1, 1, dl));
        bytes memory twin = abi.encodePacked(r, bytes32(SECP256K1_N - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        vm.expectRevert(TesterRegistry.BadSignature.selector);
        reg.register(key, C1, 1, dl, twin);
        reg.register(key, C1, 1, dl, abi.encodePacked(r, s, v));
    }

    function test_rejects_bad_signature_lengths() public {
        bytes memory sig = _sig(PK, reg, C1, 1, dl);
        bytes memory short = new bytes(64);
        for (uint256 i; i < 64; ++i) {
            short[i] = sig[i];
        }
        vm.expectRevert(TesterRegistry.BadSignature.selector);
        reg.register(key, C1, 1, dl, short);
        vm.expectRevert(TesterRegistry.BadSignature.selector);
        reg.register(key, C1, 1, dl, bytes.concat(sig, hex"00"));
    }

    /// EOA keys only: a contract wallet that approves everything still cannot register.
    function test_rejects_erc1271_wallets() public {
        address w = address(new YesWallet());
        bytes memory sig = _sig(PK, reg, C1, 1, dl);
        vm.expectRevert(TesterRegistry.BadSignature.selector);
        reg.register(w, C1, 1, dl, sig);
    }

    function test_signature_for_another_registry_is_rejected() public {
        TesterRegistry other = new TesterRegistry(freezeAt, new address[](0));
        bytes memory sig = _sig(PK, other, C1, 1, dl);
        vm.expectRevert(TesterRegistry.BadSignature.selector);
        reg.register(key, C1, 1, dl, sig);
        other.register(key, C1, 1, dl, sig);
    }

    /// Deployed on "Sepolia"; a chain split (new chain id) must reject signatures of the old one.
    function test_signature_dies_after_a_chain_id_change() public {
        vm.chainId(11155111);
        TesterRegistry sep = new TesterRegistry(freezeAt, new address[](0));
        bytes memory sig = _sig(PK, sep, C1, 1, dl);
        vm.chainId(11155112);
        vm.expectRevert(TesterRegistry.BadSignature.selector);
        sep.register(key, C1, 1, dl, sig);
        vm.chainId(11155111);
        sep.register(key, C1, 1, dl, sig);
    }

    function test_constructor_rejects_a_past_freeze() public {
        vm.expectRevert(TesterRegistry.BadParams.selector);
        new TesterRegistry(uint64(t0), new address[](0));
    }

    function test_gas_register_first_and_update() public {
        bytes memory a = _sig(PK, reg, C1, 1, dl);
        bytes memory b = _sig(PK, reg, C2, 2, dl);
        vm.prank(relay);
        uint256 g = gasleft();
        reg.register(key, C1, 1, dl, a);
        uint256 first = g - gasleft();
        vm.cool(address(reg)); // measure the update as its own transaction would: cold slots
        vm.prank(relay);
        g = gasleft();
        reg.register(key, C2, 2, dl, b);
        uint256 update = g - gasleft();
        emit log_named_uint("register, first (gas; a full tx with --isolate)", first);
        emit log_named_uint("register, update (gas; a full tx with --isolate)", update);
        assertLt(first, 100_000); // ~57k execution; ~81k as a transaction (forge test --isolate)
        assertLt(update, 60_000);
    }

    // ---- fuzz ----

    function testFuzz_register_then_replay(
        uint256 pkSeed,
        bytes32 c,
        uint64 nonce,
        uint256 dlSeed,
        uint256 tSeed,
        address submitter
    ) public {
        uint256 pk = _pk(pkSeed);
        if (c == bytes32(0)) c = bytes32(uint256(1));
        nonce = uint64(bound(nonce, 1, type(uint64).max));
        vm.warp(bound(tSeed, t0, freezeAt - 1));
        uint64 deadline = uint64(bound(dlSeed, vm.getBlockTimestamp(), type(uint64).max));
        address k = vm.addr(pk);
        bytes memory sig = _sig(pk, reg, c, nonce, deadline);
        vm.prank(submitter);
        reg.register(k, c, nonce, deadline, sig);
        (bytes32 rc, uint64 rn) = _record(k);
        assertEq(rc, c);
        assertEq(rn, nonce);
        vm.prank(submitter);
        vm.expectRevert(TesterRegistry.StaleNonce.selector);
        reg.register(k, c, nonce, deadline, sig);
    }

    /// The signature binds every field: change any one and it fails.
    function testFuzz_signature_binds_every_field(uint256 pkSeed, uint8 which, uint64 delta, address otherKey) public {
        uint256 pk = _pk(pkSeed);
        address k = vm.addr(pk);
        delta = uint64(bound(delta, 1, 1_000));
        bytes memory sig = _sig(pk, reg, C1, 10, dl);
        address kk = k;
        bytes32 c = C1;
        uint64 n = 10;
        uint64 d = dl;
        which %= 4;
        if (which == 0) {
            vm.assume(otherKey != k && otherKey != address(0));
            kk = otherKey;
        } else if (which == 1) {
            c = bytes32(uint256(C1) ^ delta);
        } else if (which == 2) {
            n = 10 + delta;
        } else {
            d = dl + delta;
        }
        vm.expectRevert(TesterRegistry.BadSignature.selector);
        reg.register(kk, c, n, d, sig);
    }

    function testFuzz_wrong_signer(uint256 pkSeed, uint256 otherSeed) public {
        uint256 pk = _pk(pkSeed);
        uint256 other = _pk(otherSeed);
        vm.assume(pk != other);
        bytes memory sig = _sig(other, reg, C1, 1, dl);
        vm.expectRevert(TesterRegistry.BadSignature.selector);
        reg.register(vm.addr(pk), C1, 1, dl, sig);
    }

    /// A signature made for any other chain id (same contract address) is rejected.
    function testFuzz_wrong_chain(uint256 pkSeed, uint256 chainId) public {
        vm.assume(chainId != block.chainid);
        uint256 pk = _pk(pkSeed);
        address k = vm.addr(pk);
        bytes memory sig = _signDigest(pk, _digest(chainId, address(reg), k, C1, 1, dl));
        vm.expectRevert(TesterRegistry.BadSignature.selector);
        reg.register(k, C1, 1, dl, sig);
    }

    /// A signature made for any other contract address (same chain) is rejected.
    function testFuzz_wrong_contract(uint256 pkSeed, address other) public {
        vm.assume(other != address(reg));
        uint256 pk = _pk(pkSeed);
        address k = vm.addr(pk);
        bytes memory sig = _signDigest(pk, _digest(block.chainid, other, k, C1, 1, dl));
        vm.expectRevert(TesterRegistry.BadSignature.selector);
        reg.register(k, C1, 1, dl, sig);
    }

    /// Before `freezeAt` a fresh signature lands; from `freezeAt` on, nothing changes.
    function testFuzz_freeze(uint256 tSeed) public {
        uint256 at = bound(tSeed, t0, uint256(freezeAt) + 400 days);
        bytes memory a = _sig(PK, reg, C1, 1, type(uint64).max);
        reg.register(key, C1, 1, type(uint64).max, a);
        bytes memory b = _sig(PK, reg, C2, 2, type(uint64).max);
        vm.warp(at);
        if (at < freezeAt) {
            reg.register(key, C2, 2, type(uint64).max, b);
            (bytes32 c,) = _record(key);
            assertEq(c, C2);
        } else {
            vm.expectRevert(TesterRegistry.Frozen.selector);
            reg.register(key, C2, 2, type(uint64).max, b);
            (bytes32 c,) = _record(key);
            assertEq(c, C1);
        }
    }

    function testFuzz_deadline(uint256 dlSeed, uint256 tSeed) public {
        uint64 deadline = uint64(bound(dlSeed, t0, freezeAt - 1));
        uint256 at = bound(tSeed, t0, freezeAt - 1);
        bytes memory sig = _sig(PK, reg, C1, 1, deadline);
        vm.warp(at);
        if (at > deadline) vm.expectRevert(TesterRegistry.Expired.selector);
        reg.register(key, C1, 1, deadline, sig);
    }

    /// Two signatures in either order: the higher nonce is the final record.
    function testFuzz_nonce_order(uint64 n1, uint64 n2, bool flip) public {
        n1 = uint64(bound(n1, 1, type(uint64).max));
        n2 = uint64(bound(n2, 1, type(uint64).max));
        vm.assume(n1 != n2);
        bytes memory s1 = _sig(PK, reg, C1, n1, dl);
        bytes memory s2 = _sig(PK, reg, C2, n2, dl);
        (uint64 fa, bytes32 ca, bytes memory sa, uint64 fb, bytes32 cb, bytes memory sb) =
            flip ? (n2, C2, s2, n1, C1, s1) : (n1, C1, s1, n2, C2, s2);
        reg.register(key, ca, fa, dl, sa);
        if (fb < fa) vm.expectRevert(TesterRegistry.StaleNonce.selector);
        reg.register(key, cb, fb, dl, sb);
        (bytes32 c, uint64 n) = _record(key);
        assertEq(n, n1 > n2 ? n1 : n2);
        assertEq(c, n1 > n2 ? C1 : C2);
    }
}

contract DeployRegistryTest is Test {
    function test_deploys_on_sepolia_from_env_and_refuses_other_chains() public {
        vm.warp(1_700_000_000);
        DeployRegistry d = new DeployRegistry();
        uint256 freezeAt = vm.getBlockTimestamp() + 200 days;
        vm.setEnv("FREEZE_AT", vm.toString(freezeAt));
        vm.setEnv("HOUSE_KEYS", vm.toString(makeAddr("house LP")));
        vm.chainId(11155111);
        TesterRegistry reg = d.run();
        assertEq(reg.freezeAt(), freezeAt);
        assertFalse(reg.frozen());

        vm.chainId(1);
        vm.expectRevert(bytes("registry deploy: Sepolia, Base Sepolia or anvil only"));
        d.run();
        vm.chainId(11155111);
        vm.setEnv("FREEZE_AT", vm.toString(vm.getBlockTimestamp() + 731 days));
        vm.expectRevert(bytes("FREEZE_AT more than 2 years away"));
        d.run();
        vm.setEnv("FREEZE_AT", vm.toString(vm.getBlockTimestamp()));
        vm.expectRevert(bytes("FREEZE_AT is in the past"));
        d.run();
        vm.setEnv("HOUSE_KEYS", "");
    }

    /// Roadmap A12d (DECISIONS 2026-12-01, F20): the house keys are required on Ethereum Sepolia
    /// too, as on 84532: a public network where anyone could register a house key and earn a
    /// testnet claim leaf for good. Only the local anvil may deploy without them.
    function test_house_keys_required_on_sepolia() public {
        vm.warp(1_700_000_000);
        DeployRegistry d = new DeployRegistry();
        vm.setEnv("FREEZE_AT", vm.toString(vm.getBlockTimestamp() + 90 days));
        address house = makeAddr("house LP");
        vm.chainId(11155111);
        vm.setEnv("HOUSE_KEYS", "");
        vm.expectRevert(bytes("HOUSE_KEYS is required on Sepolia and 84532 (every house worker key)"));
        d.run();
        vm.setEnv("HOUSE_KEYS", vm.toString(house));
        TesterRegistry reg = d.run();
        assertEq(reg.excludedCount(), 1);
        assertTrue(reg.isExcluded(house), "a house key can't register");
        // The local anvil still deploys without them (rehearsals).
        vm.setEnv("HOUSE_KEYS", "");
        vm.chainId(31337);
        assertEq(d.run().excludedCount(), 0);
    }

    /// Item 121 (F12): the demo's registry is on the Base test network (84532), with the house
    /// keys excluded; every mainnet id (Base's 8453 among them) and the other test networks stay
    /// refused.
    function test_deploys_on_the_base_test_network_and_refuses_mainnets(uint256 id) public {
        vm.warp(1_700_000_000);
        DeployRegistry d = new DeployRegistry();
        uint256 freezeAt = vm.getBlockTimestamp() + 90 days;
        vm.setEnv("FREEZE_AT", vm.toString(freezeAt));
        address house = makeAddr("house LP");
        vm.chainId(84532);
        // Audit v0.11 I-20: on the demo's network the house keys are required (a registry without
        // them would let a house key register and earn a testnet claim leaf, for good).
        vm.setEnv("HOUSE_KEYS", "");
        vm.expectRevert(bytes("HOUSE_KEYS is required on Sepolia and 84532 (every house worker key)"));
        d.run();
        vm.setEnv("HOUSE_KEYS", vm.toString(house));
        TesterRegistry reg = d.run();
        assertEq(reg.freezeAt(), freezeAt);
        assertEq(reg.excludedCount(), 1);
        assertTrue(reg.isExcluded(house), "a house key can't register");
        assertFalse(reg.frozen());

        uint256[5] memory refused = [uint256(8453), 1, 42161, 421614, 11155420];
        for (uint256 i; i < refused.length; ++i) {
            vm.chainId(refused[i]);
            vm.expectRevert(bytes("registry deploy: Sepolia, Base Sepolia or anvil only"));
            d.run();
        }
        id = bound(id, 1, type(uint64).max);
        if (id != 11155111 && id != 84532 && id != 31337) {
            vm.chainId(id);
            vm.expectRevert(bytes("registry deploy: Sepolia, Base Sepolia or anvil only"));
            d.run();
        }
        vm.setEnv("HOUSE_KEYS", "");
    }
}
