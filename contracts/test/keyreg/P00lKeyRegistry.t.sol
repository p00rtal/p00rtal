// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {P00lKeyRegistry} from "../../src/P00lKeyRegistry.sol";
import {DeployKeyRegistry} from "../../script/DeployKeyRegistry.s.sol";

/// The comparison the design note asks for: the same registration with the 1,184-byte key kept in
/// storage (and returned by a view) instead of emitted as event data. Test-only.
contract StoredKeyRegistry {
    mapping(address => bytes) public ekOf;
    mapping(address => bytes32[2]) public fieldsOf;
    mapping(address => uint64) public nonceOf;

    function registerSelf(bytes32 pk, bytes32 kpk, bytes calldata ek, uint64 nonce) external {
        require(ek.length == 1184 && nonce > nonceOf[msg.sender]);
        ekOf[msg.sender] = ek;
        fieldsOf[msg.sender] = [pk, kpk];
        nonceOf[msg.sender] = nonce;
    }
}

/// Signs with an EIP-712 digest computed here from the spec, not with the contract's helper.
contract P00lKeyRegistryTest is Test {
    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant TYPEHASH =
        keccak256("P00lKey(address owner,bytes32 pk,bytes32 kpk,bytes32 ekHash,uint64 nonce,uint64 deadline)");

    P00lKeyRegistry internal r;
    uint256 internal constant OWNER_PK = 0xB0B;
    address internal owner;
    address internal relay = makeAddr("house executor");
    uint64 internal dl;

    struct V {
        bytes32 pk;
        bytes32 kpk;
        bytes ek;
        bytes32 ekHash;
        bytes32 addrHash;
    }

    V[4] internal v;

    event KeyPublished(bytes32 indexed addrHash, bytes32 pk, bytes32 kpk, bytes32 ekHash, bytes ek);
    event Registered(address indexed owner, bytes32 indexed addrHash, uint64 nonce);

    function setUp() public {
        vm.warp(1_700_000_000);
        vm.roll(4321);
        dl = uint64(block.timestamp + 1 hours);
        r = new P00lKeyRegistry();
        owner = vm.addr(OWNER_PK);
        string memory j = vm.readFile("../crates/p00r-pool-wasm/vectors/pool-keys-v5.json");
        for (uint256 i; i < 4; ++i) {
            string memory k = string.concat(".keys[", vm.toString(i), "]");
            v[i] = V({
                pk: vm.parseJsonBytes32(j, string.concat(k, ".pk")),
                kpk: vm.parseJsonBytes32(j, string.concat(k, ".kpk")),
                ek: vm.parseJsonBytes(j, string.concat(k, ".ek")),
                ekHash: vm.parseJsonBytes32(j, string.concat(k, ".ekHash")),
                addrHash: vm.parseJsonBytes32(j, string.concat(k, ".addrHash"))
            });
        }
    }

    function _digest(address o, bytes32 pk, bytes32 kpk, bytes32 eh, uint64 nonce, uint64 deadline)
        internal
        view
        returns (bytes32)
    {
        bytes32 domain = keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("p00rtal-p00l-key-registry"), keccak256("1"), block.chainid, address(r))
        );
        return keccak256(
            abi.encodePacked("\x19\x01", domain, keccak256(abi.encode(TYPEHASH, o, pk, kpk, eh, nonce, deadline)))
        );
    }

    function _sig(uint256 key, address o, V memory x, uint64 nonce) internal view returns (bytes memory) {
        (uint8 sv, bytes32 sr, bytes32 ss) = vm.sign(key, _digest(o, x.pk, x.kpk, x.ekHash, nonce, dl));
        return abi.encodePacked(sr, ss, sv);
    }

    function _register(V memory x, uint64 nonce) internal returns (bytes32) {
        bytes memory sig = _sig(OWNER_PK, owner, x, nonce);
        vm.prank(relay);
        return r.register(owner, x.pk, x.kpk, x.ekHash, x.ek, dl, nonce, sig);
    }

    // ---- the hashes are the p00l module's (golden vectors from crates/p00r-pool-wasm) ----

    function test_hashes_match_the_rust_vectors() public view {
        for (uint256 i; i < 4; ++i) {
            assertEq(v[i].ek.length, 1184);
            assertEq(r.ekHashOf(v[i].ek), v[i].ekHash, "ekHash");
            assertEq(r.addrHashOf(v[i].pk, v[i].kpk, v[i].ekHash), v[i].addrHash, "addrHash");
        }
        assertEq(r.p00lKeyDigest(owner, v[0].pk, v[0].kpk, v[0].ekHash, 1, dl), _digest(owner, v[0].pk, v[0].kpk, v[0].ekHash, 1, dl));
    }

    // ---- publish ----

    function test_publish_emits_the_key_and_stores_the_block() public {
        vm.expectEmit(address(r));
        emit KeyPublished(v[0].addrHash, v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek);
        vm.prank(relay);
        uint256 g = gasleft();
        bytes32 h = r.publish(v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek);
        g -= gasleft();
        console2.log("publish gas (1,184-byte key, measured in the test)", g);
        assertEq(h, v[0].addrHash);
        assertEq(r.publishedAt(h), 4321);
        vm.expectRevert(P00lKeyRegistry.AlreadyPublished.selector);
        r.publish(v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek);
    }

    function test_publish_refusals() public {
        V memory x = v[1];
        bytes memory bad = bytes.concat(x.ek);
        bad[500] ^= 0x01;
        vm.expectRevert(P00lKeyRegistry.WrongHash.selector);
        r.publish(x.pk, x.kpk, x.ekHash, bad);
        vm.expectRevert(P00lKeyRegistry.WrongHash.selector);
        r.publish(x.pk, x.kpk, x.ekHash, v[2].ek);
        vm.expectRevert(P00lKeyRegistry.BadKeyLength.selector);
        r.publish(x.pk, x.kpk, x.ekHash, bytes.concat(x.ek, hex"00"));
        vm.expectRevert(P00lKeyRegistry.NotPublished.selector);
        r.publish(x.pk, x.kpk, x.ekHash, "");
        // A non-canonical lane of pk (>= BabyBear's p), and zero fields.
        vm.expectRevert(P00lKeyRegistry.BadParams.selector);
        r.publish(x.pk | bytes32(uint256(0xffffffff) << 96), x.kpk, x.ekHash, x.ek);
        vm.expectRevert(P00lKeyRegistry.BadParams.selector);
        r.publish(x.pk, 0, x.ekHash, x.ek);
        vm.expectRevert(P00lKeyRegistry.BadParams.selector);
        r.publish(0, x.kpk, x.ekHash, x.ek);
        vm.expectRevert(P00lKeyRegistry.BadParams.selector);
        r.publish(x.pk, x.kpk, 0, x.ek);
    }

    // ---- register ----

    function test_register_by_signature_publishes_and_records() public {
        vm.expectEmit(address(r));
        emit KeyPublished(v[0].addrHash, v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek);
        vm.expectEmit(address(r));
        emit Registered(owner, v[0].addrHash, 1);
        bytes memory sig = _sig(OWNER_PK, owner, v[0], 1);
        vm.prank(relay);
        uint256 g = gasleft();
        r.register(owner, v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek, dl, 1, sig);
        g -= gasleft();
        console2.log("register gas (first, publishes the 1,184-byte key; measured in the test)", g);
        (bytes32 h, uint64 b, uint64 n) = r.keyOf(owner);
        assertEq(h, v[0].addrHash);
        assertEq(b, 4321);
        assertEq(n, 1);
        (h, b, n) = r.keyOf(relay);
        assertEq(h, 0);
        assertEq(b, 0);
        assertEq(n, 0);
    }

    function test_a_second_owner_of_a_published_key_sends_it_empty() public {
        r.publish(v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek);
        vm.roll(5000);
        uint256 k2 = 0xCAFE;
        address o2 = vm.addr(k2);
        (uint8 sv, bytes32 sr, bytes32 ss) = vm.sign(k2, _digest(o2, v[0].pk, v[0].kpk, v[0].ekHash, 1, dl));
        uint256 g = gasleft();
        r.register(o2, v[0].pk, v[0].kpk, v[0].ekHash, "", dl, 1, abi.encodePacked(sr, ss, sv));
        g -= gasleft();
        console2.log("register gas (key already published, ek empty; measured in the test)", g);
        (bytes32 h, uint64 b,) = r.keyOf(o2);
        assertEq(h, v[0].addrHash);
        assertEq(b, 4321, "the block it was first published in");
        // A non-empty key on an already-published address must still match.
        (sv, sr, ss) = vm.sign(k2, _digest(o2, v[0].pk, v[0].kpk, v[0].ekHash, 2, dl));
        vm.expectRevert(P00lKeyRegistry.WrongHash.selector);
        r.register(o2, v[0].pk, v[0].kpk, v[0].ekHash, v[1].ek, dl, 2, abi.encodePacked(sr, ss, sv));
    }

    function test_bad_signatures() public {
        bytes memory sig = _sig(OWNER_PK, owner, v[0], 1);
        // Signed by someone else.
        bytes memory other = _sig(0xD00D, owner, v[0], 1);
        vm.expectRevert(P00lKeyRegistry.BadSignature.selector);
        r.register(owner, v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek, dl, 1, other);
        // Another owner named with the owner's signature.
        vm.expectRevert(P00lKeyRegistry.BadSignature.selector);
        r.register(relay, v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek, dl, 1, sig);
        // A field changed: kpk, the address's ekHash (with its matching key), nonce, deadline.
        vm.expectRevert(P00lKeyRegistry.BadSignature.selector);
        r.register(owner, v[0].pk, v[1].kpk, v[0].ekHash, v[0].ek, dl, 1, sig);
        vm.expectRevert(P00lKeyRegistry.BadSignature.selector);
        r.register(owner, v[0].pk, v[0].kpk, v[1].ekHash, v[1].ek, dl, 1, sig);
        vm.expectRevert(P00lKeyRegistry.BadSignature.selector);
        r.register(owner, v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek, dl, 2, sig);
        vm.expectRevert(P00lKeyRegistry.BadSignature.selector);
        r.register(owner, v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek, dl + 1, 1, sig);
        // Malformed: short, and high-s.
        vm.expectRevert(P00lKeyRegistry.BadSignature.selector);
        r.register(owner, v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek, dl, 1, hex"1234");
        (uint8 sv, bytes32 sr, bytes32 ss) = vm.sign(OWNER_PK, _digest(owner, v[0].pk, v[0].kpk, v[0].ekHash, 1, dl));
        bytes memory high = abi.encodePacked(sr, bytes32(SECP256K1_N - uint256(ss)), sv == 27 ? uint8(28) : uint8(27));
        vm.expectRevert(P00lKeyRegistry.BadSignature.selector);
        r.register(owner, v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek, dl, 1, high);
        // The zero owner.
        vm.expectRevert(P00lKeyRegistry.BadParams.selector);
        r.register(address(0), v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek, dl, 1, sig);
        // The right one goes through.
        r.register(owner, v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek, dl, 1, sig);
    }

    function test_replay_and_expiry() public {
        bytes memory sig = _sig(OWNER_PK, owner, v[0], 1);
        r.register(owner, v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek, dl, 1, sig);
        vm.expectRevert(P00lKeyRegistry.StaleNonce.selector);
        r.register(owner, v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek, dl, 1, sig);
        vm.expectRevert(P00lKeyRegistry.StaleNonce.selector);
        r.register(owner, v[0].pk, v[0].kpk, v[0].ekHash, "", dl, 1, sig);
        bytes memory s2 = _sig(OWNER_PK, owner, v[1], 2);
        vm.warp(dl + 1);
        vm.expectRevert(P00lKeyRegistry.Expired.selector);
        r.register(owner, v[1].pk, v[1].kpk, v[1].ekHash, v[1].ek, dl, 2, s2);
    }

    function test_wrong_hash_through_register() public {
        bytes memory sig = _sig(OWNER_PK, owner, v[0], 1);
        bytes memory bad = bytes.concat(v[0].ek);
        bad[0] ^= 0x80;
        vm.expectRevert(P00lKeyRegistry.WrongHash.selector);
        r.register(owner, v[0].pk, v[0].kpk, v[0].ekHash, bad, dl, 1, sig);
        vm.expectRevert(P00lKeyRegistry.NotPublished.selector);
        r.register(owner, v[0].pk, v[0].kpk, v[0].ekHash, "", dl, 1, sig);
    }

    function test_rotation_newest_nonce_wins_in_any_order() public {
        bytes memory s1 = _sig(OWNER_PK, owner, v[0], 1);
        bytes memory s5 = _sig(OWNER_PK, owner, v[1], 5);
        bytes memory s3 = _sig(OWNER_PK, owner, v[2], 3);
        _register(v[0], 1);
        vm.roll(4400);
        uint256 g = gasleft();
        r.register(owner, v[1].pk, v[1].kpk, v[1].ekHash, v[1].ek, dl, 5, s5);
        g -= gasleft();
        console2.log("register gas (rotation to a new key; measured in the test)", g);
        (bytes32 h, uint64 b, uint64 n) = r.keyOf(owner);
        assertEq(h, v[1].addrHash);
        assertEq(b, 4400);
        assertEq(n, 5);
        // An older signature submitted late does not roll it back.
        vm.expectRevert(P00lKeyRegistry.StaleNonce.selector);
        r.register(owner, v[2].pk, v[2].kpk, v[2].ekHash, v[2].ek, dl, 3, s3);
        vm.expectRevert(P00lKeyRegistry.StaleNonce.selector);
        r.register(owner, v[0].pk, v[0].kpk, v[0].ekHash, "", dl, 1, s1);
        // The old key stays published (senders holding the old short address still resolve it).
        assertEq(r.publishedAt(v[0].addrHash), 4321);
    }

    function test_register_self() public {
        vm.prank(owner);
        uint256 g = gasleft();
        r.registerSelf(v[3].pk, v[3].kpk, v[3].ekHash, v[3].ek, 1);
        g -= gasleft();
        console2.log("registerSelf gas (publishes the key; measured in the test)", g);
        (bytes32 h,, uint64 n) = r.keyOf(owner);
        assertEq(h, v[3].addrHash);
        assertEq(n, 1);
        vm.prank(owner);
        vm.expectRevert(P00lKeyRegistry.StaleNonce.selector);
        r.registerSelf(v[3].pk, v[3].kpk, v[3].ekHash, "", 1);
    }

    /// The design note's comparison: the key in storage instead of as event data.
    function test_gas_against_the_key_in_storage() public {
        StoredKeyRegistry s = new StoredKeyRegistry();
        vm.prank(owner);
        uint256 g1 = gasleft();
        s.registerSelf(v[0].pk, v[0].kpk, v[0].ek, 1);
        g1 -= gasleft();
        vm.prank(owner);
        uint256 g2 = gasleft();
        r.registerSelf(v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek, 1);
        g2 -= gasleft();
        console2.log("key in storage (37 + 3 slots), execution gas", g1);
        console2.log("P00lKeyRegistry (key as event data, 3 slots), execution gas", g2);
        assertLt(g2, g1);
    }

    // ---- fuzz ----

    /// Any key other than the address's is refused, whatever its bytes.
    function testFuzz_wrong_key_refused(bytes32 seed, uint16 at) public {
        bytes memory k = bytes.concat(v[0].ek);
        uint256 i = bound(at, 0, 1183);
        bytes1 flip = bytes1(uint8(uint256(seed) % 255) + 1);
        k[i] ^= flip;
        vm.expectRevert(P00lKeyRegistry.WrongHash.selector);
        r.publish(v[0].pk, v[0].kpk, v[0].ekHash, k);
        bytes memory sig = _sig(OWNER_PK, owner, v[0], 1);
        vm.expectRevert(P00lKeyRegistry.WrongHash.selector);
        r.register(owner, v[0].pk, v[0].kpk, v[0].ekHash, k, dl, 1, sig);
    }

    /// A signature by any key but the owner's is refused; the owner's goes through once.
    function testFuzz_only_the_owner_signs_once(uint256 ownerKey, uint256 otherKey, uint64 nonce) public {
        ownerKey = bound(ownerKey, 1, SECP256K1_N - 1);
        otherKey = bound(otherKey, 1, SECP256K1_N - 1);
        vm.assume(ownerKey != otherKey);
        nonce = uint64(bound(nonce, 1, type(uint64).max));
        address o = vm.addr(ownerKey);
        bytes memory bad = _sig(otherKey, o, v[2], nonce);
        vm.expectRevert(P00lKeyRegistry.BadSignature.selector);
        r.register(o, v[2].pk, v[2].kpk, v[2].ekHash, v[2].ek, dl, nonce, bad);
        bytes memory good = _sig(ownerKey, o, v[2], nonce);
        r.register(o, v[2].pk, v[2].kpk, v[2].ekHash, v[2].ek, dl, nonce, good);
        vm.expectRevert(P00lKeyRegistry.StaleNonce.selector);
        r.register(o, v[2].pk, v[2].kpk, v[2].ekHash, "", dl, nonce, good);
    }

    /// Over any sequence of nonces, the record is the highest accepted, and a lower or equal one
    /// is refused.
    function testFuzz_rotation_keeps_the_highest_nonce(uint64[6] memory ns, uint8 which) public {
        uint64 best;
        bytes32 bestHash;
        for (uint256 i; i < ns.length; ++i) {
            uint64 n = ns[i];
            V memory x = v[(uint256(which) + i) % 4];
            bytes memory sig = _sig(OWNER_PK, owner, x, n);
            bytes memory ek = r.publishedAt(x.addrHash) == 0 ? x.ek : bytes("");
            if (n <= best) {
                vm.expectRevert(P00lKeyRegistry.StaleNonce.selector);
                r.register(owner, x.pk, x.kpk, x.ekHash, ek, dl, n, sig);
            } else {
                r.register(owner, x.pk, x.kpk, x.ekHash, ek, dl, n, sig);
                (best, bestHash) = (n, x.addrHash);
            }
            (bytes32 h,, uint64 got) = r.keyOf(owner);
            assertEq(got, best);
            assertEq(h, bestHash);
        }
    }

    /// No ETH: the contract has no payable function and no receive.
    function test_no_eth() public {
        vm.deal(address(this), 1 ether);
        (bool ok,) = address(r).call{value: 1}("");
        assertFalse(ok);
        (ok,) = address(r).call{value: 1}(
            abi.encodeCall(r.publish, (v[0].pk, v[0].kpk, v[0].ekHash, v[0].ek))
        );
        assertFalse(ok);
    }

    function test_deploy_script() public {
        vm.chainId(31337);
        P00lKeyRegistry d = new DeployKeyRegistry().run();
        assertEq(d.ADDRESS_VERSION(), 5);
        vm.chainId(1);
        DeployKeyRegistry s = new DeployKeyRegistry();
        vm.expectRevert(bytes("keyreg deploy: Base Sepolia or anvil only"));
        s.run();
    }
}
