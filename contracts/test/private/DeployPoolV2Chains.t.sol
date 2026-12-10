// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test} from "forge-std/Test.sol";
import {DeployPoolV2} from "../../script/private/DeployPoolV2.s.sol";

/// Where `DeployPoolV2` may deploy: 84532, the local anvil ids, and the one private chain
/// PRIVATE_CHAIN_ID names (the container rehearsal's anvil), never a known public id named so.
contract DeployPoolV2ChainsTest is Test {
    DeployPoolV2 s;

    function setUp() public {
        s = new DeployPoolV2();
    }

    function test_where_it_may_deploy() public view {
        assertTrue(s.allowed(84532));
        assertTrue(s.allowed(31337));
        assertTrue(s.allowed(31338));
        // The rehearsal's private chain only when named.
        assertFalse(s.allowed(1882206322), "an unnamed private id");
        assertTrue(s.allowed(1882206322, 1882206322), "the named private chain");
        assertFalse(s.allowed(1882206322, 1882206323), "another id named");
        assertTrue(s.allowed(31337, 1882206322), "local ids whatever is named");
        // Mainnets and the other public test networks, named or not.
        uint256[8] memory pub = [uint256(1), 8453, 42161, 42170, 10, 137, 11155111, 421614];
        for (uint256 i; i < 8; ++i) {
            assertFalse(s.allowed(pub[i]), "a public id");
            assertFalse(s.allowed(pub[i], pub[i]), "a public id can't be named private");
        }
    }

    function testFuzz_naming_opens_only_that_id(uint256 id, uint256 named) public view {
        id = bound(id, 0, type(uint64).max);
        named = bound(named, 1, type(uint64).max);
        if (id == named) return;
        assertEq(s.allowed(id, named), s.allowed(id), "naming another id changes nothing");
    }
}
