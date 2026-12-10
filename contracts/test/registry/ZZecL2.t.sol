// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ZZecL2} from "../../src/registry/ZZecL2.sol";

/// Gate L-34 (spec R-02), the token half: `ZZecL2` (spec §2.5).
contract ZZecL2Test is Test {
    ZZecL2 internal t;
    address internal minter = makeAddr("registry");

    function setUp() public {
        vm.chainId(31338);
        t = new ZZecL2(minter);
    }

    function test_metadata() public view {
        assertEq(t.name(), "zZEC");
        assertEq(t.symbol(), "zZEC");
        assertEq(t.decimals(), 8);
        assertEq(t.minter(), minter);
        assertEq(t.totalSupply(), 0);
    }

    function test_zero_minter_refused() public {
        vm.expectRevert(ZZecL2.ZeroMinter.selector);
        new ZZecL2(address(0));
    }

    /// I-R3: nobody but the registry mints.
    /// forge-config: default.fuzz.runs = 10000
    /// forge-config: r3.fuzz.runs = 10000
    function testFuzz_IR3_only_the_minter_mints(address who, uint96 amount) public {
        vm.assume(who != minter && who != address(0));
        vm.prank(who);
        vm.expectRevert(ZZecL2.NotMinter.selector);
        t.mint(who, amount);
        vm.prank(minter);
        t.mint(who, amount);
        assertEq(t.balanceOf(who), amount);
        assertEq(t.totalSupply(), amount);
    }

    /// The permit domain is ("zZEC", "1") on this chain, as `ZZEC`'s.
    function test_permit_domain_and_use() public {
        (address owner, uint256 pk) = makeAddrAndKey("owner");
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("zZEC"),
                keccak256("1"),
                block.chainid,
                address(t)
            )
        );
        assertEq(t.DOMAIN_SEPARATOR(), domain);
        uint256 deadline = block.timestamp + 1;
        bytes32 sh = keccak256(
            abi.encode(
                keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"),
                owner,
                address(this),
                5,
                0,
                deadline
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, keccak256(abi.encodePacked("\x19\x01", domain, sh)));
        t.permit(owner, address(this), 5, deadline, v, r, s);
        assertEq(t.allowance(owner, address(this)), 5);
    }
}
