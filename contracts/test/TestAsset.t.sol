// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Base} from "./Base.t.sol";
import {P00rtalEscrowBase} from "../src/P00rtalEscrowBase.sol";
import {TestAsset} from "../src/TestAsset.sol";
import {DeployTestAssets} from "../script/DeployTestAssets.s.sol";

/// v0.11.1 item 119: the demo's mock assets (pUSD, pBTC, pETH). Minted only by the faucet's key,
/// named "(no value)", and never accepted by the escrow, which moves only its own zZEC.
contract TestAssetTest is Base {
    address internal minter = makeAddr("faucet key");
    address internal visitor = makeAddr("visitor");
    TestAsset internal pusd;

    function setUp() public override {
        super.setUp();
        pusd = new TestAsset("p00rtal test USD (no value)", "pUSD", 6, minter, PUSD_CAP);
    }

    uint256 internal constant PUSD_CAP = 1_000_000e6;

    function test_deploy_script_names_symbols_and_decimals() public {
        vm.chainId(84532); // Base Sepolia
        vm.setEnv("MINTER", vm.toString(minter));
        DeployTestAssets s = new DeployTestAssets();
        TestAsset[3] memory a = s.run();
        string[3] memory names =
            ["p00rtal test USD (no value)", "p00rtal test BTC (no value)", "p00rtal test ETH (no value)"];
        string[3] memory symbols = ["pUSD", "pBTC", "pETH"];
        uint8[3] memory dec = [6, 8, 18];
        // Item 121: one house tranche a call, about 1,000,000 pUSD of each at the demo's rates.
        uint256[3] memory caps = [uint256(1_000_000e6), 10e8, 600e18];
        for (uint256 i; i < 3; ++i) {
            assertEq(a[i].name(), names[i]);
            assertEq(a[i].symbol(), symbols[i]);
            assertEq(a[i].decimals(), dec[i]);
            assertEq(a[i].mintCap(), caps[i]);
            // In whole pUSD at the demo's quoting rates (1, 100,000, 1,680): 1,000,000 to 1,010,000.
            uint256 usd = a[i].mintCap() * [uint256(1), 100_000, 1680][i] / 10 ** dec[i];
            assertGe(usd, 1_000_000);
            assertLe(usd, 1_010_000);
            assertEq(a[i].minter(), minter);
            assertEq(a[i].totalSupply(), 0, "nothing minted at deploy");
        }
        vm.chainId(8453); // Base mainnet
        vm.expectRevert(bytes("test assets: never on a mainnet"));
        s.run();
        vm.chainId(1);
        vm.expectRevert(bytes("test assets: never on a mainnet"));
        s.run();
        vm.setEnv("MINTER", "");
    }

    function test_only_the_minter_mints(address caller, uint256 amount) public {
        if (caller == minter) caller = address(uint160(minter) ^ 1);
        amount = bound(amount, 1, PUSD_CAP);
        vm.prank(caller);
        vm.expectRevert(TestAsset.NotMinter.selector);
        pusd.mint(caller, amount);
        vm.prank(minter);
        pusd.mint(visitor, amount);
        assertEq(pusd.balanceOf(visitor), amount);
        assertEq(pusd.totalSupply(), amount);
    }

    function test_constructor_refuses_bad_params() public {
        vm.expectRevert(TestAsset.BadParams.selector);
        new TestAsset("x (no value)", "x", 6, address(0), 1);
        vm.expectRevert(TestAsset.BadParams.selector);
        new TestAsset("x (no value)", "x", 19, minter, 1);
        vm.expectRevert(TestAsset.BadParams.selector);
        new TestAsset("x (no value)", "", 6, minter, 1);
        vm.expectRevert(TestAsset.BadParams.selector);
        new TestAsset("x (no value)", "x", 6, minter, 0);
    }

    /// Item 121: the cap per call, at the limit and one unit beyond, in two calls and in one.
    function test_mint_cap_per_call() public {
        vm.startPrank(minter);
        pusd.mint(visitor, PUSD_CAP);
        vm.expectRevert(TestAsset.MintCapExceeded.selector);
        pusd.mint(visitor, PUSD_CAP + 1);
        pusd.mint(visitor, PUSD_CAP); // a cap per call, not a supply cap
        vm.stopPrank();
        assertEq(pusd.balanceOf(visitor), 2 * PUSD_CAP);
        assertEq(pusd.totalSupply(), 2 * PUSD_CAP, "the refused call minted nothing");
    }

    /// The faucet's 1,000 pUSD claim is one call; the same claim written for 18 decimals (10^21
    /// base units, a units slip) and any amount above the cap revert and mint nothing.
    function test_mint_cap_refuses_a_units_slip(uint256 amount) public {
        vm.startPrank(minter);
        pusd.mint(visitor, 1_000e6);
        vm.expectRevert(TestAsset.MintCapExceeded.selector);
        pusd.mint(visitor, 1_000e18);
        amount = bound(amount, PUSD_CAP + 1, type(uint256).max);
        vm.expectRevert(TestAsset.MintCapExceeded.selector);
        pusd.mint(visitor, amount);
        vm.stopPrank();
        assertEq(pusd.totalSupply(), 1_000e6);
    }

    function test_permit() public {
        uint256 pk = 0xB0B;
        address owner = vm.addr(pk);
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"),
                owner,
                visitor,
                1e6,
                pusd.nonces(owner),
                deadline
            )
        );
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(pk, keccak256(abi.encodePacked("\x19\x01", pusd.DOMAIN_SEPARATOR(), structHash)));
        pusd.permit(owner, visitor, 1e6, deadline, v, r, s);
        assertEq(pusd.allowance(owner, visitor), 1e6);
        assertEq(pusd.nonces(owner), 1);
    }

    /// A visitor holding only pUSD, approved to the escrow, cannot open an order: the escrow pulls
    /// its immutable zZEC (`P00rtalEscrowBase._zZEC`), never the pUSD. Nothing moves.
    function test_a_mock_asset_cannot_open_an_order(uint256 amount) public {
        amount = bound(amount, 1e6, MAX_FILL);
        vm.prank(minter);
        pusd.mint(visitor, amount);
        assertEq(token.balanceOf(visitor), 0, "no zZEC");
        assertTrue(address(escrow.zZEC()) != address(pusd));
        P00rtalEscrowBase.Order memory o = _order(visitor, amount, _minFillFor(amount));
        o.direction = 0;
        vm.startPrank(visitor);
        pusd.approve(address(escrow), amount);
        vm.expectRevert();
        _x().open(o);
        vm.stopPrank();
        assertEq(pusd.balanceOf(visitor), amount, "the pUSD stayed with the visitor");
        assertEq(pusd.balanceOf(address(escrow)), 0);
        assertEq(pusd.allowance(visitor, address(escrow)), amount, "untouched");
        // The same order opens once the visitor holds and approves zZEC: the revert was the asset.
        deal(address(token), visitor, amount);
        vm.startPrank(visitor);
        token.approve(address(escrow), amount);
        _x().open(o);
        vm.stopPrank();
        assertEq(token.balanceOf(visitor), 0, "the zZEC went in");
        assertEq(pusd.balanceOf(visitor), amount, "the pUSD never did");
        assertEq(pusd.balanceOf(address(escrow)), 0);
    }
}
