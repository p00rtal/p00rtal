// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PrivatePoolV2Split} from "../../src/private/v2/PrivatePoolV2Split.sol";
import {PrivatePoolV2, IPoolStarkVerifier} from "../../src/private/v2/PrivatePoolV2.sol";
import {MockSplitVerifierYes, MockHasher} from "./AdapterMocks.sol";

interface IAaveV3PoolMin {
    function supply(address asset, uint256 amount, address onBehalfOf, uint16 referralCode) external;
    function withdraw(address asset, uint256 amount, address to) external returns (uint256);
}

/// LOCAL FORK PROBE, read-only: runs only with `ARB_SEPOLIA_RPC` set (a local fork of Arbitrum
/// Sepolia, chain id 421614; nothing is sent to the chain). Measures, against Aave v3's own
/// contracts: the gas of `supply` and `withdraw`, and whether a raw aToken (rebasing) can be a p00l
/// asset. Addresses: Aave v3 deployment on Arbitrum Sepolia, checked on chain
/// 2026-12-09 (an internal record §2).
contract AaveForkProbe is Test {
    address internal constant AAVE_POOL = 0xBfC91D59fdAA134A4ED45f7B584cAf96D7792Eff;
    address internal constant USDC = 0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d;
    address internal constant A_USDC = 0x460b97BD498E1157530AEb3086301d5225b91216;
    uint256 internal constant CT_LEN = 1185;

    bool internal on;

    function setUp() public {
        string memory rpc = vm.envOr("ARB_SEPOLIA_RPC", string(""));
        on = bytes(rpc).length != 0;
        if (on) vm.createSelectFork(rpc);
    }

    function _digest(uint256 seed) internal pure returns (uint256 d) {
        for (uint256 i; i < 8; ++i) {
            d |= (uint256(keccak256(abi.encode(seed, i))) % 2013265921) << (32 * i);
        }
    }

    function test_aaveSupplyAndRawATokenInAP00l() public {
        if (!on) return;
        assertEq(block.chainid, 421614);
        console2.log("fork block:", block.number);
        deal(USDC, address(this), 10_000e6);
        IERC20(USDC).approve(AAVE_POOL, type(uint256).max);
        uint256 g = gasleft();
        IAaveV3PoolMin(AAVE_POOL).supply(USDC, 5_000e6, address(this), 0);
        console2.log("aave supply gas:", g - gasleft());
        console2.log("aToken balance after supply:", IERC20(A_USDC).balanceOf(address(this)));

        // A p00l that lists the raw aToken (rebasing).
        IERC20[] memory t = new IERC20[](1);
        t[0] = IERC20(A_USDC);
        uint256[] memory dc = new uint256[](1);
        uint256[] memory pc = new uint256[](1);
        uint256[] memory md = new uint256[](1);
        (dc[0], pc[0], md[0]) = (1e12, 1e14, 1e6);
        PrivatePoolV2Split p00l = new PrivatePoolV2Split(
            IPoolStarkVerifier(address(new MockSplitVerifierYes())), address(new MockHasher()), t, dc, pc, md
        );
        IERC20(A_USDC).approve(address(p00l), type(uint256).max);
        uint256 ok;
        uint256 refused;
        // 20 odd amounts: does the aToken's transfer move exactly `amount` (the p00l's FeeOnTransfer check)?
        for (uint256 i; i < 20; ++i) {
            uint256 amt = 1e6 + uint256(keccak256(abi.encode(i))) % 97e6;
            try p00l.deposit(uint32(1), uint96(amt), _digest(i), new bytes(CT_LEN)) {
                ++ok;
            } catch {
                ++refused;
            }
        }
        console2.log("raw aToken deposits accepted:", ok);
        console2.log("raw aToken deposits refused (balance delta != amount):", refused);
        uint256 books = p00l.totals(1);
        uint256 held0 = IERC20(A_USDC).balanceOf(address(p00l));
        console2.log("p00l books / aToken held, now:", books, held0);
        vm.warp(block.timestamp + 30 days);
        uint256 held30 = IERC20(A_USDC).balanceOf(address(p00l));
        console2.log("aToken held after 30 days (books unchanged):", held30);
        console2.log("stranded interest, base units:", held30 - books);

        g = gasleft();
        IAaveV3PoolMin(AAVE_POOL).withdraw(USDC, 1_000e6, address(this));
        console2.log("aave withdraw gas:", g - gasleft());
    }
}
