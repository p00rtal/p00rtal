// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {TestAsset} from "../src/TestAsset.sol";
import {KnownChains} from "../src/lib/KnownChains.sol";

/// @notice Deploys the demo's three mock assets (spec v0.11.1 item 119), each a `TestAsset` with no
/// value: pUSD (6 decimals, as USDC), pBTC (8, as BTC and WBTC), pETH (18, as ETH). Refused on
/// every known mainnet id: test networks, local and private chains only.
/// Env: MINTER (required: the pool relayer's own minter key, not the faucet's; the only address
/// that can ever mint). The house seeds are minted with that key while the relayer is stopped,
/// so the two never race for its nonce.
///
/// The cap per `mint` call (item 121) is one house seed tranche, the same for every asset at the
/// demo's quoting rates (1 pBTC = 100,000 pUSD, a round label with no source; 1 pETH = 1,680 pUSD,
/// ETH's spot in an internal record; labels for sizing, not prices, since none of these has
/// a value): about 1,000,000 pUSD of each.
///   pUSD 1,000,000 x 10^6  = 10^12 base units. The faucet's 1,000 pUSD claim is 10^9: one call.
///        Its daily float, 200 claims x 1,000 = 200,000 pUSD, is also one call. A claim written
///        for 18 decimals (10^21) is refused.
///   pBTC        10 x 10^8  = 10^9 base units (10 x 100,000 = 1,000,000 pUSD).
///   pETH       600 x 10^18 = 6 x 10^20 base units (600 x 1,680 = 1,008,000 pUSD).
/// A deep house seed of 6,000,000 pUSD's worth of an asset (every visitor of 30 days, 6,000 x
/// 1,000 pUSD, taking the same side) is 6 calls.
///
///   MINTER=0x... forge script script/DeployTestAssets.s.sol --rpc-url $RPC            # simulate
contract DeployTestAssets is Script {
    struct Spec {
        string name;
        string symbol;
        uint8 decimals;
        uint256 mintCap;
    }

    function specs() public pure returns (Spec[3] memory s) {
        s[0] = Spec("p00rtal test USD (no value)", "pUSD", 6, 1_000_000e6);
        s[1] = Spec("p00rtal test BTC (no value)", "pBTC", 8, 10e8);
        s[2] = Spec("p00rtal test ETH (no value)", "pETH", 18, 600e18);
    }

    function run() external returns (TestAsset[3] memory assets) {
        require(!KnownChains.isKnownMainnet(block.chainid), "test assets: never on a mainnet");
        address minter = vm.envAddress("MINTER");
        require(minter != address(0), "MINTER is required");
        Spec[3] memory s = specs();
        vm.startBroadcast();
        for (uint256 i; i < 3; ++i) {
            assets[i] = new TestAsset(s[i].name, s[i].symbol, s[i].decimals, minter, s[i].mintCap);
        }
        vm.stopBroadcast();
        for (uint256 i; i < 3; ++i) {
            require(
                assets[i].minter() == minter && assets[i].decimals() == s[i].decimals
                    && assets[i].mintCap() == s[i].mintCap,
                "readback"
            );
            console2.log(s[i].symbol, address(assets[i]));
        }
    }
}
