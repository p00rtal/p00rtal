// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Script} from "forge-std/Script.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PrivatePool} from "../../src/private/PrivatePool.sol";
import {PoolTransactVerifier} from "../../src/private/PoolTransactVerifier.sol";
import {PoolFixtures as F} from "../../test/private/PoolFixtures.sol";
import {PoolTestToken} from "../../test/private/PoolTestTokens.sol";
import {PoolCt} from "../../test/private/PoolCt.sol";

/// LOCAL TESTING ONLY (anvil, chain 31337). Deploys the pool with the INSECURE dev-setup verifier
/// and replays the fixtures' scenario with real proofs, so every receipt's gasUsed is a real
/// full-transaction number. Run by crates/p00r-pool-circuit/bench/anvil-gas.sh, which uses anvil's
/// unlocked default accounts (`--unlocked`); no private key is in this repo.
contract PoolGasBench is Script {
    bytes internal constant DEPOSIT_CT = PoolCt.CT;

    function run() external {
        require(block.chainid == 31337, "local anvil only");
        vm.startBroadcast(F.DEPLOYER);
        PoolTestToken zzec = new PoolTestToken("Test zZEC (unbacked)", "tzZEC", 8);
        PoolTestToken p00r = new PoolTestToken("Test p00r (unbacked)", "tp00r", 18);
        PoolTransactVerifier verifier = new PoolTransactVerifier();
        IERC20[] memory tokens = new IERC20[](2);
        tokens[0] = zzec;
        tokens[1] = p00r;
        uint256[] memory dc = new uint256[](2);
        dc[0] = 10e8;
        dc[1] = 1_000_000e18;
        uint256[] memory pc = new uint256[](2);
        pc[0] = 2_000e8;
        pc[1] = 100_000_000e18;
        PrivatePool pool = new PrivatePool(verifier, tokens, dc, pc);
        require(address(pool) == F.POOL, "pool address differs from the fixtures");
        zzec.mint(F.ALICE, 1_000e8);
        p00r.mint(F.ALICE, 1_000e18);
        // The relayer and the recipient start with a token balance, as a busy relayer would.
        zzec.mint(F.RELAYER, 1);
        p00r.mint(F.RELAYER, 1);
        vm.stopBroadcast();

        vm.startBroadcast(F.ALICE);
        zzec.approve(address(pool), type(uint256).max);
        p00r.approve(address(pool), type(uint256).max);
        for (uint256 k; k < F.WARM; ++k) {
            pool.deposit(1, 1, k + 1, PoolCt.CT);
        }
        for (uint256 i; i < F.DEPOSITS; ++i) {
            F.Deposit memory d = F.deposit(i);
            pool.deposit(d.assetId, d.amount, d.p, DEPOSIT_CT);
        }
        vm.stopBroadcast();

        for (uint256 i; i < F.TRANSACTS; ++i) {
            F.Transact memory t = F.transact(i);
            vm.startBroadcast(t.sender);
            pool.transact{value: t.ext.gasDrop}(t.args, t.ext);
            vm.stopBroadcast();
        }
    }
}
