// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Script} from "forge-std/Script.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PrivatePoolLazyRoot} from "../../src/private/PrivatePoolLazyRoot.sol";
import {PoolTransactVerifier} from "../../src/private/PoolTransactVerifier.sol";
import {PoolFixtures as F} from "../../test/private/PoolFixtures.sol";
import {PoolTestToken} from "../../test/private/PoolTestTokens.sol";
import {PoolCt} from "../../test/private/PoolCt.sol";

/// LOCAL TESTING ONLY (anvil, chain 31337). As PoolGasBench, with the lazy-root pool: every
/// deposit and transact is followed by a `foldRoot` from another account (a keeper), so the
/// fixtures' real proofs and ring slots match and each receipt separates the transaction's own
/// cost from the fold. Run by crates/p00r-pool-circuit/bench/anvil-gas.sh with
/// SCRIPT=PoolGasBenchLazy; it uses anvil's unlocked default accounts, no private key.
contract PoolGasBenchLazy is Script {
    /// anvil's default account 9 plays the keeper (any account may fold).
    address internal constant KEEPER = address(uint160(0xa0Ee7A142d267C1f36714E4a8F75612F20a79720));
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
        PrivatePoolLazyRoot pool = new PrivatePoolLazyRoot(
            verifier, tokens, dc, pc, PrivatePoolLazyRoot.FoldConfig(address(0), address(0), address(0), 12 hours, new uint256[](0))
        );
        require(address(pool) == F.POOL, "pool address differs from the fixtures");
        zzec.mint(F.ALICE, 1_000e8);
        p00r.mint(F.ALICE, 1_000e18);
        zzec.mint(F.RELAYER, 1);
        p00r.mint(F.RELAYER, 1);
        vm.stopBroadcast();

        vm.startBroadcast(F.ALICE);
        zzec.approve(address(pool), type(uint256).max);
        p00r.approve(address(pool), type(uint256).max);
        vm.stopBroadcast();
        for (uint256 k; k < F.WARM; ++k) {
            vm.broadcast(F.ALICE);
            pool.deposit(1, 1, k + 1, PoolCt.CT);
            vm.broadcast(KEEPER);
            pool.foldRoot();
        }
        for (uint256 i; i < F.DEPOSITS; ++i) {
            F.Deposit memory d = F.deposit(i);
            vm.broadcast(F.ALICE);
            pool.deposit(d.assetId, d.amount, d.p, DEPOSIT_CT);
            vm.broadcast(KEEPER);
            pool.foldRoot();
        }
        for (uint256 i; i < F.TRANSACTS; ++i) {
            F.Transact memory t = F.transact(i);
            vm.broadcast(t.sender);
            pool.transact{value: t.ext.gasDrop}(t.args, t.ext);
            vm.broadcast(KEEPER);
            pool.foldRoot();
        }
    }
}
