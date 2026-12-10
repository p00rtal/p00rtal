// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Script} from "forge-std/Script.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PrivatePoolLazyRoot} from "../../src/private/PrivatePoolLazyRoot.sol";
import {PoolTransactVerifier} from "../../src/private/PoolTransactVerifier.sol";
import {PoolNoteFixtures as N} from "../../test/private/PoolNoteFixtures.sol";
import {PoolTestToken} from "../../test/private/PoolTestTokens.sol";

/// LOCAL TESTING ONLY (anvil, chain 31337). The note-encryption restore scenario on a fresh
/// lazy-root pool: deposits from DEPOSITOR, transacts from RELAYER, folds from a keeper account,
/// all with real ciphertexts and real proofs. Run by crates/p00r-pool-notes/bench/e2e-anvil.sh,
/// which then restores each wallet from its words and the pool's logs. anvil's unlocked default
/// accounts only, no private key.
contract PoolNoteE2E is Script {
    /// anvil's default account 0 (the fixtures' POOL is its 4th CREATE).
    address internal constant DEPLOYER = address(uint160(0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266));
    /// anvil's default account 9 plays the keeper (any account may fold).
    address internal constant KEEPER = address(uint160(0xa0Ee7A142d267C1f36714E4a8F75612F20a79720));

    function run() external {
        require(block.chainid == N.CHAIN_ID, "local anvil only");
        vm.startBroadcast(DEPLOYER);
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
        require(address(pool) == N.POOL, "pool address differs from the fixtures");
        zzec.mint(N.DEPOSITOR, 100e8);
        p00r.mint(N.DEPOSITOR, 1_000e18);
        vm.stopBroadcast();

        vm.startBroadcast(N.DEPOSITOR);
        zzec.approve(address(pool), type(uint256).max);
        p00r.approve(address(pool), type(uint256).max);
        vm.stopBroadcast();
        uint256 d;
        uint256 t;
        for (uint256 i; i < N.STEPS.length; ++i) {
            uint8 k = uint8(N.STEPS[i]);
            if (k == 0) {
                N.Deposit memory x = N.deposit(d++);
                vm.broadcast(N.DEPOSITOR);
                pool.deposit(x.assetId, x.amount, x.p, x.ciphertext);
            } else if (k == 1) {
                vm.broadcast(KEEPER);
                pool.foldRoot();
            } else {
                N.Transact memory x = N.transact(t++);
                vm.broadcast(N.RELAYER);
                pool.transact(x.args, x.ext);
            }
        }
        require(pool.totals(1) == N.TOTAL1 && pool.totals(2) == N.TOTAL2, "totals");
    }
}
