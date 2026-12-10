// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {Poseidon2T3} from "./Poseidon2T3.sol";
import {Poseidon2T3Code} from "../../src/private/Poseidon2T3Code.sol";
import {PoseidonT3Circom} from "./PoseidonT3Circom.sol";
import {MockPoolVerifier} from "./MockPoolVerifier.sol";
import {PoolTestToken} from "./PoolTestTokens.sol";
import {PoolTreeHarness} from "./PoolTreeHarness.sol";

contract HashProbe {
    address internal immutable HASHER = Poseidon2T3Code.deploy();

    function p2(uint256 a, uint256 b) external pure returns (uint256) {
        return Poseidon2T3.hash(a, b, 1);
    }

    function p2code(uint256 a, uint256 b) external view returns (uint256) {
        return Poseidon2T3Code.hash(HASHER, a, b, 1);
    }

    function circom(uint256 a, uint256 b) external pure returns (uint256) {
        return PoseidonT3Circom.hash(a, b, 0);
    }

    function empty(uint256 a, uint256 b) external pure returns (uint256) {
        return a ^ b;
    }
}

/// Gas bench (local testing). Prints, does not assert numbers:
///   forge test --match-contract PoolGasBenchTest -vv
/// - one Poseidon2 vs one circom-Poseidon hash (t = 3), call overhead subtracted, and the pool's
///   bytecode hasher (by staticcall, warm);
/// - the tree's insert-pair + root update vs tree size, with cold storage (as in a fresh transaction).
contract PoolGasBenchTest is Test {
    uint256 internal constant R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

    function _gas(HashProbe h, uint8 which, uint256 a, uint256 b) internal view returns (uint256 used) {
        uint256 g = gasleft();
        if (which == 0) h.empty(a, b);
        else if (which == 1) h.p2(a, b);
        else if (which == 2) h.circom(a, b);
        else h.p2code(a, b);
        used = g - gasleft();
    }

    function test_bench_poseidon2_vs_poseidon() public {
        HashProbe h = new HashProbe();
        uint256 a = uint256(keccak256("a")) % R;
        uint256 b = uint256(keccak256("b")) % R;
        // Warm the probe's account first; then the three calls differ only by the hash.
        _gas(h, 0, a, b);
        uint256 base = _gas(h, 0, a, b);
        uint256 p2 = _gas(h, 1, a, b) - base;
        uint256 pc = _gas(h, 2, a, b) - base;
        // The probe deployed the hasher in this transaction, so its account is warm: a pool pays
        // EIP-2929's 2,500 more on its first hash of each transaction.
        uint256 codeWarm = _gas(h, 3, a, b) - base;
        console2.log("Poseidon2 t3, Yul library inlined, hash gas:", p2);
        console2.log("Poseidon (circom) t3, Yul inlined, hash gas:", pc);
        console2.log("Poseidon2 t3, bytecode hasher by staticcall (warm), hash gas:", codeWarm);
        assertLt(p2, pc);
        assertLt(codeWarm, p2);
    }

    function test_bench_tree_gas_vs_size() public {
        IERC20[] memory t = new IERC20[](1);
        t[0] = new PoolTestToken("x", "x", 8);
        uint256[] memory c = new uint256[](1);
        c[0] = 1e20;
        PoolTreeHarness tree = new PoolTreeHarness(new MockPoolVerifier(), t, c, c);
        uint256 a = uint256(keccak256("leaf a")) % R;
        uint256 b = uint256(keccak256("leaf b")) % R;
        // Average over 32 even sizes in [2^k, 2^(k+1)) per k: the cost depends on the size's bits.
        for (uint256 k = 4; k <= 22; k += 2) {
            uint256 sumPair;
            uint256 sumLeaf;
            uint256 maxPair;
            for (uint256 j; j < 32; ++j) {
                uint256 n = ((1 << k) + uint256(keccak256(abi.encode(k, j))) % (1 << k)) & ~uint256(1);
                tree.benchSetSize(uint64(n));
                vm.cool(address(tree));
                uint256 g = gasleft();
                tree.insertPairLeaves(a, b);
                uint256 used = g - gasleft();
                sumPair += used;
                if (used > maxPair) maxPair = used;
                tree.benchSetSize(uint64(n + 1));
                vm.cool(address(tree));
                g = gasleft();
                tree.insertLeaf(a);
                sumLeaf += g - gasleft();
            }
            console2.log("log2 size", k);
            console2.log("  insert pair + root (avg, max):", sumPair / 32, maxPair);
            console2.log("  insert one + root (avg):", sumLeaf / 32);
        }
    }
}
