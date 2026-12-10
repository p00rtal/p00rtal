// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {PrivatePoolV2X} from "../../src/multichain/PrivatePoolV2X.sol";
import {VisitorBase} from "./VisitorBase.sol";

/// Proof-level fuzzing of the real `PoolStarkVerifierP2` split entry points with the four valid
/// visitor spends (two exits on A, two claims on B), at the verifier's own interface: every
/// changed public value, proof byte or word (part 1 and part 2), length, part-1 state, and every
/// swap of parts between two valid spends must be refused; the unmutated spends verify.
/// AI pre-audit hygiene (AUDIT-ethskills-multichain-visitor-2026-12-08), not a professional audit.
contract VisitorVerifierFuzz is VisitorBase {
    bytes[4] internal proof1;
    bytes[4] internal proof2;
    bytes[4] internal state;
    uint256[][4] internal pv;

    function setUp() public {
        _setUpVisitor();
        _visitorDeposits();
        vm.chainId(A);
        _keep(0, pool[A], _spendOf("e1"));
        _keep(1, pool[A], _spendOf("e2"));
        _landExitsAndCarry();
        vm.chainId(B);
        _keep(2, pool[B], _claimSpend("c1"));
        _keep(3, pool[B], _claimSpend("c2"));
    }

    function _keep(uint256 k, PrivatePoolV2X p, Spend memory s) internal {
        proof1[k] = s.t1.proof;
        proof2[k] = s.t2.proof;
        uint256[] memory v1 = _pv1(p, s);
        uint256[] memory v2 = _pv2(p, s);
        assertEq(keccak256(abi.encode(v1)), keccak256(abi.encode(v2)), "both parts' public values");
        pv[k] = v1;
        state[k] = p2.verifyPart1(s.t1.proof, v1);
    }

    function _v1(bytes memory pr, uint256[] memory v) internal view returns (bool ok) {
        try p2.verifyPart1(pr, v) returns (bytes memory) {
            ok = true;
        } catch {}
    }

    function _v2(bytes memory st, bytes memory pr, uint256[] memory v) internal view returns (bool ok) {
        try p2.verifyPart2(keccak256(st), st, pr, v) {
            ok = true;
        } catch {}
    }

    // ------------------------------------------------------------------ controls

    function test_unmutatedVerify() public view {
        for (uint256 k; k < 4; ++k) {
            assertTrue(_v1(proof1[k], pv[k]), "part 1");
            assertTrue(_v2(state[k], proof2[k], pv[k]), "part 2");
            assertEq(keccak256(p2.verifyPart1(proof1[k], pv[k])), keccak256(state[k]), "part 1 is deterministic");
        }
    }

    // ------------------------------------------------------------------ (a) public values

    /// Any public value changed to any other 32-bit word (canonical or not): part 1 refuses.
    function testFuzz_publicValuePart1(uint8 k, uint8 i, uint32 nv) public view {
        uint256[] memory v = pv[k % 4];
        i = uint8(i % 58);
        v[i] = _other(v[i], nv, 32);
        assertFalse(_v1(proof1[k % 4], v));
    }

    /// The same at part 2, with part 1's honest state.
    function testFuzz_publicValuePart2(uint8 k, uint8 i, uint32 nv) public view {
        uint256[] memory v = pv[k % 4];
        i = uint8(i % 58);
        v[i] = _other(v[i], nv, 32);
        assertFalse(_v2(state[k % 4], proof2[k % 4], v));
    }

    /// A public value beyond 32 bits (the verifier's input is uint256[]): refused at both parts.
    function testFuzz_publicValueWide(uint8 k, uint8 i, uint256 hi) public view {
        uint256[] memory v = pv[k % 4];
        i = uint8(i % 58);
        hi = hi | (uint256(1) << 32 + hi % 224);
        v[i] = v[i] | hi;
        assertFalse(_v1(proof1[k % 4], v));
        assertFalse(_v2(state[k % 4], proof2[k % 4], v));
    }

    // ------------------------------------------------------------------ (b) proof bytes / words

    function testFuzz_proof1Byte(uint8 k, uint256 pos, uint256 x) public view {
        assertFalse(_v1(_flip(proof1[k % 4], pos, x), pv[k % 4]));
    }

    function testFuzz_proof1Word(uint8 k, uint256 w, uint256 val) public view {
        assertFalse(_v1(_word(proof1[k % 4], w, val), pv[k % 4]));
    }

    function testFuzz_proof2Byte(uint8 k, uint256 pos, uint256 x) public view {
        assertFalse(_v2(state[k % 4], _flip(proof2[k % 4], pos, x), pv[k % 4]));
    }

    function testFuzz_proof2Word(uint8 k, uint256 w, uint256 val) public view {
        assertFalse(_v2(state[k % 4], _word(proof2[k % 4], w, val), pv[k % 4]));
    }

    /// Truncated or extended proofs (either part).
    function testFuzz_proofLength(uint8 k, bool second, uint16 cut, uint8 extra) public view {
        bytes memory pr = second ? proof2[k % 4] : proof1[k % 4];
        bytes memory m;
        if (extra != 0) {
            m = bytes.concat(pr, new bytes(extra));
        } else {
            uint256 n = 1 + uint256(cut) % pr.length;
            m = new bytes(pr.length - n);
            for (uint256 i; i < m.length; ++i) {
                m[i] = pr[i];
            }
        }
        if (second) assertFalse(_v2(state[k % 4], m, pv[k % 4]));
        else assertFalse(_v1(m, pv[k % 4]));
    }

    // ------------------------------------------------------------------ (c) part 1's state

    /// A changed state, with its own hash (the verifier's input alone, without the p00l's stored
    /// hash): part 2 refuses.
    function testFuzz_stateByte(uint8 k, uint256 pos, uint256 x) public view {
        assertFalse(_v2(_flip(state[k % 4], pos, x), proof2[k % 4], pv[k % 4]));
    }

    function testFuzz_stateWord(uint8 k, uint256 w, uint256 val) public view {
        assertFalse(_v2(_word(state[k % 4], w, val), proof2[k % 4], pv[k % 4]));
    }

    /// The honest state with a hash that is not its own.
    function testFuzz_stateHash(uint8 k, bytes32 h) public view {
        vm.assume(h != keccak256(state[k % 4]));
        bool ok;
        try p2.verifyPart2(h, state[k % 4], proof2[k % 4], pv[k % 4]) {
            ok = true;
        } catch {}
        assertFalse(ok, "a state hash that is not the state's");
    }

    // ------------------------------------------------------------------ (d) swapping parts

    /// Every pair of distinct valid spends X, Y: part 2 of Y on X's state (under X's or Y's public
    /// values), Y's state with X's part 2, and part 1 of X under Y's public values.
    function test_swapPartsAllPairs() public view {
        uint256 n;
        for (uint256 x; x < 4; ++x) {
            for (uint256 y; y < 4; ++y) {
                if (x == y) continue;
                assertFalse(_v2(state[x], proof2[y], pv[x]), "X state, Y part 2, X values");
                assertFalse(_v2(state[x], proof2[y], pv[y]), "X state, Y part 2, Y values");
                assertFalse(_v2(state[y], proof2[x], pv[x]), "Y state, X part 2, X values");
                assertFalse(_v1(proof1[x], pv[y]), "X part 1, Y values");
                n += 4;
            }
        }
        assertEq(n, 48);
    }

    /// Splice: X's part 1 head with Y's tail at a fuzzed cut (and the same for part 2).
    function testFuzz_spliceParts(uint8 kx, uint8 ky, uint256 cut, bool second) public view {
        uint256 x = kx % 4;
        uint256 y = ky % 4;
        vm.assume(x != y);
        bytes memory a = second ? proof2[x] : proof1[x];
        bytes memory b = second ? proof2[y] : proof1[y];
        uint256 n = a.length < b.length ? a.length : b.length;
        uint256 c = 1 + cut % (n - 1);
        bytes memory m = new bytes(b.length);
        for (uint256 i; i < m.length; ++i) {
            m[i] = i < c ? a[i] : b[i];
        }
        vm.assume(keccak256(m) != keccak256(a) && keccak256(m) != keccak256(b));
        if (second) {
            assertFalse(_v2(state[x], m, pv[x]));
            assertFalse(_v2(state[y], m, pv[y]));
        } else {
            assertFalse(_v1(m, pv[x]));
            assertFalse(_v1(m, pv[y]));
        }
    }
}
