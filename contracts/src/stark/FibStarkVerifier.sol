// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {StarkVerifier} from "./StarkVerifier.sol";
import {BabyBear4 as F} from "./BabyBear4.sol";

/// @title FibStarkVerifier
/// @notice PQ9's stand-in AIR (local testing, unaudited): Fibonacci in `LANES` parallel lanes,
/// `crates/p00r-stark/src/air.rs`, constraint by constraint and in the same order. Public values
/// `[a, b, x]`: every lane starts at `(a, b + j)`, lane 0 ends with `x` in its right column.
/// It exists to measure the verifier on a real proof; the dispute's AIR replaces it at the public
/// testnet (PQ9), the pool's transfer AIR is PQ13's.
/// The height is not bound (audit v0.12 R-C-I1): `verify` accepts any n in 1..MAX_DEGREE_BITS
/// (20 on the Base Sepolia deploy) and `[a, b, x]` does not carry n, so "verified for (a, b, x)"
/// does not say after how many steps lane 0 reached x; `verifyAndLog`'s event records n. Nothing
/// consumes this contract's verdict. The dispute AIR that replaces it must carry its height in its
/// statement or pin it, as the pool's verifier pins n = 7.
contract FibStarkVerifier is StarkVerifier {
    /// ASCII "fib1", `FIB_AIR_ID` in the crate.
    uint256 public constant FIB_AIR_ID = 0x66696231;

    uint256 public immutable LANES;

    constructor(uint256 lanes, uint256 logBlowup, uint256 numQueries, uint256 powBits, uint256 maxDegreeBits)
        StarkVerifier(FIB_AIR_ID, 2 * lanes, 2 * lanes, 0, 3, logBlowup, numQueries, powBits, maxDegreeBits, false)
    {
        require(lanes > 0, "fib: lanes");
        LANES = lanes;
    }

    function _evalConstraints(
        uint256 localOff,
        uint256 nextOff,
        uint256[] calldata publicValues,
        uint256 isFirstRow,
        uint256 isLastRow,
        uint256 isTransition,
        uint256 alpha
    ) internal view override returns (uint256 acc) {
        uint256 a = F.fromBase(publicValues[0]);
        uint256 b = publicValues[1];
        for (uint256 j = 0; j < LANES; ++j) {
            uint256 l = _opened(localOff, 2 * j);
            uint256 r = _opened(localOff, 2 * j + 1);
            // first row: l = a, r = b + j
            acc = F.add(F.mul(acc, alpha), F.mul(isFirstRow, F.sub(l, a)));
            acc = F.add(F.mul(acc, alpha), F.mul(isFirstRow, F.sub(r, F.fromBase(addmod(b, j, P)))));
            // transition: l' = r, r' = l + r
            acc = F.add(F.mul(acc, alpha), F.mul(isTransition, F.sub(_opened(nextOff, 2 * j), r)));
            acc = F.add(F.mul(acc, alpha), F.mul(isTransition, F.sub(_opened(nextOff, 2 * j + 1), F.add(l, r))));
        }
        // last row, lane 0: r = x
        acc = F.add(F.mul(acc, alpha), F.mul(isLastRow, F.sub(_opened(localOff, 1), F.fromBase(publicValues[2]))));
    }
}
