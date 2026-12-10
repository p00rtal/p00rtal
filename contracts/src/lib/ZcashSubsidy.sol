// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title ZcashSubsidy: the Zcash block subsidy from the height, with no oracle (v0.11, spec §2.0).
/// @notice A schedule is `(s0, hNext, interval)`: `s0` zat a block below `hNext`, then floor(s0 / 2^k) for the
/// k-th interval of `interval` blocks from `hNext` on. On mainnet that is NU7's 52,083,333 zat, the halving at
/// 6,132,390 and 5,040,000 blocks between halvings (ZIP 208 with ZIP 218's 25 s case; the deploy asserts the
/// row per network, `tools/econ/subsidy.py`). floor(floor(x / 24) / 2^k) = floor(x / (24 × 2^k)), so the rates
/// are Zcash's own, to the zatoshi.
///
/// `cumulative(h)` is S(h), the modelled subsidy of heights [0, h): S(h + 1) - S(h) is the subsidy of block h.
/// Only differences of S are used (queue places), so the base below NU7 cancels. S is non-decreasing in h, which
/// the FIFO bound of every queue built on it depends on.
///
/// The model is the scheduled subsidy only. From ZIP 237's reissuance height (mainnet 8,939,664) a block also
/// reissues a non-negative part of the NSM balance, which depends on chain state; leaving it out understates the
/// subsidy, the safe direction for a bound on what a fork can anchor.
///
/// The loop walks at most `MAX_HALVINGS` whole intervals; past them it runs at the next rate, which is exact for
/// one more interval. Users keep every height they read below `hNext + MAX_HALVINGS × interval + depth` with
/// `depth <= interval` (constructor checks), so every height they read is exact.
library ZcashSubsidy {
    uint256 internal constant MAX_HALVINGS = 4;
    uint256 internal constant BPS = 10_000;

    /// @notice S(h): the modelled subsidy of heights [0, h), in zat.
    function cumulative(uint256 h, uint256 s0, uint256 hNext, uint256 interval) internal pure returns (uint256 s) {
        if (h <= hNext || interval == 0) return h * s0; // interval 0: no halving, as `subsidyAt`
        s = hNext * s0;
        uint256 rest = h - hNext;
        uint256 rate = s0;
        for (uint256 k; k < MAX_HALVINGS; ++k) {
            rate >>= 1;
            if (rest <= interval) return s + rest * rate;
            s += interval * rate;
            rest -= interval;
        }
        return s + rest * (rate >> 1);
    }

    /// @notice κ × S(h) / 10,000: the anchor capacity at `h` of a queue with slice `kBps`.
    function capacity(uint256 h, uint256 kBps, uint256 s0, uint256 hNext, uint256 interval)
        internal
        pure
        returns (uint256)
    {
        return (kBps * cumulative(h, s0, hNext, interval)) / BPS;
    }

    /// @notice The subsidy of block `h`: s0 below `hNext`, floor(s0 / 2^k) in the k-th interval from it.
    function subsidyAt(uint256 h, uint256 s0, uint256 hNext, uint256 interval) internal pure returns (uint256) {
        if (h < hNext || interval == 0) return s0;
        uint256 k = 1 + (h - hNext) / interval;
        return k > 255 ? 0 : s0 >> k;
    }
}
