// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title TrailingCredit: a cheap trailing-12-month sum (one storage slot per account).
/// @notice Amounts are booked into fixed 365-day windows counted from `start`. The trailing sum
/// at time `t` is the current window's total plus the previous window's total weighted by the
/// part of it that is still inside the last 365 days (the sliding-window estimate):
///
///     trailing(t) = cur + prev * (WINDOW - (t - start) % WINDOW) / WINDOW
///
/// It assumes the previous window's amounts were spread evenly. It is exact for amounts booked in
/// the current window, never counts anything older than two windows, and falls to zero one full
/// window after the last booking. Used for the cold-reward earning cap (`ColdRewards`).
library TrailingCredit {
    uint256 internal constant WINDOW = 365 days;

    struct Data {
        uint32 window; // index of the window `cur` belongs to
        uint112 cur;
        uint112 prev;
    }

    /// @dev Book `amount` at `block.timestamp` (saturates at 2^112 - 1, far above any supply).
    function add(Data storage d, uint256 start, uint256 amount) internal {
        uint256 w = (block.timestamp - start) / WINDOW;
        Data memory m = d;
        if (w != m.window) {
            m.prev = w == uint256(m.window) + 1 ? m.cur : 0;
            m.cur = 0;
            // forge-lint: disable-next-line(unsafe-typecast) -- 2^32 windows of 365 days
            m.window = uint32(w);
        }
        uint256 c = uint256(m.cur) + amount;
        // forge-lint: disable-next-line(unsafe-typecast) -- saturated to the type's maximum
        m.cur = c > type(uint112).max ? type(uint112).max : uint112(c);
        d.window = m.window;
        d.cur = m.cur;
        d.prev = m.prev;
    }

    /// @dev The trailing sum at time `t >= start`.
    function get(Data memory d, uint256 start, uint256 t) internal pure returns (uint256) {
        uint256 w = (t - start) / WINDOW;
        uint256 cur = d.cur;
        uint256 prev = d.prev;
        if (w == uint256(d.window) + 1) {
            (prev, cur) = (cur, 0);
        } else if (w > uint256(d.window) + 1) {
            return 0;
        }
        return cur + (prev * (WINDOW - (t - start) % WINDOW)) / WINDOW;
    }
}
