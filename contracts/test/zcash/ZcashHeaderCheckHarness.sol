// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ZcashHeaderCheck} from "../../src/zcash/ZcashHeaderCheck.sol";

/// Thin external wrapper over ZcashHeaderCheck, so tests can call it with calldata, catch its
/// reverts and cost one call. Not a dispute game: no state, no bonds, no moves.
contract ZcashHeaderCheckHarness {
    function check(bytes calldata h, bytes32 parent, uint32 expectedBits, uint256 powLimit)
        external
        view
        returns (ZcashHeaderCheck.Checked memory)
    {
        return ZcashHeaderCheck.check(h, parent, expectedBits, powLimit);
    }

    /// The check through an inner external call, with the gas of that call: the callee's frame
    /// (ABI decoding, the check, the return) plus the call itself, measured in a fresh frame so the
    /// caller's memory does not count. Transaction intrinsic and calldata gas are not included.
    function measure(bytes calldata h, bytes32 parent, uint32 expectedBits, uint256 powLimit)
        external
        view
        returns (bool ok, bytes memory ret, uint256 gasUsed)
    {
        bytes memory cd = abi.encodeCall(this.check, (h, parent, expectedBits, powLimit));
        uint256 g0 = gasleft();
        (ok, ret) = address(this).staticcall(cd);
        gasUsed = g0 - gasleft();
    }

    /// Gas of Equihash alone, measured the same way.
    function measureEquihash(bytes calldata h) external view returns (uint256 code, uint256 gasUsed) {
        bytes memory cd = abi.encodeCall(this.equihashOnly, (h));
        uint256 g0 = gasleft();
        (bool ok, bytes memory ret) = address(this).staticcall(cd);
        gasUsed = g0 - gasleft();
        require(ok);
        code = abi.decode(ret, (uint256));
    }

    /// 0 valid, 1 collision, 2 order, 3 duplicate, 4 precompile failure.
    function equihashOnly(bytes calldata h) external view returns (uint256) {
        return ZcashHeaderCheck.equihashOnly(h);
    }

    function toTarget(uint256 bits) external pure returns (uint256) {
        return ZcashHeaderCheck.toTarget(bits);
    }
}
