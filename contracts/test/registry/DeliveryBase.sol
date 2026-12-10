// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ZZEC} from "../../src/ZZEC.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {ZZecRegistryL1} from "../../src/registry/ZZecRegistryL1.sol";
import {MintDelivery} from "../../src/registry/MintDelivery.sol";
import {IBurnMintView} from "../../src/registry/interfaces/IBurnMintView.sol";
import {R3Base} from "./R3Base.sol";
import {MockBurnMint} from "./LaneMocks.sol";

/// The registry of `R3Base` on the local-fast ids, with its L1 zZEC minted by `MockBurnMint`, and
/// `MintDelivery` (A+) delivering that mock's mints through it.
abstract contract DeliveryBase is R3Base {
    MockBurnMint internal bm;
    MintDelivery internal md;
    uint64 internal constant DFEE = 20_000; // the deliverer's fee, zat

    function _newZZEC() internal override returns (ZZEC) {
        bm = new MockBurnMint();
        return bm.token();
    }

    function _deployDelivery() internal {
        vm.warp(1_800_000_000);
        _deployAll(0);
        md = new MintDelivery(IBurnMintView(address(bm)), l1);
    }

    function _opening(uint256 dest, address to, uint64 fee, uint64 relayFee, uint64 deadline, address fb, bytes32 salt)
        internal
        pure
        returns (MintDelivery.Opening memory)
    {
        return MintDelivery.Opening(dest, to, fee, relayFee, deadline, fb, salt);
    }

    function _op(uint256 dest, address to, address fb, bytes32 salt) internal view returns (MintDelivery.Opening memory) {
        return _opening(dest, to, DFEE, FEE, uint64(block.timestamp + 1 days), fb, salt);
    }

    /// A Lane P mint of `amount` to `md` committed to `o`.
    function _mintFor(MintDelivery.Opening memory o, uint256 amount) internal returns (uint256 id) {
        id = bm.mintOne(address(md), amount, md.nonceOf(o));
    }

    function _one(uint256 x) internal pure returns (uint256[] memory a) {
        a = new uint256[](1);
        a[0] = x;
    }

    function _oneOp(MintDelivery.Opening memory o) internal pure returns (MintDelivery.Opening[] memory a) {
        a = new MintDelivery.Opening[](1);
        a[0] = o;
    }

    /// Record the leaves a delivery wrote (as a relayer reads them from `Sent`), so paths can be built.
    function _recordDelivered(uint256 dest, uint64 seq0, uint64 idx0, MintDelivery.Opening[] memory os, uint256[] memory amounts)
        internal
    {
        for (uint256 k; k < os.length; ++k) {
            R3Lib.Leaf memory lf =
                _leafOf(seq0 + uint64(k), idx0 + uint64(k), dest, os[k].l2Recipient, uint64(amounts[k]) - os[k].fee, os[k].relayFee);
            sentLeaves[dest].push(lf);
            sentHashes[dest].push(R3Lib.leafHash(lf));
        }
    }

    function _deliverOne(uint256 dest, uint256 id, MintDelivery.Opening memory o, uint256 amount, address feeTo) internal {
        uint64 seq0 = l1.seq();
        uint64 idx0 = l1.leafCountOf(dest);
        md.deliverMints(dest, _one(id), _oneOp(o), feeTo);
        _recordDelivered(dest, seq0, idx0, _oneOp(o), _one(amount));
    }
}
