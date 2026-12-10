// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {BurnMint} from "../src/BurnMint.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {IZcashProofVerifier} from "../src/interfaces/IZcashProofVerifier.sol";

/// v0.11 C-2: what a prover builds for a mint batch, as `BurnMint.claimMints` rebuilds it (the
/// items from the light client, each item's statement), shared by the unit, fuzz and invariant
/// suites.
abstract contract BatchHelpers {
    /// The item of a burn anchored at the final checkpoint `cp` (its root, the burn address's leaf).
    function _itemAt(BurnMint m, address r, uint256 amount, uint256 nonce, uint64 cp, bytes32 tag)
        internal
        view
        returns (BurnMint.MintItem memory)
    {
        (,, bytes32 root) = m.lightClient().finalCheckpoint(cp);
        return BurnMint.MintItem(r, amount, nonce, cp, root, 0, tag);
    }

    /// Item `it`'s statement, field for field as the contract builds it.
    function _stmt(BurnMint m, BurnMint.MintItem memory it)
        internal
        view
        returns (IZcashProofVerifier.PaymentStatement memory)
    {
        ZcashLightClient l = m.lightClient();
        (uint32 h, bytes32 bh, bytes32 root) = l.finalCheckpoint(it.checkpointId);
        return IZcashProofVerifier.PaymentStatement({
            orderId: m.burnDomain(),
            fillId: 0,
            recvRoot: m.burnRecvRoot(),
            leafIndex: 0,
            amount: it.amount,
            minHeight: m.startHeight(),
            maxHeight: h - m.confirmations(),
            claimant: it.recipient,
            beneficiary: it.recipient,
            fillBinding: m.mintBinding(it.recipient, it.amount, it.nonce),
            paymentTag: it.paymentTag,
            anchorHeight: h,
            anchorBlockHash: bh,
            ironwoodRoot: root,
            lane: 2,
            dataHash: bytes32(0)
        });
    }

    function _statements(BurnMint m, BurnMint.MintItem[] memory items)
        internal
        view
        returns (IZcashProofVerifier.PaymentStatement[] memory s)
    {
        s = new IZcashProofVerifier.PaymentStatement[](items.length);
        for (uint256 i; i < items.length; ++i) {
            s[i] = _stmt(m, items[i]);
        }
    }

    function _slot(bytes32 root, uint256 size) internal pure returns (bytes32) {
        return keccak256(abi.encode(root, size));
    }
}
