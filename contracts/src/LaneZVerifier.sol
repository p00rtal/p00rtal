// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IZcashProofVerifier} from "./interfaces/IZcashProofVerifier.sol";

/// @notice SP1's verifier interface (`ISP1Verifier` of sp1-contracts): reverts unless `proofBytes`
/// proves the program `programVKey` committed exactly `publicValues`.
interface ISP1Verifier {
    function verifyProof(bytes32 programVKey, bytes calldata publicValues, bytes calldata proofBytes) external view;
}

/// @title LaneZVerifier
/// @notice The Lane Z adapter (docs/DESIGN-lane-z-v0.1.md §3.3, C-1): it answers
/// `verifyPayment` for Lane Z statements with the SP1 payment guest (`crates/p00r-lanez`) and
/// forwards everything else (checkpoints, the other lanes) to `inner`, unchanged. No owner, no
/// upgrade: `sp1`, `PAYMENT_VKEY` and `inner` are immutable, so the deploy's
/// `MINT_VERIFIER_CODEHASH` pins all three (immutables are part of the runtime code, C-5).
///
/// Public values (the guest commits exactly these bytes): `abi.encode(LANEZ_DOMAIN, items)` with
/// `items` a `LaneZItem[]` of one item per statement, `96 + 192 N` bytes. The adapter ignores
/// `orderId`, `fillId`, `claimant`, `beneficiary`, the height bounds and the anchor's height and
/// hash: `fillBinding` commits to the chain, the contract, the fill or mint and its parties, and
/// the anchor comes from the light client. `fillId` stays out on purpose: `BurnMint` sets it to
/// the claim id, known only at claim time, so a proof bound to it couldn't be made in advance.
///
/// v0.11 (C-2, C-8): `verifyPayments` checks a whole mint batch, up to `MAX_BATCH` items, under
/// one proof whose public values also carry the batch's tag-set step (`C8Values`).
contract LaneZVerifier is IZcashProofVerifier {
    /// @notice `keccak256("p00rtal-lanez-v1")`, the guest's `PUBLIC_DOMAIN`.
    bytes32 public constant LANEZ_DOMAIN = 0x3556c6fabd896250a1cbc85e59b933df6a300573a601b1dbeb5cd82ece97b613;
    /// @notice The lane number in `PaymentStatement.lane` (escrow `_LANE_Z`, `BurnMint.LANE_Z`).
    uint8 public constant LANE_Z = 2;
    /// @notice v0.11 C-2: the most statements one batch proof carries (the guest's `MAX_BATCH`).
    uint256 public constant MAX_BATCH = 256;

    struct LaneZItem {
        bytes32 ironwoodRoot; // as the light client stores it (LE Pallas bytes)
        bytes32 recvRoot; // BE canonical
        uint16 leafIndex;
        uint256 amount; // zat; the guest's is a u64, so a larger amount never matches
        bytes32 binding; // fillBinding or mintBinding
        bytes32 paymentTag; // BE canonical
    }

    ISP1Verifier public immutable sp1;
    bytes32 public immutable PAYMENT_VKEY;
    IZcashProofVerifier public immutable inner;

    error ZeroAddress();
    error ZeroVkey();

    /// @param sp1_ our own deployed `SP1VerifierGroth16` (not the Ownable gateway)
    /// @param vkey the Lane Z guest's program vkey
    /// @param inner_ the verifier for checkpoints and every other lane
    constructor(ISP1Verifier sp1_, bytes32 vkey, IZcashProofVerifier inner_) {
        if (address(sp1_) == address(0) || address(inner_) == address(0)) revert ZeroAddress();
        if (vkey == 0) revert ZeroVkey();
        sp1 = sp1_;
        PAYMENT_VKEY = vkey;
        inner = inner_;
    }

    function verifyCheckpoint(CheckpointStatement calldata s, bytes calldata proof) external view returns (bool) {
        return inner.verifyCheckpoint(s, proof);
    }

    /// @notice Lane Z: true iff the SP1 proof holds for this statement's public values (and no
    /// Lane P data is attached); a revert of the SP1 verifier is `false`, so callers keep their
    /// `InvalidProof` path. Any other lane goes to `inner`.
    function verifyPayment(PaymentStatement calldata s, bytes calldata proof) external view returns (bool) {
        if (s.lane != LANE_Z) return inner.verifyPayment(s, proof);
        if (s.dataHash != 0) return false;
        try sp1.verifyProof(PAYMENT_VKEY, publicValues(s), proof) {
            return true;
        } catch {
            return false;
        }
    }

    /// @notice v0.11 C-2 + C-8: N Lane Z statements (1..MAX_BATCH, each with `dataHash == 0`) and
    /// the tag-set step `v` under one SP1 proof of `batchPublicValues(s, v)`; false on any SP1
    /// revert, as `verifyPayment`.
    function verifyPayments(PaymentStatement[] calldata s, C8Values calldata v, bytes calldata proof)
        external
        view
        returns (bool)
    {
        uint256 n = s.length;
        if (n == 0 || n > MAX_BATCH) return false;
        for (uint256 i; i < n; ++i) {
            if (s[i].lane != LANE_Z || s[i].dataHash != 0) return false;
        }
        try sp1.verifyProof(PAYMENT_VKEY, batchPublicValues(s, v), proof) {
            return true;
        } catch {
            return false;
        }
    }

    /// @notice The bytes the guest must have committed for `s` (a batch of one).
    function publicValues(PaymentStatement calldata s) public pure returns (bytes memory) {
        LaneZItem[] memory items = new LaneZItem[](1);
        items[0] = _item(s);
        return encode(items);
    }

    /// @notice v0.11: the bytes the guest commits for a mint batch:
    /// `abi.encode(LANEZ_DOMAIN, LaneZItem[], oldRoot, oldSize, newRoot)`. Its second word (the
    /// items' offset, 0xa0) differs from a single payment's (0x40), so neither form reads as the
    /// other.
    function batchPublicValues(PaymentStatement[] calldata s, C8Values calldata v) public pure returns (bytes memory) {
        uint256 n = s.length;
        LaneZItem[] memory items = new LaneZItem[](n);
        for (uint256 i; i < n; ++i) {
            items[i] = _item(s[i]);
        }
        return abi.encode(LANEZ_DOMAIN, items, v.oldRoot, v.oldSize, v.newRoot);
    }

    /// @notice The public-values encoding of any batch of payments (no tag-set step).
    function encode(LaneZItem[] memory items) public pure returns (bytes memory) {
        return abi.encode(LANEZ_DOMAIN, items);
    }

    function _item(PaymentStatement calldata s) internal pure returns (LaneZItem memory) {
        return LaneZItem(s.ironwoodRoot, s.recvRoot, s.leafIndex, s.amount, s.fillBinding, s.paymentTag);
    }
}
