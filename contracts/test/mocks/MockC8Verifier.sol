// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IZcashProofVerifier} from "../../src/interfaces/IZcashProofVerifier.sol";

/// @notice Test-only stand-in for the Lane Z guest with C-8 (MODEL-proof-batching § C-8 §3): it
/// holds a ghost tag set per root. `step` is the guest: from a root it knows, it inserts tags
/// that are new (not members there, not repeated) and returns the deterministic next root
/// keccak256(oldRoot, tags), refusing a member (`NotNew`), as the real guest panics.
/// `verifyPayments` holds only for a step `step` made, with its exact (oldRoot, oldSize), the
/// tags in item order, and every statement a real burn (tag, amount and binding registered with
/// `burn`). Checkpoints and single payments verify by a truth table, as `MockZcashProofVerifier`.
contract MockC8Verifier is IZcashProofVerifier {
    bytes32 public immutable emptyRoot;

    mapping(bytes32 => bool) public isTrue; // checkpoints and single payments
    mapping(bytes32 => bool) public known; // roots reached by a step (and the empty one)
    mapping(bytes32 => bytes32) public parentOf;
    mapping(bytes32 => uint64) public sizeOf;
    mapping(bytes32 => bytes32[]) internal _tagsOf;
    mapping(bytes32 => bool) public realBurn; // keccak256(tag, amount, binding)

    error NotNew(bytes32 tag);
    error UnknownRoot();

    constructor(bytes32 empty) {
        emptyRoot = empty;
        known[empty] = true;
        sizeOf[empty] = 1;
    }

    function checkpointKey(CheckpointStatement memory s) public pure returns (bytes32) {
        return keccak256(abi.encode("cp", s));
    }

    function paymentKey(PaymentStatement memory s) public pure returns (bytes32) {
        return keccak256(abi.encode("pay", s));
    }

    function setTrue(bytes32 key, bool value) external {
        isTrue[key] = value;
    }

    /// A burn on the ghost Zcash chain: its note pays `amount` with the memo `binding`.
    function burn(bytes32 tag, uint256 amount, bytes32 binding) external {
        realBurn[keccak256(abi.encode(tag, amount, binding))] = true;
    }

    /// Whether `tag` is in the set under `root` (walks the steps back to the empty set).
    function isMember(bytes32 root, bytes32 tag) public view returns (bool) {
        while (root != emptyRoot) {
            bytes32[] storage t = _tagsOf[root];
            for (uint256 i; i < t.length; ++i) {
                if (t[i] == tag) return true;
            }
            root = parentOf[root];
        }
        return false;
    }

    /// The guest's tag-set step: reverts `NotNew` on a member or a repeat.
    function step(bytes32 oldRoot, bytes32[] memory tags) external returns (bytes32 newRoot) {
        if (!known[oldRoot]) revert UnknownRoot();
        for (uint256 i; i < tags.length; ++i) {
            if (tags[i] == bytes32(0) || isMember(oldRoot, tags[i])) revert NotNew(tags[i]);
            for (uint256 j; j < i; ++j) {
                if (tags[j] == tags[i]) revert NotNew(tags[i]);
            }
        }
        newRoot = keccak256(abi.encode(oldRoot, tags));
        if (!known[newRoot]) {
            known[newRoot] = true;
            parentOf[newRoot] = oldRoot;
            sizeOf[newRoot] = sizeOf[oldRoot] + uint64(tags.length);
            _tagsOf[newRoot] = tags;
        }
    }

    function verifyCheckpoint(CheckpointStatement calldata s, bytes calldata proof) external view returns (bool) {
        return proof.length > 0 && isTrue[checkpointKey(s)];
    }

    function verifyPayment(PaymentStatement calldata s, bytes calldata proof) external view returns (bool) {
        return proof.length > 0 && isTrue[paymentKey(s)];
    }

    function verifyPayments(PaymentStatement[] calldata s, C8Values calldata v, bytes calldata proof)
        external
        view
        returns (bool)
    {
        if (proof.length == 0 || !known[v.newRoot] || v.newRoot == emptyRoot) return false;
        if (parentOf[v.newRoot] != v.oldRoot || sizeOf[v.oldRoot] != v.oldSize) return false;
        bytes32[] storage t = _tagsOf[v.newRoot];
        if (t.length != s.length) return false;
        for (uint256 i; i < s.length; ++i) {
            PaymentStatement calldata x = s[i];
            if (x.paymentTag != t[i] || x.lane != 2 || x.dataHash != 0) return false;
            if (!realBurn[keccak256(abi.encode(x.paymentTag, x.amount, x.fillBinding))]) return false;
        }
        return true;
    }
}
