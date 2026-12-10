// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @notice Dispute-path verifier. In production this wraps an SP1 verifier with pinned program
/// vkeys (header-chain guest, payment guest). Called only when a checkpoint or claim is
/// challenged, or for Lane Z claims that prove up front.
interface IZcashProofVerifier {
    /// The checkpoint guest must prove that:
    /// - `blockHash` at `height` is a valid descendant (consensus rules, PoW, difficulty) of
    ///   `parentHash` at `parentHeight`;
    /// - `ironwoodRoot` is that block's final Ironwood note-commitment tree root;
    /// - at least `depth` further valid headers are built on top of `blockHash`;
    /// - `chainWork` is the cumulative chain work at `blockHash`: `parentChainWork` plus the work
    ///   of every header in `(parentHeight, height]`, each from its `nBits`, with every `nBits`
    ///   following the consensus difficulty adjustment (ZIP 218 for NU7);
    /// - no header in `(parentHeight, height + depth]` is dated after `maxTime` (the EVM time the
    ///   checkpoint was posted plus the light client's `timeSlack`), so a forward-dated fork can't
    ///   lower its difficulty by pushing timestamps into the future (C-5).
    /// The light client follows the most-work sibling (`chainWork`), so a false `chainWork` is a
    /// false statement like any other: watchers challenge it and nobody can answer.
    struct CheckpointStatement {
        uint32 parentHeight;
        bytes32 parentHash;
        uint32 height;
        bytes32 blockHash;
        bytes32 ironwoodRoot;
        uint32 depth;
        uint256 parentChainWork;
        uint256 chainWork;
        uint64 maxTime;
    }

    /// The payment guest must prove that a Zcash payment exists such that:
    /// - it is mined in a block at a height in [minHeight, maxHeight], and that block is an
    ///   ancestor of (or equal to) `anchorBlockHash`;
    /// - for shielded lanes, the note is in the tree whose root at `anchorHeight` is `ironwoodRoot`;
    /// - it pays the fill's own receiver: leaf `leafIndex` of the order's depth-8 receiver tree
    ///   `recvRoot` (one fresh receiver per fill, so one payment fits one fill). The tree hash
    ///   depends on the lane:
    ///   - Lanes P and Z (shielded): leaf = Poseidon(x(g_d), y(g_d), x(pk_d), y(pk_d), salt),
    ///     node = Poseidon(left, right) (P128Pow5T3 over Pallas, ConstantLength domains); the
    ///     note's value is exactly `amount`, and the receiver can decrypt it;
    ///   - Lane T: leaf = keccak256(abi.encode("p00rtal-laneT", taddr, salt)),
    ///     node = keccak256(left ‖ right); the output pays at least `amount` to `taddr`;
    /// - `paymentTag` is that payment's unique identifier, so one payment settles at most one
    ///   fill. Lane T: keccak256(abi.encode("p00rtal-laneT-tag", txid, vout)). Shielded:
    ///   Poseidon(TAG_DOMAIN, psi, cmx) as a canonical big-endian field element (< PALLAS_P),
    ///   where psi is the note's secret, so public chain data can't link the tag to its output
    ///   (crates/p00r-memo, "The payment tag");
    /// - `fillBinding` = keccak256(abi.encode("p00rtal-fill", chainid, escrow, fillId,
    ///   claimant, beneficiary)) binds the claim to this fill, its claimant and its beneficiary.
    ///   Lane P: it is a public input of the payer's Halo2 proof (hi/lo 128-bit limbs), and the
    ///   guest checks the same relation as that circuit. Lane T: an `OP_RETURN` output of the
    ///   payment pushes exactly `fillBinding`;
    /// - **memo rule (Lanes P and Z).** The note does not commit to `fillBinding`, so the payment
    ///   binds its fill through its memo: the memo of the Ironwood output whose note commitment is
    ///   `cmx` (with `paymentTag` recomputed from the opened note) is exactly the 512 bytes
    ///   `0xFF ‖ "p0f" ‖ 0x01 ‖ fillBinding ‖ 0^475` (ZIP 302 arbitrary data, version 1, zero
    ///   padding). Without it a locker could put the LP's receiver into a fresh `recvRoot` and
    ///   prove the LP's note for a sybil fill (fresh-root replay). The checker decrypts that one
    ///   output with the responder's 64-byte opening `pk_d ‖ esk` (the Orchard outPlaintext
    ///   layout) in `IronwoodDomain` (V3 notes only, rho = the action's nullifier), and requires the
    ///   ZIP 212 checks (`esk` derives from `rseed`, `epk = [esk] g_d`, the note commits to `cmx`)
    ///   and the note's value = `amount`. The opening is a private witness of the guest (with the
    ///   trusted pre-beta verifier, it goes only to that verifier, in a dispute response) and never
    ///   appears in a claim. Reference checker: `crates/p00r-memo` (`check_memo_binding`);
    /// - its transaction has `nExpiryHeight <= maxHeight` or is mined in range (ZIP 203);
    /// - it matches `dataHash` (Lanes T and P; zero for Lane Z, where the proof is the data).
    ///
    /// Lane P public inputs, in circuit order (crates/p00r-payment-circuit): anchor =
    /// `ironwoodRoot`, `recvRoot`, `leafIndex`, value = `amount`, `paymentTag`,
    /// `fillBinding >> 128`, `fillBinding mod 2^128`. The statement carries all of them, so the
    /// dispute verifier attests to the same values the watchers checked.
    struct PaymentStatement {
        bytes32 orderId;
        uint256 fillId;
        bytes32 recvRoot;
        uint16 leafIndex;
        uint256 amount;
        uint32 minHeight;
        uint32 maxHeight;
        address claimant;
        address beneficiary;
        bytes32 fillBinding;
        bytes32 paymentTag;
        uint32 anchorHeight;
        bytes32 anchorBlockHash;
        bytes32 ironwoodRoot;
        uint8 lane;
        bytes32 dataHash;
    }

    /// v0.11 C-8: the tag-set step a Lane Z mint batch proves. The guest inserts the batch's
    /// payment tags, in item order, into the deployment's indexed Merkle tree (depth 32, SHA-256;
    /// `sim/fast/c8tree.py` is the reference) holding `oldSize` leaves under `oldRoot`, and ends at
    /// `newRoot` with `oldSize + N` leaves. A tag already in the set (or repeated in the batch) has
    /// no low leaf, so the statement is false.
    struct C8Values {
        bytes32 oldRoot;
        uint64 oldSize;
        bytes32 newRoot;
    }

    function verifyCheckpoint(CheckpointStatement calldata s, bytes calldata proof) external view returns (bool);

    function verifyPayment(PaymentStatement calldata s, bytes calldata proof) external view returns (bool);

    /// v0.11 C-2 + C-8: one proof for N Lane Z payment statements (each as `verifyPayment` reads
    /// it) and the tag-set step `v` over their tags.
    function verifyPayments(PaymentStatement[] calldata s, C8Values calldata v, bytes calldata proof)
        external
        view
        returns (bool);
}
