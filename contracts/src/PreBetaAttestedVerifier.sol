// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IZcashProofVerifier} from "./interfaces/IZcashProofVerifier.sol";
import {KnownChains} from "./lib/KnownChains.sol";

/// @notice PRE-BETA ONLY: the trusted dispute verifier that stands in for SP1 on our private chains
/// (ROLLOUT-PLAN §1, "training wheels"). An M-of-N attester set (our verifier services) checks
/// every challenged statement against its own Zcash nodes and marks it true. For Lanes P and Z
/// that check includes the memo rule (`IZcashProofVerifier`), with the opening from the
/// claimant's dispute response. A statement is true once `threshold` current attesters attest
/// its key. The light client and the escrow then accept any non-empty proof for it.
///
/// Same verify semantics and worker ABI (`checkpointKey`, `paymentKey`, `attest`) as the sim's
/// `test/mocks/SimOracleVerifier.sol`, so `p00r-worker prover` works with it unchanged when the
/// threshold is 1. The differences:
/// - **No owner.** The attester set rotates only by `threshold` of its own members approving
///   the same new set. The threshold is always a strict majority of the set (2M > N).
/// - **It expires.** After the immutable `expiresAt`, at most `MAX_LIFETIME` after deployment,
///   it verifies nothing and accepts no attestation or rotation. It cannot quietly carry over
///   into a testnet or mainnet deployment. After expiry, every open and future challenge wins,
///   true statements included, so `expiresAt` must lie past the last dispute of the pre-beta.
/// - **Chain-bound.** The constructor refuses every known public mainnet (`KnownChains`: Ethereum,
///   Arbitrum, Base, OP and the other public EVM mainnets; audit M-5). On a chain-id change (a
///   fork) it verifies nothing and accepts nothing.
///
/// Attestations are this contract's own storage, so they can't be replayed against another
/// deployment or chain. A statement once true stays true across rotations. Votes that haven't
/// reached the threshold, and pending rotation approvals, lapse when the set rotates.
contract PreBetaAttestedVerifier is IZcashProofVerifier {
    /// Largest attester set (votes are a bitmap over attester indices).
    uint256 public constant MAX_ATTESTERS = 16;
    /// Longest life a deployment may have: a 1-month pre-beta plus margin.
    uint256 public constant MAX_LIFETIME = 90 days;

    bytes32 internal constant CP_TAG = keccak256("p00rtal-prebeta-verifier: checkpoint");
    bytes32 internal constant PAY_TAG = keccak256("p00rtal-prebeta-verifier: payment");
    bytes32 internal constant PAYS_TAG = keccak256("p00rtal-prebeta-verifier: payments");
    bytes32 internal constant ROTATE_TAG = keccak256("p00rtal-prebeta-verifier: rotate");

    /// Unix time from which this verifier rejects everything.
    uint64 public immutable expiresAt;
    /// The chain id this verifier was deployed on; on any other it rejects everything.
    uint256 public immutable deployChainId;

    /// Current set; bumped by every rotation (votes and approvals are scoped to it).
    uint64 public setVersion;
    /// Attestations needed to make a statement true, and approvals needed to rotate.
    uint8 public threshold;
    address[] internal _attesters;
    /// setVersion => attester => its index + 1 (0 = not an attester in that set).
    mapping(uint64 => mapping(address => uint256)) internal _slot;
    /// keccak256(setVersion, kind, payload) => bitmap of the attester indices that voted.
    mapping(bytes32 => uint256) internal _votes;
    /// Statement key => attested true by a threshold of some set.
    mapping(bytes32 => bool) public isTrue;

    event Attested(bytes32 indexed key, address indexed attester, uint256 votes);
    event StatementTrue(bytes32 indexed key, uint64 indexed setVersion);
    event RotationApproved(bytes32 indexed proposal, address indexed attester, uint256 approvals);
    event AttesterSetRotated(uint64 indexed setVersion, address[] attesters, uint8 threshold);

    error MainnetChain();
    error WrongChain();
    error BadExpiry();
    error BadSet();
    error Expired();
    error NotAttester();
    error AlreadyVoted();
    error AlreadyTrue();

    /// @param attesters_ the initial set, strictly ascending (so no duplicates and no zero address)
    /// @param threshold_ attestations needed; a strict majority of the set
    /// @param expiresAt_ unix time after deployment and at most `MAX_LIFETIME` away
    constructor(address[] memory attesters_, uint8 threshold_, uint64 expiresAt_) {
        uint256 id = block.chainid;
        if (KnownChains.isKnownMainnet(id)) revert MainnetChain();
        if (expiresAt_ <= block.timestamp || expiresAt_ > block.timestamp + MAX_LIFETIME) revert BadExpiry();
        _checkSet(attesters_, threshold_);
        deployChainId = id;
        expiresAt = expiresAt_;
        _setAttesters(attesters_, threshold_);
    }

    // --------------------------------------------------------------------------- statements

    function checkpointKey(CheckpointStatement memory s) public pure returns (bytes32) {
        return keccak256(abi.encode(CP_TAG, s));
    }

    function paymentKey(PaymentStatement memory s) public pure returns (bytes32) {
        return keccak256(abi.encode(PAY_TAG, s));
    }

    /// An attester's vote that the statement behind `key` is true (it checked it on its own
    /// Zcash nodes). The `threshold`-th vote of the current set makes it true.
    function attest(bytes32 key) external {
        uint256 bit = _member();
        if (isTrue[key]) revert AlreadyTrue();
        uint64 v = setVersion;
        (uint256 n, bool reached) = _vote(keccak256(abi.encode(v, key)), bit);
        emit Attested(key, msg.sender, n);
        if (reached) {
            isTrue[key] = true;
            emit StatementTrue(key, v);
        }
    }

    function verifyCheckpoint(CheckpointStatement calldata s, bytes calldata proof) external view returns (bool) {
        return _live() && proof.length > 0 && isTrue[checkpointKey(s)];
    }

    function verifyPayment(PaymentStatement calldata s, bytes calldata proof) external view returns (bool) {
        return _live() && proof.length > 0 && isTrue[paymentKey(s)];
    }

    /// @notice v0.11: the key of a mint batch (its statements and tag-set step), attested as one.
    function paymentsKey(PaymentStatement[] memory s, C8Values memory v) public pure returns (bytes32) {
        return keccak256(abi.encode(PAYS_TAG, s, v));
    }

    function verifyPayments(PaymentStatement[] calldata s, C8Values calldata v, bytes calldata proof)
        external
        view
        returns (bool)
    {
        return _live() && proof.length > 0 && isTrue[paymentsKey(s, v)];
    }

    // --------------------------------------------------------------------------- rotation

    function rotationId(address[] calldata newAttesters, uint8 newThreshold) public view returns (bytes32) {
        return keccak256(abi.encode(ROTATE_TAG, setVersion, newAttesters, newThreshold));
    }

    /// Approves replacing the set with `newAttesters` / `newThreshold`. Once `threshold` members
    /// of the current set approve the same proposal, it takes effect.
    function approveRotation(address[] calldata newAttesters, uint8 newThreshold) external {
        uint256 bit = _member();
        _checkSet(newAttesters, newThreshold);
        bytes32 id = rotationId(newAttesters, newThreshold);
        (uint256 n, bool reached) = _vote(id, bit);
        emit RotationApproved(id, msg.sender, n);
        if (reached) _setAttesters(newAttesters, newThreshold);
    }

    // --------------------------------------------------------------------------- views

    function attesters() external view returns (address[] memory) {
        return _attesters;
    }

    function isAttester(address a) external view returns (bool) {
        return _slot[setVersion][a] != 0;
    }

    /// Votes the current set has cast for a pending `key` (0 once the set rotates; the deciding
    /// vote is not stored).
    function votesFor(bytes32 key) external view returns (uint256) {
        return _popcount(_votes[keccak256(abi.encode(setVersion, key))]);
    }

    function approvalsFor(bytes32 proposal) external view returns (uint256) {
        return _popcount(_votes[proposal]);
    }

    // --------------------------------------------------------------------------- internal

    function _live() internal view returns (bool) {
        return block.timestamp < expiresAt && block.chainid == deployChainId;
    }

    /// Reverts unless the verifier is live and the caller is in the current set; returns its bit.
    function _member() internal view returns (uint256) {
        if (block.chainid != deployChainId) revert WrongChain();
        if (block.timestamp >= expiresAt) revert Expired();
        uint256 slot = _slot[setVersion][msg.sender];
        if (slot == 0) revert NotAttester();
        // forge-lint: disable-next-line(incorrect-shift)
        return 1 << (slot - 1); // bit (slot - 1) set
    }

    /// Records the caller's vote on `id` and returns the count and whether it reached the
    /// threshold. The deciding vote isn't stored: the statement is then true (`AlreadyTrue`
    /// stops further votes) or the set has rotated (`id` is scoped to the old version).
    function _vote(bytes32 id, uint256 bit) internal returns (uint256 n, bool reached) {
        uint256 bits = _votes[id];
        if (bits & bit != 0) revert AlreadyVoted();
        bits |= bit;
        n = _popcount(bits);
        reached = n >= threshold;
        if (!reached) _votes[id] = bits;
    }

    function _checkSet(address[] memory set, uint8 t) internal pure {
        uint256 n = set.length;
        if (n == 0 || n > MAX_ATTESTERS || t == 0 || uint256(t) > n || 2 * uint256(t) <= n) revert BadSet();
        address prev = address(0);
        for (uint256 i; i < n; ++i) {
            if (set[i] <= prev) revert BadSet(); // strictly ascending: no duplicate, no zero
            prev = set[i];
        }
    }

    function _setAttesters(address[] memory set, uint8 t) internal {
        uint64 v = setVersion;
        if (_attesters.length != 0) ++v; // the constructor installs version 0
        setVersion = v;
        threshold = t;
        delete _attesters;
        for (uint256 i; i < set.length; ++i) {
            _attesters.push(set[i]);
            _slot[v][set[i]] = i + 1;
        }
        emit AttesterSetRotated(v, set, t);
    }

    function _popcount(uint256 x) internal pure returns (uint256 c) {
        for (; x != 0; x &= x - 1) {
            ++c;
        }
    }
}
