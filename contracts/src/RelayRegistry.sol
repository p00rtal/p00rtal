// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";

/// @title RelayRegistry
/// @notice v0.11 (SPEC-contracts-v0.11 §2.17 (b); item 56, decided 2026-11-25): an optional bond
/// per messaging relay, on L1 only, slashed on a proof its own signatures make.
/// - **Register.** `register(relayKey, keySig)` with `BOND`, from a key that signs transactions;
///   `keySig` proves the relay key is held. The relay key signs receipts and log heads (EIP-712,
///   ECDSA only).
/// - **Proofs.** Kind 1, an omission: a signed receipt for `item` at sequence `seq`, a signed head
///   `(size, root)` with `seq < size`, and a Merkle path proving that the leaf at `seq` under
///   `root` is not `item`. Kind 2, an equivocation: two signed heads of one `size` with different
///   roots. The log is a perfect binary tree of depth `depthOf(size)`, padded on the right; leaves
///   are `keccak256(0x00 ‖ item)`, nodes `keccak256(0x01 ‖ left ‖ right)`; a path has exactly that
///   depth, so `seq` alone places the leaf.
/// - **Commit-reveal.** `commitSlash(c)` with `c = keccak256(abi.encode(catcher, relayKey,
///   keccak256(proof), salt))`, then `slash(relayKey, proof, salt)` in a later block. A committed
///   catcher gets `CATCHER_BPS` (50%) of the bond and the rest is burned; a slash without a valid
///   earlier commit still removes the relay, and its whole bond is burned. One slash per relay.
/// - **Exit.** `leave`, then `exit` after `EXIT_DELAY` (7 days), so a late fault can still be
///   proven. Pushed, or owed for `withdraw` if the push fails. Never paused; no owner.
/// - **Burned** ETH stays in this contract for good (no path moves it).
/// Not audited; local testing only.
contract RelayRegistry is EIP712, ReentrancyGuardTransient {
    enum Status {
        None,
        Active,
        Leaving,
        Slashed,
        Exited
    }

    struct Relay {
        address owner;
        Status status;
        uint40 leftAt;
    }

    bytes32 public constant RECEIPT_TYPEHASH = keccak256("Receipt(bytes32 item,uint64 seq)");
    bytes32 public constant HEAD_TYPEHASH = keccak256("Head(uint64 size,bytes32 root)");
    bytes32 public constant REGISTER_TYPEHASH = keccak256("Register(address owner)");
    uint256 public constant EXIT_DELAY = 7 days;
    uint256 public constant CATCHER_BPS = 5_000;
    uint256 public constant BPS = 10_000;
    uint256 public constant PUSH_GAS = 10_000;
    uint8 public constant KIND_OMISSION = 1;
    uint8 public constant KIND_EQUIVOCATION = 2;

    uint256 public immutable BOND;

    mapping(address relayKey => Relay) internal _relays;
    mapping(bytes32 c => uint256 blockNumber) public commitBlock;
    mapping(address => uint256) public owed;
    uint256 public totalIn;
    uint256 public totalHeld;
    uint256 public totalToCatchers;
    uint256 public totalBurned;
    uint256 public totalReturned;
    uint256 public totalOwed;

    event Registered(address indexed relayKey, address indexed owner);
    event Leaving(address indexed relayKey);
    event Exited(address indexed relayKey, bool pushed);
    event SlashCommitted(bytes32 indexed c, address indexed catcher);
    event Slashed(address indexed relayKey, address indexed catcher, uint8 kind, uint256 paid, uint256 burned);

    error BadBond();
    error NotEoa();
    error BadKey();
    error Registered_();
    error NotOwner();
    error NotActive();
    error TooEarly();
    error BadProof();
    error NothingOwed();
    error TransferFailed();

    constructor(uint256 bond) EIP712("P00rRelayRegistry", "0.0.11") {
        if (bond == 0) revert BadBond();
        BOND = bond;
    }

    // ------------------------------------------------------------------ bonds

    /// @notice Bond a relay key. `keySig` is the key's EIP-712 signature over `Register(owner)`, so
    /// nobody can register (and so squat) a key it doesn't hold. A key registers once, ever.
    function register(address relayKey, bytes calldata keySig) external payable nonReentrant {
        if (msg.value != BOND) revert BadBond();
        if (msg.sender != tx.origin) revert NotEoa();
        if (relayKey == address(0)) revert BadKey();
        if (_relays[relayKey].status != Status.None) revert Registered_();
        if (!_signed(relayKey, keccak256(abi.encode(REGISTER_TYPEHASH, msg.sender)), keySig)) revert BadKey();
        _relays[relayKey] = Relay({owner: msg.sender, status: Status.Active, leftAt: 0});
        totalIn += msg.value;
        totalHeld += msg.value;
        emit Registered(relayKey, msg.sender);
    }

    function leave(address relayKey) external {
        Relay storage r = _relays[relayKey];
        if (r.owner != msg.sender) revert NotOwner();
        if (r.status != Status.Active) revert NotActive();
        r.status = Status.Leaving;
        r.leftAt = uint40(block.timestamp);
        emit Leaving(relayKey);
    }

    function exit(address relayKey) external nonReentrant {
        Relay storage r = _relays[relayKey];
        if (r.owner != msg.sender) revert NotOwner();
        if (r.status != Status.Leaving) revert NotActive();
        if (block.timestamp < uint256(r.leftAt) + EXIT_DELAY) revert TooEarly();
        r.status = Status.Exited;
        totalHeld -= BOND;
        totalReturned += BOND;
        bool ok = _push(msg.sender, BOND);
        emit Exited(relayKey, ok);
    }

    function withdraw(address payable to) external nonReentrant {
        uint256 a = owed[msg.sender];
        if (a == 0) revert NothingOwed();
        owed[msg.sender] = 0;
        totalOwed -= a;
        (bool ok,) = to.call{value: a}("");
        if (!ok) revert TransferFailed();
    }

    // ------------------------------------------------------------------ slashing

    /// @notice Commit to a slash; the first block a commitment is seen in is kept.
    function commitSlash(bytes32 c) external {
        if (commitBlock[c] == 0) commitBlock[c] = block.number;
        emit SlashCommitted(c, msg.sender);
    }

    function slashCommitment(address catcher, address relayKey, bytes calldata proof, bytes32 salt)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(catcher, relayKey, keccak256(proof), salt));
    }

    /// @notice Permissionless: verify `proof` against the relay's key, remove it, and pay a
    /// committed catcher half the bond; the rest (or all of it, uncommitted) is burned.
    function slash(address relayKey, bytes calldata proof, bytes32 salt) external nonReentrant {
        Relay storage r = _relays[relayKey];
        if (r.status != Status.Active && r.status != Status.Leaving) revert NotActive();
        uint8 kind = verify(relayKey, proof);
        if (kind == 0) revert BadProof();
        r.status = Status.Slashed;
        uint256 cb = commitBlock[slashCommitment(msg.sender, relayKey, proof, salt)];
        uint256 paid = cb != 0 && cb < block.number ? (BOND * CATCHER_BPS) / BPS : 0;
        uint256 burned = BOND - paid;
        totalHeld -= BOND;
        totalToCatchers += paid;
        totalBurned += burned;
        emit Slashed(relayKey, msg.sender, kind, paid, burned);
        if (paid != 0) _push(msg.sender, paid);
    }

    /// @notice The proof's kind if it verifies against `relayKey`'s signatures, else 0.
    function verify(address relayKey, bytes calldata proof) public view returns (uint8) {
        if (proof.length < 32) return 0;
        uint8 kind = abi.decode(proof[:32], (uint8));
        if (kind == KIND_OMISSION) {
            (
                ,
                bytes32 item,
                uint64 seq,
                bytes memory receiptSig,
                uint64 size,
                bytes32 root,
                bytes memory headSig,
                bytes32 leafItem,
                bytes32[] memory path
            ) = abi.decode(proof, (uint8, bytes32, uint64, bytes, uint64, bytes32, bytes, bytes32, bytes32[]));
            if (seq >= size || leafItem == item || path.length != depthOf(size)) return 0;
            if (!_signed(relayKey, keccak256(abi.encode(RECEIPT_TYPEHASH, item, seq)), receiptSig)) return 0;
            if (!_signed(relayKey, keccak256(abi.encode(HEAD_TYPEHASH, size, root)), headSig)) return 0;
            if (merkleRoot(leafItem, seq, path) != root) return 0;
            return KIND_OMISSION;
        }
        if (kind == KIND_EQUIVOCATION) {
            (, uint64 size, bytes32 rootA, bytes memory sigA, bytes32 rootB, bytes memory sigB) =
                abi.decode(proof, (uint8, uint64, bytes32, bytes, bytes32, bytes));
            if (rootA == rootB) return 0;
            if (!_signed(relayKey, keccak256(abi.encode(HEAD_TYPEHASH, size, rootA)), sigA)) return 0;
            if (!_signed(relayKey, keccak256(abi.encode(HEAD_TYPEHASH, size, rootB)), sigB)) return 0;
            return KIND_EQUIVOCATION;
        }
        return 0;
    }

    /// @notice The depth of a log of `size` entries: the least d with 2^d ≥ size (0 for one entry).
    /// The log is a perfect binary tree of that depth, padded on the right with zero leaves, so an
    /// index and a depth fix a leaf's position.
    function depthOf(uint256 size) public pure returns (uint256 d) {
        while ((uint256(1) << d) < size) ++d;
    }

    /// @notice The root of a tree whose leaf at `index` holds `item`, given its siblings bottom up.
    function merkleRoot(bytes32 item, uint256 index, bytes32[] memory path) public pure returns (bytes32 h) {
        h = keccak256(bytes.concat(bytes1(0x00), item));
        for (uint256 i; i < path.length; ++i) {
            h = (index >> i) & 1 == 0
                ? keccak256(bytes.concat(bytes1(0x01), h, path[i]))
                : keccak256(bytes.concat(bytes1(0x01), path[i], h));
        }
    }

    /// @notice The EIP-712 digest a relay signs for a struct hash (receipts and heads).
    function digest(bytes32 structHash) public view returns (bytes32) {
        return _hashTypedDataV4(structHash);
    }

    function relay(address relayKey) external view returns (Relay memory) {
        return _relays[relayKey];
    }

    // ------------------------------------------------------------------ internals

    function _signed(address key, bytes32 structHash, bytes memory sig) internal view returns (bool) {
        (address s, ECDSA.RecoverError err,) = ECDSA.tryRecover(_hashTypedDataV4(structHash), sig);
        return err == ECDSA.RecoverError.NoError && s == key;
    }

    function _push(address to, uint256 amount) internal returns (bool ok) {
        assembly ("memory-safe") {
            ok := call(PUSH_GAS, to, amount, 0, 0, 0, 0)
        }
        if (!ok) {
            owed[to] += amount;
            totalOwed += amount;
        }
    }
}
