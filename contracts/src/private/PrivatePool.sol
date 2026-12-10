// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {IPoolVerifier} from "./IPoolVerifier.sol";
import {Poseidon2T3Code} from "./Poseidon2T3Code.sol";

/// @title PrivatePool (v0.1)
/// @notice LOCAL TESTING PROTOTYPE. Unaudited; nothing here holds value. A shielded multi-asset
/// pool: public per-asset totals, private ownership and amounts (ZK notes). Design:
/// docs/DESIGN-private-evm-v0.2.md; numbers: docs/records/BENCH-private-pool-v0.1.md.
/// @dev
/// - Notes: cm = H(asset << 96 | value, H(P, rho, R), CM) with Poseidon2 (t = 3); P = H(pk, blinding)
///   is the recipient's part. A deposit's rho is its leaf index; a transact output's rho is the
///   nullifier of the input with the same index (enforced by the circuit), so commitments are unique.
/// - Tree: a lean incremental Merkle tree (no zero hashes). The contract keeps the root of each
///   complete subtree on the right frontier (`sideNodes`) and folds them into the root, and a ring
///   of the last ROOT_HISTORY roots that proofs may use.
/// - transact: one 2-in/2-out proof over two asset slots. A relayer (any `msg.sender`, or only the
///   named `executor`) submits it and is paid `fee` in the same call, so only if the call lands. The
///   relayer cannot change anything: recipient, fee, gas drop, deadlines and ciphertexts are bound
///   by `extHash`. Withdraw-with-gas: the relayer attaches `gasDrop` wei, which goes to the recipient.
/// - No owner, no admin, no pause, no upgrade, no protocol fee. Assets and caps are immutable.
contract PrivatePool is ReentrancyGuardTransient {
    using SafeERC20 for IERC20;

    /// @dev BN254 scalar field modulus (the SNARK field).
    uint256 internal constant R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
    /// @notice Maximum tree depth: the circuit's fixed path length (2^24 leaves).
    uint256 public constant DEPTH = 24;
    /// @notice How many recent roots a proof may use.
    uint256 public constant ROOT_HISTORY = 256;
    /// @notice Leaves only transactions may take (audit v0.11 M-3, the demo fix): deposits stop at
    /// `DEPOSIT_LEAVES`, and the last 2^20 leaves (2^19 two-output transactions) are left to
    /// transactions, which may fill the tree to its last leaf. Not to withdrawals only: the
    /// circuit accepts two zero-value inputs with no note and no Merkle path (audit v0.12 R-B-M1),
    /// so anyone can take reserve leaves for gas alone. The contract's floor (v0.12): once
    /// `size >= DEPOSIT_LEAVES`, a transaction lands only if some slot's outflow (withdrawal + fee)
    /// is at least that slot asset's `minDeposit` (1 base unit here; the lazy root's per-asset
    /// minimum), so each reserve leaf pair costs value taken out of the pool. Residual, still open
    /// (Medium): a holder of 2^19 minimums can still fill the reserve; a note below every minimum
    /// cannot leave once the tree is in its reserve. The real fix is a full exit in the circuit,
    /// due before anything of value (DECISIONS 2026-12-01, F20).
    uint256 public constant WITHDRAW_RESERVE = 1 << 20;
    uint256 public constant DEPOSIT_LEAVES = (1 << DEPTH) - WITHDRAW_RESERVE;
    uint256 public constant MAX_ASSETS = 4;
    uint256 internal constant TAG_NODE = 1;
    uint256 internal constant TAG_R = 5;
    uint256 internal constant TAG_CM = 6;
    uint256 internal constant OFFSET = 1 << 127;
    /// @notice Note ciphertext lengths (note encryption v2, docs/DESIGN-pq-notes-v0.1.md): a 32-byte
    /// X25519 ephemeral key and a 1,088-byte ML-KEM-768 ciphertext, then ChaCha20-Poly1305 over the
    /// 49-byte note plaintext (+16 tag), or over it plus a 512-byte memo. Fixed lengths keep every
    /// output alike and scannable.
    uint256 public constant CT_LEN = 1185;
    uint256 public constant CT_LEN_MEMO = 1697;

    /// @notice A transaction's proof and its circuit-visible public data.
    struct TxArgs {
        uint256[8] proof;
        uint256 root;
        /// @dev Ring position of `root` (its root sequence number mod ROOT_HISTORY).
        uint256 rootIndex;
        uint256[2] nullifiers;
        uint256[2] commitments;
        /// @dev The asset of each slot; read only for a slot with a nonzero outflow.
        uint32[2] slotAssets;
    }

    /// @notice Everything the proof binds through `extHash`.
    struct ExtData {
        address recipient;
        /// @dev address(0): any relayer may submit; otherwise only this one (named-then-open).
        address executor;
        uint96 withdraw0;
        uint96 withdraw1;
        uint96 fee;
        uint8 feeSlot;
        /// @dev Wei the relayer must attach; forwarded to `recipient` (withdraw-with-gas).
        uint96 gasDrop;
        /// @dev v0.11: wei the relayer also attaches for the fold keeper (the lazy root's pot); 0 in
        /// the eager pool. Bound by `extHash` only when nonzero, so zero-tip proofs are unchanged.
        uint96 foldTip;
        uint64 validAfter;
        uint64 deadline;
        bytes ciphertext0;
        bytes ciphertext1;
    }

    IPoolVerifier public immutable verifier;
    /// @notice The Poseidon2 hasher this pool deployed (hand-scheduled bytecode, `Poseidon2T3Code`).
    address public immutable hasher;
    uint256 public immutable assetCount;
    IERC20 internal immutable token1;
    IERC20 internal immutable token2;
    IERC20 internal immutable token3;
    IERC20 internal immutable token4;
    uint256 internal immutable depositCap1;
    uint256 internal immutable depositCap2;
    uint256 internal immutable depositCap3;
    uint256 internal immutable depositCap4;
    uint256 internal immutable poolCap1;
    uint256 internal immutable poolCap2;
    uint256 internal immutable poolCap3;
    uint256 internal immutable poolCap4;

    /// @notice Public per-asset totals: what the pool owes its notes. Equals the token balance
    /// unless someone sent tokens directly (a donation only makes the balance larger).
    mapping(uint256 assetId => uint256) public totals;
    mapping(uint256 nullifier => bool) public nullifierSpent;
    uint256[ROOT_HISTORY] public roots;
    uint256[DEPTH + 1] internal sideNodes;
    /// @notice Leaves in the tree and root updates so far (one storage slot).
    uint64 public size;
    uint64 public rootSeq;

    event Deposited(
        uint256 indexed assetId,
        uint256 amount,
        uint256 commitment,
        uint256 leafIndex,
        uint256 rootSeq,
        bytes ciphertext
    );
    event Transacted(
        uint256 nullifier0,
        uint256 nullifier1,
        uint256 commitment0,
        uint256 commitment1,
        uint256 firstLeafIndex,
        uint256 rootSeq,
        bytes ciphertext0,
        bytes ciphertext1
    );

    error UnknownAsset();
    error BadConfig();
    error BadAmount();
    error NotInField();
    error PoolCapExceeded();
    error FeeOnTransfer();
    error TreeFull();
    error OutsideWindow();
    error NotExecutor();
    error BadGasDrop();
    error UnknownRoot();
    error NullifierSpent();
    error BadFeeSlot();
    error NoRecipient();
    error InvalidProof();
    error GasDropFailed();
    error BadCiphertext();
    error NoFoldTip();
    /// @notice The tree is in its withdraw reserve and no slot moves its asset's minimum out
    /// (audit v0.12 R-B-M1, the contract floor).
    error ReserveFloor();

    constructor(
        IPoolVerifier verifier_,
        IERC20[] memory tokens,
        uint256[] memory depositCaps,
        uint256[] memory poolCaps
    ) {
        uint256 n = tokens.length;
        if (address(verifier_) == address(0) || n == 0 || n > MAX_ASSETS) revert BadConfig();
        if (depositCaps.length != n || poolCaps.length != n) revert BadConfig();
        for (uint256 i; i < n; ++i) {
            if (address(tokens[i]) == address(0) || depositCaps[i] == 0 || depositCaps[i] >= 1 << 96) {
                revert BadConfig();
            }
            if (poolCaps[i] < depositCaps[i] || poolCaps[i] >= 1 << 96) revert BadConfig();
        }
        verifier = verifier_;
        hasher = Poseidon2T3Code.deploy();
        assetCount = n;
        token1 = tokens[0];
        depositCap1 = depositCaps[0];
        poolCap1 = poolCaps[0];
        token2 = n > 1 ? tokens[1] : IERC20(address(0));
        depositCap2 = n > 1 ? depositCaps[1] : 0;
        poolCap2 = n > 1 ? poolCaps[1] : 0;
        token3 = n > 2 ? tokens[2] : IERC20(address(0));
        depositCap3 = n > 2 ? depositCaps[2] : 0;
        poolCap3 = n > 2 ? poolCaps[2] : 0;
        token4 = n > 3 ? tokens[3] : IERC20(address(0));
        depositCap4 = n > 3 ? depositCaps[3] : 0;
        poolCap4 = n > 3 ? poolCaps[3] : 0;
    }

    // ------------------------------------------------------------------ deposit

    /// @notice Shields `amount` of asset `assetId` into a new note. No proof: the pool computes the
    /// commitment from the public asset and amount and the recipient part `p` (= H(pk, blinding)).
    /// @param ciphertext The note encrypted to its owner (CT_LEN or CT_LEN_MEMO bytes); opaque here.
    function deposit(uint32 assetId, uint96 amount, uint256 p, bytes calldata ciphertext)
        external
        nonReentrant
        returns (uint256 commitment, uint256 leafIndex)
    {
        _beforeDeposit();
        (IERC20 token, uint256 depositCap, uint256 poolCap) = _asset(assetId);
        if (amount == 0 || amount < _minDeposit(assetId) || amount > depositCap) revert BadAmount();
        if (p >= R) revert NotInField();
        _checkCiphertext(ciphertext);
        uint256 total = totals[assetId] + amount;
        if (total > poolCap) revert PoolCapExceeded();
        leafIndex = size;
        if (leafIndex + 1 > DEPOSIT_LEAVES) revert TreeFull();
        commitment = _hash((uint256(assetId) << 96) | amount, _hash(p, leafIndex, TAG_R), TAG_CM);
        totals[assetId] = total;
        _insert(commitment, leafIndex);
        uint256 seq = _pushRoot(leafIndex + 1);
        emit Deposited(assetId, amount, commitment, leafIndex, seq, ciphertext);

        uint256 before = token.balanceOf(address(this));
        token.safeTransferFrom(msg.sender, address(this), amount);
        if (token.balanceOf(address(this)) - before != amount) revert FeeOnTransfer();
    }

    // ------------------------------------------------------------------ transact

    /// @notice Spends two notes and creates two (transfer, withdraw, withdraw-with-gas, or any mix
    /// over two asset slots). Checks that need no pairing run first, so a stale or replayed proof
    /// costs its relayer little.
    function transact(TxArgs calldata t, ExtData calldata e) external payable nonReentrant {
        if (block.timestamp < e.validAfter || block.timestamp > e.deadline) revert OutsideWindow();
        if (e.executor != address(0) && msg.sender != e.executor) revert NotExecutor();
        if (msg.value != uint256(e.gasDrop) + e.foldTip) revert BadGasDrop();
        _checkCiphertext(e.ciphertext0);
        _checkCiphertext(e.ciphertext1);
        if (t.root == 0 || roots[t.rootIndex % ROOT_HISTORY] != t.root) revert UnknownRoot();
        uint256 nf0 = t.nullifiers[0];
        uint256 nf1 = t.nullifiers[1];
        if (nf0 == nf1 || nullifierSpent[nf0] || nullifierSpent[nf1]) revert NullifierSpent();
        if (e.feeSlot > 1) revert BadFeeSlot();
        if (e.recipient == address(0) && (e.withdraw0 != 0 || e.withdraw1 != 0 || e.gasDrop != 0)) {
            revert NoRecipient();
        }

        uint256 out0 = uint256(e.withdraw0) + (e.feeSlot == 0 ? e.fee : 0);
        uint256 out1 = uint256(e.withdraw1) + (e.feeSlot == 1 ? e.fee : 0);
        IERC20 tok0;
        IERC20 tok1;
        if (out0 != 0) (tok0,,) = _asset(t.slotAssets[0]);
        if (out1 != 0) (tok1,,) = _asset(t.slotAssets[1]);
        uint256 first = size;
        if (
            first >= DEPOSIT_LEAVES && !(out0 != 0 && out0 >= _minDeposit(t.slotAssets[0]))
                && !(out1 != 0 && out1 >= _minDeposit(t.slotAssets[1]))
        ) revert ReserveFloor();

        uint256[8] memory input = [
            t.root,
            nf0,
            nf1,
            t.commitments[0],
            t.commitments[1],
            _slot(t.slotAssets[0], out0),
            _slot(t.slotAssets[1], out1),
            extHash(e)
        ];
        if (!verifier.verifyProof(t.proof, input)) revert InvalidProof();

        // Effects.
        nullifierSpent[nf0] = true;
        nullifierSpent[nf1] = true;
        if (first + 2 > 1 << DEPTH) revert TreeFull();
        _insertPair(t.commitments[0], t.commitments[1], first);
        uint256 seq = _pushRoot(first + 2);
        if (out0 != 0) totals[t.slotAssets[0]] -= out0;
        if (out1 != 0) totals[t.slotAssets[1]] -= out1;
        if (e.foldTip != 0) _onFoldTip(e.foldTip);
        emit Transacted(nf0, nf1, t.commitments[0], t.commitments[1], first, seq, e.ciphertext0, e.ciphertext1);

        // Interactions: the relayer is paid only here, in the call that lands.
        if (e.withdraw0 != 0) tok0.safeTransfer(e.recipient, e.withdraw0);
        if (e.withdraw1 != 0) tok1.safeTransfer(e.recipient, e.withdraw1);
        if (e.fee != 0) (e.feeSlot == 0 ? tok0 : tok1).safeTransfer(msg.sender, e.fee);
        if (e.gasDrop != 0) {
            (bool ok,) = e.recipient.call{value: e.gasDrop}("");
            if (!ok) revert GasDropFailed();
        }
    }

    // ------------------------------------------------------------------ views

    /// @notice The hash the proof binds: keccak of the chain, this pool and every ExtData field, mod R.
    /// v0.11: a nonzero `foldTip` is appended as a 14th word. A zero tip keeps the 13-word v0.1
    /// preimage, so every zero-tip proof, fixture and wallet hash is unchanged; the two preimage
    /// lengths differ, so no tip can be added to or stripped from a proven transaction.
    function extHash(ExtData calldata e) public view returns (uint256) {
        bytes memory pre = abi.encode(
            block.chainid,
            address(this),
            e.recipient,
            e.executor,
            e.withdraw0,
            e.withdraw1,
            e.fee,
            e.feeSlot,
            e.gasDrop,
            e.validAfter,
            e.deadline,
            keccak256(e.ciphertext0),
            keccak256(e.ciphertext1)
        );
        if (e.foldTip != 0) pre = bytes.concat(pre, bytes32(uint256(e.foldTip)));
        return uint256(keccak256(pre)) % R;
    }

    /// @notice The latest root and its ring position.
    function currentRoot() external view returns (uint256 root, uint256 rootIndex) {
        rootIndex = rootSeq % ROOT_HISTORY;
        root = roots[rootIndex];
    }

    /// @notice The least amount one deposit of asset `assetId` may shield (audit v0.11 M-3).
    function minDeposit(uint256 assetId) external view returns (uint256) {
        _asset(assetId);
        return _minDeposit(assetId);
    }

    /// @notice The token behind an asset id (1-based).
    function assetToken(uint256 assetId) external view returns (IERC20 token) {
        (token,,) = _asset(assetId);
    }

    // ------------------------------------------------------------------ internals

    /// @dev v0.11 hook run first in `deposit` (the lazy root gates it on the switch's CHAIN scope).
    function _beforeDeposit() internal virtual {}

    /// @dev The minimum deposit of a known asset id: 1 base unit here (no minimum); the lazy root
    /// takes one per asset from its deploy.
    function _minDeposit(uint256) internal view virtual returns (uint256) {
        return 1;
    }

    /// @dev v0.11 hook for a transaction's `foldTip`: the eager pool has no folds, so it refuses one.
    function _onFoldTip(uint256) internal virtual {
        revert NoFoldTip();
    }

    function _asset(uint256 id) internal view returns (IERC20 token, uint256 depositCap, uint256 poolCap) {
        if (id == 0 || id > assetCount) revert UnknownAsset();
        if (id == 1) return (token1, depositCap1, poolCap1);
        if (id == 2) return (token2, depositCap2, poolCap2);
        if (id == 3) return (token3, depositCap3, poolCap3);
        return (token4, depositCap4, poolCap4);
    }

    /// @dev A ciphertext must have one of the two v2 lengths. The pool cannot check that it decrypts
    /// (only the recipient can); the proof binds its bytes through `extHash`.
    function _checkCiphertext(bytes calldata c) internal pure {
        if (c.length != CT_LEN && c.length != CT_LEN_MEMO) revert BadCiphertext();
    }

    /// @dev pa << 128 | (2^127 - out); pa = 0 when nothing leaves through the slot (the circuit
    /// then keeps the slot's asset private). out <= 2^97 < 2^127.
    function _slot(uint32 asset, uint256 out) internal pure returns (uint256) {
        if (out == 0) return OFFSET;
        return (uint256(asset) << 128) | (OFFSET - out);
    }

    /// @dev Appends a leaf at `index` (= size): hash up while the index bit is 1 (completing
    /// subtrees), then store the completed subtree's root at that level.
    function _insert(uint256 leaf, uint256 index) internal {
        uint256 node = leaf;
        uint256 l;
        while ((index >> l) & 1 == 1) {
            node = _hash(sideNodes[l], node, TAG_NODE);
            unchecked {
                ++l;
            }
        }
        sideNodes[l] = node;
    }

    /// @dev Two leaves at `index`, `index + 1`. When `index` is even they form a level-1 node
    /// directly, which skips a level-0 write that the next insert would overwrite anyway.
    function _insertPair(uint256 a, uint256 b, uint256 index) internal {
        if (index & 1 == 1) {
            _insert(a, index);
            _insert(b, index + 1);
            return;
        }
        uint256 node = _hash(a, b, TAG_NODE);
        uint256 l = 1;
        while ((index >> l) & 1 == 1) {
            node = _hash(sideNodes[l], node, TAG_NODE);
            unchecked {
                ++l;
            }
        }
        sideNodes[l] = node;
    }

    /// @dev Folds the frontier of a tree with `n` leaves into its root (LeanIMT: the lowest
    /// subtree is innermost) and records it.
    function _pushRoot(uint256 n) internal virtual returns (uint256 seq) {
        uint256 acc;
        bool started;
        for (uint256 l; (n >> l) != 0; ++l) {
            if ((n >> l) & 1 == 1) {
                uint256 s = sideNodes[l];
                if (started) {
                    acc = _hash(s, acc, TAG_NODE);
                } else {
                    acc = s;
                    started = true;
                }
            }
        }
        seq = rootSeq + 1;
        roots[seq % ROOT_HISTORY] = acc;
        size = uint64(n);
        rootSeq = uint64(seq);
    }

    /// @dev `Poseidon2([a, b, tag])[0]` by `staticcall` to the hasher: ~9.9k gas warm (2.6k more on
    /// the first call of a transaction) against ~22.1k for the same permutation compiled inline.
    function _hash(uint256 a, uint256 b, uint256 tag) internal view returns (uint256) {
        return Poseidon2T3Code.hash(hasher, a, b, tag);
    }
}
