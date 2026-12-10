// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";

/// @notice The transact verifier the pool calls (`PoolStarkVerifier`, generated).
interface IPoolStarkVerifier {
    function verifyTransact(bytes calldata proof, uint256[] calldata publicValues) external view returns (bool);
    function NUM_PUBLIC_VALUES() external view returns (uint256);
}

/// @title PrivatePoolV2
/// @notice LOCAL TESTING PROTOTYPE (PQ13). Unaudited; nothing here holds value. The shielded
/// multi-asset pool of v0.1 (`PrivatePool`) with hash-based proofs: transfers and withdrawals
/// are accepted only with a STARK proof checked by `PoolStarkVerifier` (PQ9's verifier, Keccak-256
/// and BabyBear field arithmetic only: no pairing, no elliptic curve), and deposits need no proof:
/// the pool computes their commitments itself. Design: docs/records/RECORD-pq13-stark-pool-prover-2026-12-04.md
/// and RECORD-pq13-stark-pool-contracts-2026-12-04.md.
/// @dev
/// - **Digests** are 8 BabyBear elements packed in one uint256, lane i in bits [32 i, 32 i + 32).
///   A lane must be below p (`_canonical`): a lane in [p, 2^32) would be a second encoding of the
///   same element, so one nullifier would have two storage keys and could be spent twice. Every
///   nullifier, commitment and recipient part the pool receives is checked; the verifier also
///   refuses non-canonical public values.
/// - **Hash** `h(a, b, tag)`: Poseidon2 width 24 over BabyBear (`Poseidon2BB24Hasher`, a separate
///   contract, generated), the same hash as the proofs' statements.
/// - **Notes**: `cm = h(av, h(P, rho, R), CM)`, `av = asset | v0 << 32 | v1 << 64 | v2 << 96 |
///   v3 << 128` (four 24-bit limbs of the value). A deposit's rho is its leaf index (lane 0); a
///   transact output's rho is the nullifier of the input with the same index (the proof enforces it).
/// - **Tree**: a lean incremental Merkle tree, depth 24, as v0.1; a ring of the last 256 roots.
/// - **transact**: one 2-in/2-out proof over two asset slots. The pool builds the proof's 58 public
///   values itself: root, nullifiers and commitments (8 lanes each), per slot the asset (0 when
///   nothing leaves) and the outflow's four 24-bit limbs, and `extHash`, keccak of the chain, this
///   pool and every `ExtData` field (recipient, relayer, fee, gas drop, deadlines, ciphertexts)
///   as 8 big-endian 32-bit words, each mod p. So the relayer cannot change the fee, the
///   recipient or anything else the proof was made for.
/// - **Minimum deposit per asset** (audit v0.12 R-B-L2, as the lazy v0.1 pool got in v0.11 M-3):
///   each deposit shields at least `minDeposit(asset)`, so rotating the 256-root ring costs
///   256 times that value, not 256 base units.
/// - **The withdraw reserve** (audit v0.11 M-3, v0.12 R-B-M1): deposits stop at
///   `DEPOSIT_LEAVES`; past it a transaction must move at least one asset's minimum out of the
///   pool (see `WITHDRAW_RESERVE`).
/// - No owner, no admin, no pause, no upgrade, no protocol fee. Assets, caps and minimums are
///   immutable; a token is listed under one asset id only.
contract PrivatePoolV2 is ReentrancyGuardTransient {
    using SafeERC20 for IERC20;

    /// @dev BabyBear: 2^31 - 2^27 + 1.
    uint256 internal constant P = 2013265921;
    uint256 internal constant M32 = 0xffffffff;
    uint256 public constant DEPTH = 24;
    uint256 public constant ROOT_HISTORY = 256;
    /// @notice Leaves only transactions may take (audit v0.11 M-3): deposits stop at
    /// `DEPOSIT_LEAVES`, and the last 2^20 leaves (2^19 two-output transactions) are left to
    /// transactions. Not to withdrawals only: both circuits accept a transaction of two zero-value
    /// inputs with no note and no Merkle path (audit v0.12 R-B-M1), so anyone can take reserve
    /// leaves for gas alone. The contract's floor (v0.12): once `size >= DEPOSIT_LEAVES`, a
    /// transaction lands only if some slot's outflow (withdrawal + fee) is at least that slot
    /// asset's `minDeposit`, so a griefer must take 2^19 minimums of value it holds in the pool out
    /// of it to fill the reserve, and private transfers (no outflow) stop there. Residual, still
    /// open (Medium): someone who holds 2^19 minimums can still fill the reserve and freeze every
    /// other note; a note below every minimum cannot leave once the tree is in its reserve. The
    /// real fix is a full exit in the circuit (a proven-zero output the pool does not insert),
    /// due before anything of value (DECISIONS 2026-12-01, F20).
    uint256 public constant WITHDRAW_RESERVE = 1 << 20;
    uint256 public constant DEPOSIT_LEAVES = (1 << DEPTH) - WITHDRAW_RESERVE;
    uint256 public constant MAX_ASSETS = 4;
    uint256 public constant NUM_PUBLIC_VALUES = 58;
    uint256 internal constant TAG_NODE = 1;
    uint256 internal constant TAG_R = 5;
    uint256 internal constant TAG_CM = 6;
    /// @notice Note ciphertext lengths (note encryption v2), as v0.1.
    uint256 public constant CT_LEN = 1185;
    uint256 public constant CT_LEN_MEMO = 1697;

    /// @notice A transaction's proof (`crates/p00r-stark` calldata format) and its public data.
    struct TxArgs {
        bytes proof;
        uint256 root;
        /// @dev Ring position of `root` (its root sequence number mod ROOT_HISTORY).
        uint256 rootIndex;
        uint256[2] nullifiers;
        uint256[2] commitments;
        /// @dev The asset of each slot with a nonzero outflow; must be 0 for a slot with none
        /// (audit v0.12 R-B-I1: the proof does not bind it there, so naming it would only leak).
        uint32[2] slotAssets;
    }

    /// @notice Everything the proof binds through `extHash` (v0.1's fields; no fold tip: this pool
    /// keeps its root eagerly).
    struct ExtData {
        address recipient;
        /// @dev address(0): any relayer may submit; otherwise only this one.
        address executor;
        uint96 withdraw0;
        uint96 withdraw1;
        uint96 fee;
        uint8 feeSlot;
        /// @dev Wei the relayer must attach; forwarded to `recipient`.
        uint96 gasDrop;
        uint64 validAfter;
        uint64 deadline;
        bytes ciphertext0;
        bytes ciphertext1;
    }

    IPoolStarkVerifier public immutable verifier;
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
    uint256 internal immutable minDeposit1;
    uint256 internal immutable minDeposit2;
    uint256 internal immutable minDeposit3;
    uint256 internal immutable minDeposit4;

    mapping(uint256 assetId => uint256) public totals;
    mapping(uint256 nullifier => bool) public nullifierSpent;
    uint256[ROOT_HISTORY] public roots;
    uint256[DEPTH + 1] internal sideNodes;
    uint64 public size;
    uint64 public rootSeq;

    event Deposited(
        uint256 indexed assetId, uint256 amount, uint256 commitment, uint256 leafIndex, uint256 rootSeq, bytes ciphertext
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
    error NonCanonical();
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
    error GasDropFailed();
    error BadCiphertext();
    error HashFailed();
    error InvalidProof();
    /// @notice A slot with no outflow named an asset (audit v0.12 R-B-I1).
    error AssetNamed();
    /// @notice The recipient is this pool (audit v0.12 R-B-I5, v0.11 L-9).
    error BadRecipient();
    /// @notice The tree is in its withdraw reserve and no slot moves its asset's minimum out
    /// (audit v0.12 R-B-M1, the contract floor).
    error ReserveFloor();

    constructor(
        IPoolStarkVerifier verifier_,
        address hasher_,
        IERC20[] memory tokens,
        uint256[] memory depositCaps,
        uint256[] memory poolCaps,
        uint256[] memory minDeposits
    ) {
        uint256 n = tokens.length;
        if (address(verifier_).code.length == 0 || hasher_.code.length == 0 || n == 0 || n > MAX_ASSETS) {
            revert BadConfig();
        }
        if (verifier_.NUM_PUBLIC_VALUES() != NUM_PUBLIC_VALUES) revert BadConfig();
        if (depositCaps.length != n || poolCaps.length != n) revert BadConfig();
        // Audit v0.12 R-B-L2: the least deposit per asset, in asset-id order, each 1 .. its
        // deposit cap (empty: no minimum, 1 base unit).
        if (minDeposits.length != 0 && minDeposits.length != n) revert BadConfig();
        uint256[4] memory m = [uint256(1), 1, 1, 1];
        for (uint256 i; i < n; ++i) {
            if (address(tokens[i]) == address(0) || depositCaps[i] == 0 || depositCaps[i] >= 1 << 96) {
                revert BadConfig();
            }
            if (poolCaps[i] < depositCaps[i] || poolCaps[i] >= 1 << 96) revert BadConfig();
            // Audit v0.12 R-B-I3 (v0.11 I-32): one token, one asset id (two would split its
            // anonymity set and its cap).
            for (uint256 j; j < i; ++j) {
                if (address(tokens[j]) == address(tokens[i])) revert BadConfig();
            }
            if (minDeposits.length != 0) {
                if (minDeposits[i] == 0 || minDeposits[i] > depositCaps[i]) revert BadConfig();
                m[i] = minDeposits[i];
            }
        }
        minDeposit1 = m[0];
        minDeposit2 = m[1];
        minDeposit3 = m[2];
        minDeposit4 = m[3];
        verifier = verifier_;
        hasher = hasher_;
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

    /// @notice Shields `amount` of asset `assetId` into a new note. No proof: the pool computes
    /// `cm = h(av, h(p, leafIndex, R), CM)` from the public asset and amount and the recipient part
    /// `p` (= h(pk, blinding, P), a packed digest).
    function deposit(uint32 assetId, uint96 amount, uint256 p, bytes calldata ciphertext)
        external
        nonReentrant
        returns (uint256 commitment, uint256 leafIndex)
    {
        (IERC20 token, uint256 depositCap, uint256 poolCap) = _asset(assetId);
        if (amount < _minDeposit(assetId) || amount > depositCap) revert BadAmount();
        if (!_canonical(p)) revert NonCanonical();
        _checkCiphertext(ciphertext);
        uint256 total = totals[assetId] + amount;
        if (total > poolCap) revert PoolCapExceeded();
        leafIndex = size;
        if (leafIndex + 1 > DEPOSIT_LEAVES) revert TreeFull();
        commitment = _hash(_av(assetId, amount), _hash(p, leafIndex, TAG_R), TAG_CM);
        totals[assetId] = total;
        _insert(commitment, leafIndex);
        uint256 seq = _pushRoot(leafIndex + 1);
        emit Deposited(assetId, amount, commitment, leafIndex, seq, ciphertext);

        uint256 before = token.balanceOf(address(this));
        token.safeTransferFrom(msg.sender, address(this), amount);
        if (token.balanceOf(address(this)) - before != amount) revert FeeOnTransfer();
    }

    // ------------------------------------------------------------------ transact

    /// @notice Spends two notes and creates two (transfer, withdraw, or both, over two asset
    /// slots). Cheap checks first; the STARK verification reverts with its own named error, and
    /// a verifier that answers `false` instead is refused too (audit v0.12 R-B-L1).
    /// @dev `virtual` only so that `PrivatePoolV2Split` (the P2 two-transaction pool) can refuse it;
    /// this contract's code is unchanged by that (RECORD-p2-split-2026-12-07: the runtime bytecode
    /// is identical but for the metadata hash).
    function transact(TxArgs calldata t, ExtData calldata e) external payable virtual nonReentrant {
        if (block.timestamp < e.validAfter || block.timestamp > e.deadline) revert OutsideWindow();
        if (e.executor != address(0) && msg.sender != e.executor) revert NotExecutor();
        if (msg.value != e.gasDrop) revert BadGasDrop();
        _checkCiphertext(e.ciphertext0);
        _checkCiphertext(e.ciphertext1);
        uint256 nf0 = t.nullifiers[0];
        uint256 nf1 = t.nullifiers[1];
        if (!_canonical(nf0) || !_canonical(nf1) || !_canonical(t.commitments[0]) || !_canonical(t.commitments[1])) {
            revert NonCanonical();
        }
        if (t.root == 0 || roots[t.rootIndex % ROOT_HISTORY] != t.root) revert UnknownRoot();
        if (nf0 == nf1 || nullifierSpent[nf0] || nullifierSpent[nf1]) revert NullifierSpent();
        if (e.feeSlot > 1) revert BadFeeSlot();
        if (e.recipient == address(0) && (e.withdraw0 != 0 || e.withdraw1 != 0 || e.gasDrop != 0)) {
            revert NoRecipient();
        }
        if (e.recipient == address(this)) revert BadRecipient();

        uint256 out0 = uint256(e.withdraw0) + (e.feeSlot == 0 ? e.fee : 0);
        uint256 out1 = uint256(e.withdraw1) + (e.feeSlot == 1 ? e.fee : 0);
        // The proof's outflow is four 24-bit limbs (below 2^96).
        if (out0 >= 1 << 96 || out1 >= 1 << 96) revert BadAmount();
        IERC20 tok0;
        IERC20 tok1;
        if (out0 != 0) (tok0,,) = _asset(t.slotAssets[0]);
        else if (t.slotAssets[0] != 0) revert AssetNamed();
        if (out1 != 0) (tok1,,) = _asset(t.slotAssets[1]);
        else if (t.slotAssets[1] != 0) revert AssetNamed();
        uint256 first = size;
        if (first >= DEPOSIT_LEAVES && !_movesMin(out0, t.slotAssets[0]) && !_movesMin(out1, t.slotAssets[1])) {
            revert ReserveFloor();
        }

        if (!verifier.verifyTransact(t.proof, publicValues(t, out0, out1, extHash(e)))) revert InvalidProof();

        // Effects.
        nullifierSpent[nf0] = true;
        nullifierSpent[nf1] = true;
        if (first + 2 > 1 << DEPTH) revert TreeFull();
        _insertPair(t.commitments[0], t.commitments[1], first);
        uint256 seq = _pushRoot(first + 2);
        if (out0 != 0) totals[t.slotAssets[0]] -= out0;
        if (out1 != 0) totals[t.slotAssets[1]] -= out1;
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

    /// @notice The 58 public values of a transact proof, in the AIR's order
    /// (`crates/p00r-pool-stark/src/air.rs`, `pv_t`): root, nf0, nf1, cm0, cm1 (8 lanes each); per
    /// slot the asset leaving it (0 if none) and the outflow's four 24-bit limbs; extHash (8).
    function publicValues(TxArgs calldata t, uint256 out0, uint256 out1, uint256 ext)
        public
        pure
        returns (uint256[] memory v)
    {
        v = new uint256[](NUM_PUBLIC_VALUES);
        _lanes(v, 0, t.root);
        _lanes(v, 8, t.nullifiers[0]);
        _lanes(v, 16, t.nullifiers[1]);
        _lanes(v, 24, t.commitments[0]);
        _lanes(v, 32, t.commitments[1]);
        v[40] = out0 == 0 ? 0 : t.slotAssets[0];
        _limbs(v, 41, out0);
        v[45] = out1 == 0 ? 0 : t.slotAssets[1];
        _limbs(v, 46, out1);
        _lanes(v, 50, ext);
    }

    /// @notice keccak256 of the chain, this pool and every ExtData field (v0.1's 13-word preimage),
    /// as a packed digest: big-endian 32-bit word i of the hash, mod p, in lane i
    /// (`note::bytes_to_digest` in the crate).
    function extHash(ExtData calldata e) public view returns (uint256 d) {
        uint256 h = uint256(
            keccak256(
                abi.encode(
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
                )
            )
        );
        for (uint256 i; i < 8; ++i) {
            d |= (((h >> (224 - 32 * i)) & M32) % P) << (32 * i);
        }
    }

    /// @notice The latest root and its ring position.
    function currentRoot() external view returns (uint256 root, uint256 rootIndex) {
        rootIndex = rootSeq % ROOT_HISTORY;
        root = roots[rootIndex];
    }

    function assetToken(uint256 assetId) external view returns (IERC20 token) {
        (token,,) = _asset(assetId);
    }

    /// @notice The least amount one deposit of asset `assetId` may shield (audit v0.12 R-B-L2); in
    /// the withdraw reserve, also the least outflow that lets a transaction land.
    function minDeposit(uint256 assetId) external view returns (uint256) {
        _asset(assetId);
        return _minDeposit(assetId);
    }

    /// @notice True if every lane of a packed digest is below p.
    function isCanonical(uint256 d) external pure returns (bool) {
        return _canonical(d);
    }

    // ------------------------------------------------------------------ internals

    function _canonical(uint256 d) internal pure returns (bool ok) {
        ok = true;
        for (uint256 i; i < 8; ++i) {
            if ((d >> (32 * i)) & M32 >= P) return false;
        }
    }

    function _lanes(uint256[] memory v, uint256 at, uint256 d) internal pure {
        for (uint256 i; i < 8; ++i) {
            v[at + i] = (d >> (32 * i)) & M32;
        }
    }

    function _limbs(uint256[] memory v, uint256 at, uint256 x) internal pure {
        for (uint256 q; q < 4; ++q) {
            v[at + q] = (x >> (24 * q)) & 0xffffff;
        }
    }

    /// @dev [asset, v0, v1, v2, v3, 0, 0, 0] packed (value as four 24-bit limbs; < 2^96).
    function _av(uint256 asset, uint256 value) internal pure returns (uint256 d) {
        d = asset;
        for (uint256 q; q < 4; ++q) {
            d |= ((value >> (24 * q)) & 0xffffff) << (32 * (q + 1));
        }
    }

    function _asset(uint256 id) internal view returns (IERC20 token, uint256 depositCap, uint256 poolCap) {
        if (id == 0 || id > assetCount) revert UnknownAsset();
        if (id == 1) return (token1, depositCap1, poolCap1);
        if (id == 2) return (token2, depositCap2, poolCap2);
        if (id == 3) return (token3, depositCap3, poolCap3);
        return (token4, depositCap4, poolCap4);
    }

    /// @dev The minimum of a known asset id (1 .. assetCount).
    function _minDeposit(uint256 id) internal view returns (uint256) {
        if (id == 1) return minDeposit1;
        if (id == 2) return minDeposit2;
        if (id == 3) return minDeposit3;
        return minDeposit4;
    }

    /// @dev Whether a slot's outflow reaches its asset's minimum (an outflow is nonzero only for a
    /// known asset: `_asset` checked it).
    function _movesMin(uint256 out, uint256 asset) internal view returns (bool) {
        return out != 0 && out >= _minDeposit(asset);
    }

    function _checkCiphertext(bytes calldata c) internal pure {
        if (c.length != CT_LEN && c.length != CT_LEN_MEMO) revert BadCiphertext();
    }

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

    function _pushRoot(uint256 n) internal returns (uint256 seq) {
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

    /// @dev `h(a, b, tag)` by staticcall to the hasher (96 bytes in, 32 out).
    function _hash(uint256 a, uint256 b, uint256 tag) internal view returns (uint256 r) {
        address hs = hasher;
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, a)
            mstore(add(m, 32), b)
            mstore(add(m, 64), tag)
            let ok := staticcall(gas(), hs, m, 96, m, 32)
            if iszero(and(ok, eq(returndatasize(), 32))) {
                mstore(0, 0x832d9905) // HashFailed()
                revert(28, 4)
            }
            r := mload(m)
        }
    }
}
