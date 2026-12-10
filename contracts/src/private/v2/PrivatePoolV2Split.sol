// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {PrivatePoolV2, IPoolStarkVerifier} from "./PrivatePoolV2.sol";

/// @notice The split entry points of `StarkVerifier5` (`PoolStarkVerifierP2`).
interface IPoolStarkVerifierSplit {
    function verifyPart1(bytes calldata part1, uint256[] calldata publicValues) external view returns (bytes memory state);
    function verifyPart2(bytes32 stateHash, bytes calldata state, bytes calldata part2, uint256[] calldata publicValues)
        external
        view;
}

/// @title PrivatePoolV2Split
/// @notice LOCAL TESTING PROTOTYPE. Unaudited; nothing here holds value. `PrivatePoolV2` whose
/// transfers and withdrawals arrive in **two transactions**, for configuration P2 (a P2 transact,
/// 144-150 KB, is over the 131,072-byte transaction limit of Base's and Ethereum's transaction
/// pools; DECISIONS 2026-12-07, docs/MODEL-p2-tx-size-v0.1.md §7). The proof is unchanged; the
/// relayer cuts it at the median of its query indices (`p00r_stark::calldata::split_calldata_zk`):
///
/// 1. `transactPart1(t, h)`: `transact`'s checks, then `verifyPart1` (header, out-of-domain check,
///    grinding, the lower half of the queries through FRI). Stores one word,
///    `pending[key] = keccak(stateHash, nf0, nf1, until)` with `key = keccak(seed, msg.sender)`
///    (`seed`: the proof's transcript after grinding, the state's first word), and **locks** both
///    nullifiers until block `until = block.number + LOCK_BLOCKS`.
/// 2. `transactPart2(t, e, state)`: from the same sender, by `until`: `keccak(state)` and the
///    nullifiers must be the stored ones; re-derives `extHash` and the outflows from the full
///    `ExtData`, `verifyPart2` checks the upper half against the state (whose public values must
///    be these), then `transact`'s effects, and the entry and the locks are deleted.
///
/// Binding (tested in `test/p2split/PrivatePoolV2Split.t.sol`):
/// - `ExtData.executor` must be set and be the sender of both parts: only the relayer the proof
///   names can begin, lock or finish it, and it is paid only in part 2 (no fee front-running).
/// - The key includes the sender, and part 2 must present part 1's exact state.
/// - A locked nullifier is refused by every other part 1 until `until`; `transact` (one
///   transaction) is refused here (`SplitOnly`), so nothing can spend a note while it is locked.
/// - Each proof can lock at most once (`pending[key]` is never reset to zero but by a completed
///   part 2, after which its nullifiers are spent): a relayer that never sends part 2 holds a note
///   for at most `LOCK_BLOCKS` per proof the owner gave it, at the cost of part 1's gas.
/// - An expired entry can be cleared by anyone (`clearExpired`: the locks' storage is refunded;
///   the key stays used).
contract PrivatePoolV2Split is PrivatePoolV2 {
    using SafeERC20 for IERC20;

    /// @notice Blocks a part 1 holds its nullifiers for part 2 (about a minute on Base).
    uint256 public constant LOCK_BLOCKS = 30;
    /// @dev The value a cleared key keeps: used, never again a pending entry.
    bytes32 internal constant USED = bytes32(uint256(1));

    /// @notice `ExtData` with the two ciphertexts as their keccak256 (part 1 needs only `extHash`).
    struct ExtHead {
        address recipient;
        address executor;
        uint96 withdraw0;
        uint96 withdraw1;
        uint96 fee;
        uint8 feeSlot;
        uint96 gasDrop;
        uint64 validAfter;
        uint64 deadline;
        bytes32 ciphertextHash0;
        bytes32 ciphertextHash1;
    }

    /// @notice keccak(seed, sender) => keccak(stateHash, nf0, nf1, until); USED once cleared.
    mapping(bytes32 key => bytes32) public pending;
    /// @notice The last block a nullifier is locked through (0 or below the head: not locked).
    mapping(uint256 nullifier => uint256) public lockedUntil;

    event TransactBegun(bytes32 indexed key, uint256 nullifier0, uint256 nullifier1, uint256 until, bytes32 stateHash);
    event PendingCleared(bytes32 indexed key);

    /// @notice One-transaction `transact` is refused in this pool.
    error SplitOnly();
    /// @notice A nullifier is locked by another part 1.
    error NullifierLocked();
    /// @notice This proof already began from this sender.
    error KeyUsed();
    /// @notice No part 1 of this sender matches this state and these nullifiers.
    error NoPending();
    /// @notice Part 2 after the lock's last block.
    error Expired();
    /// @notice `clearExpired` before the lock's last block has passed.
    error NotExpired();

    constructor(
        IPoolStarkVerifier verifier_,
        address hasher_,
        IERC20[] memory tokens,
        uint256[] memory depositCaps,
        uint256[] memory poolCaps,
        uint256[] memory minDeposits
    ) PrivatePoolV2(verifier_, hasher_, tokens, depositCaps, poolCaps, minDeposits) {}

    /// @notice Refused: this pool takes a transfer or withdrawal only in two parts.
    function transact(TxArgs calldata, ExtData calldata) external payable override {
        revert SplitOnly();
    }

    // ------------------------------------------------------------------ the two parts

    /// @notice Part 1 of a transfer or withdrawal: `t.proof` is part 1 of the proof. Returns the
    /// key part 2 is filed under.
    function transactPart1(TxArgs calldata t, ExtHead calldata h) external nonReentrant returns (bytes32 key) {
        _window(h.validAfter, h.deadline, h.executor);
        uint256 nf0 = t.nullifiers[0];
        uint256 nf1 = t.nullifiers[1];
        if (!_canonical(nf0) || !_canonical(nf1) || !_canonical(t.commitments[0]) || !_canonical(t.commitments[1])) {
            revert NonCanonical();
        }
        if (t.root == 0 || roots[t.rootIndex % ROOT_HISTORY] != t.root) revert UnknownRoot();
        if (nf0 == nf1 || nullifierSpent[nf0] || nullifierSpent[nf1]) revert NullifierSpent();
        if (lockedUntil[nf0] >= block.number || lockedUntil[nf1] >= block.number) revert NullifierLocked();
        (uint256 out0, uint256 out1,,) = _outflows(t, h.recipient, h.withdraw0, h.withdraw1, h.fee, h.feeSlot, h.gasDrop);

        bytes memory state = IPoolStarkVerifierSplit(address(verifier)).verifyPart1(t.proof, publicValues(t, out0, out1, extHashHead(h)));

        bytes32 stateHash = keccak256(state);
        bytes32 seed;
        assembly ("memory-safe") {
            seed := mload(add(state, 0x20))
        }
        key = keccak256(abi.encode(seed, msg.sender));
        if (pending[key] != 0) revert KeyUsed();
        uint256 until = block.number + LOCK_BLOCKS;
        pending[key] = _entry(stateHash, nf0, nf1, until);
        lockedUntil[nf0] = until;
        lockedUntil[nf1] = until;
        emit TransactBegun(key, nf0, nf1, until, stateHash);
    }

    /// @notice Part 2: `t` as in part 1 but `t.proof` is part 2 of the proof; `e` the full
    /// `ExtData` (its `extHash` must be part 1's: the verifier checks the public values against the
    /// state); `state` what `verifyPart1` returned in part 1.
    function transactPart2(TxArgs calldata t, ExtData calldata e, bytes calldata state) external payable nonReentrant {
        _window(e.validAfter, e.deadline, e.executor);
        if (msg.value != e.gasDrop) revert BadGasDrop();
        _checkCiphertext(e.ciphertext0);
        _checkCiphertext(e.ciphertext1);
        uint256 nf0 = t.nullifiers[0];
        uint256 nf1 = t.nullifiers[1];
        if (state.length < 32) revert NoPending();
        bytes32 key = keccak256(abi.encode(bytes32(state[:32]), msg.sender));
        bytes32 stateHash = keccak256(state);
        uint256 until = lockedUntil[nf0];
        if (until == 0 || pending[key] != _entry(stateHash, nf0, nf1, until)) revert NoPending();
        if (block.number > until) revert Expired();
        // Locked since part 1 (nothing else could spend them), checked again all the same.
        if (nullifierSpent[nf0] || nullifierSpent[nf1]) revert NullifierSpent();
        (uint256 out0, uint256 out1, IERC20 tok0, IERC20 tok1) =
            _outflows(t, e.recipient, e.withdraw0, e.withdraw1, e.fee, e.feeSlot, e.gasDrop);
        uint256 first = size;
        if (first >= DEPOSIT_LEAVES && !_movesMin(out0, t.slotAssets[0]) && !_movesMin(out1, t.slotAssets[1])) {
            revert ReserveFloor();
        }

        IPoolStarkVerifierSplit(address(verifier)).verifyPart2(stateHash, state, t.proof, publicValues(t, out0, out1, extHash(e)));

        delete pending[key];
        delete lockedUntil[nf0];
        delete lockedUntil[nf1];
        // Effects: `transact`'s.
        nullifierSpent[nf0] = true;
        nullifierSpent[nf1] = true;
        if (first + 2 > 1 << DEPTH) revert TreeFull();
        _insertPair(t.commitments[0], t.commitments[1], first);
        uint256 seq = _pushRoot(first + 2);
        if (out0 != 0) totals[t.slotAssets[0]] -= out0;
        if (out1 != 0) totals[t.slotAssets[1]] -= out1;
        emit Transacted(nf0, nf1, t.commitments[0], t.commitments[1], first, seq, e.ciphertext0, e.ciphertext1);

        // Interactions: the relayer is paid only here, in the part that lands the transaction.
        if (e.withdraw0 != 0) tok0.safeTransfer(e.recipient, e.withdraw0);
        if (e.withdraw1 != 0) tok1.safeTransfer(e.recipient, e.withdraw1);
        if (e.fee != 0) (e.feeSlot == 0 ? tok0 : tok1).safeTransfer(msg.sender, e.fee);
        if (e.gasDrop != 0) {
            (bool ok,) = e.recipient.call{value: e.gasDrop}("");
            if (!ok) revert GasDropFailed();
        }
    }

    /// @notice Clears an entry whose lock has passed (anyone; `TransactBegun` names the values).
    /// Its locks' storage is freed (a gas refund to the caller) unless a later part 1 holds them;
    /// the key stays used, so the same proof never locks again.
    function clearExpired(bytes32 key, bytes32 stateHash, uint256 nf0, uint256 nf1, uint256 until) external {
        if (pending[key] != _entry(stateHash, nf0, nf1, until)) revert NoPending();
        if (block.number <= until) revert NotExpired();
        pending[key] = USED;
        if (lockedUntil[nf0] == until) delete lockedUntil[nf0];
        if (lockedUntil[nf1] == until) delete lockedUntil[nf1];
        emit PendingCleared(key);
    }

    // ------------------------------------------------------------------ views

    /// @notice What part 1 of `t.proof` (part 1) under `h` stores the hash of: the state part 2
    /// presents. The relayer reads it with an eth_call before sending part 1 (it also checks part
    /// 1's proof); not used on chain.
    function part1State(TxArgs calldata t, ExtHead calldata h) external view returns (bytes memory) {
        (uint256 out0, uint256 out1,,) = _outflows(t, h.recipient, h.withdraw0, h.withdraw1, h.fee, h.feeSlot, h.gasDrop);
        return IPoolStarkVerifierSplit(address(verifier)).verifyPart1(t.proof, publicValues(t, out0, out1, extHashHead(h)));
    }

    /// @notice Part 2's verification alone (no entry, no lock, no effects): reverts unless
    /// `t.proof` (part 2) verifies against `state` under `e`. The relayer checks both halves, and
    /// prices part 2 with `eth_estimateGas` of this, before it sends part 1; not used on chain.
    function checkPart2(TxArgs calldata t, ExtData calldata e, bytes calldata state) external view {
        (uint256 out0, uint256 out1,,) = _outflows(t, e.recipient, e.withdraw0, e.withdraw1, e.fee, e.feeSlot, e.gasDrop);
        IPoolStarkVerifierSplit(address(verifier)).verifyPart2(keccak256(state), state, t.proof, publicValues(t, out0, out1, extHash(e)));
    }

    /// @notice `extHash` from an `ExtHead` (the ciphertexts' hashes): the same 13-word preimage.
    function extHashHead(ExtHead calldata h) public view returns (uint256 d) {
        uint256 x = uint256(
            keccak256(
                abi.encode(
                    block.chainid,
                    address(this),
                    h.recipient,
                    h.executor,
                    h.withdraw0,
                    h.withdraw1,
                    h.fee,
                    h.feeSlot,
                    h.gasDrop,
                    h.validAfter,
                    h.deadline,
                    h.ciphertextHash0,
                    h.ciphertextHash1
                )
            )
        );
        for (uint256 i; i < 8; ++i) {
            d |= (((x >> (224 - 32 * i)) & M32) % P) << (32 * i);
        }
    }

    // ------------------------------------------------------------------ internals

    function _entry(bytes32 stateHash, uint256 nf0, uint256 nf1, uint256 until) internal pure returns (bytes32) {
        return keccak256(abi.encode(stateHash, nf0, nf1, until));
    }

    /// `transact`'s window, plus: an executor is required, and it is the sender.
    function _window(uint64 validAfter, uint64 deadline, address executor) internal view {
        if (block.timestamp < validAfter || block.timestamp > deadline) revert OutsideWindow();
        if (executor == address(0) || msg.sender != executor) revert NotExecutor();
    }

    /// `transact`'s checks of the fee slot, the recipient and the outflows (same order, same
    /// errors): the outflow of each slot and its token (zero for a slot with none).
    function _outflows(
        TxArgs calldata t,
        address recipient,
        uint96 withdraw0,
        uint96 withdraw1,
        uint96 fee,
        uint8 feeSlot,
        uint96 gasDrop
    ) internal view returns (uint256 out0, uint256 out1, IERC20 tok0, IERC20 tok1) {
        if (feeSlot > 1) revert BadFeeSlot();
        if (recipient == address(0) && (withdraw0 != 0 || withdraw1 != 0 || gasDrop != 0)) revert NoRecipient();
        if (recipient == address(this)) revert BadRecipient();
        out0 = uint256(withdraw0) + (feeSlot == 0 ? fee : 0);
        out1 = uint256(withdraw1) + (feeSlot == 1 ? fee : 0);
        if (out0 >= 1 << 96 || out1 >= 1 << 96) revert BadAmount();
        if (out0 != 0) (tok0,,) = _asset(t.slotAssets[0]);
        else if (t.slotAssets[0] != 0) revert AssetNamed();
        if (out1 != 0) (tok1,,) = _asset(t.slotAssets[1]);
        else if (t.slotAssets[1] != 0) revert AssetNamed();
    }
}
