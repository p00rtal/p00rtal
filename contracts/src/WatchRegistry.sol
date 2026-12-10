// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";

/// @title WatchRegistry: the watcher identity bond
/// @notice v0.11.1 item 85 (decided 2026-11-26: plain ETH with the bond gate W6a). One bond per
/// watch key, in plain ETH, held while the key watches and returned when it leaves.
/// - **Register.** `register(watchKey, keySig)` with exactly `BOND` in ETH, from an EOA (the
///   owner, who gets the bond back); `keySig` is the watch key's EIP-712 signature over
///   `Register(owner)`, so nobody can register (and so squat) a key it doesn't hold. A key
///   registers once, ever.
/// - **Exit.** `leave`, then `exit` after `EXIT_DELAY` (7 days), so a late fault can still be
///   proven. Pushed with a fixed gas stipend, or owed for `withdraw` if the push fails.
/// - **Slash** on a proof the key's own signatures make: two EIP-712 `Verdict(statement, valid)`
///   signatures for one statement, one true and one false (equivocation). Commit-reveal as in
///   `RelayRegistry`: `commitSlash(c)` with `c = keccak256(abi.encode(catcher, watchKey,
///   keccak256(proof), salt))`, then `slash(watchKey, proof, salt)` in a later block. A committed
///   catcher gets `CATCHER_BPS` (50%) of the bond and the rest is burned; an uncommitted slash
///   still removes the key, and its whole bond is burned. One slash per key.
/// - **The bond gate (W6a) is off chain.** The liquidity Safe's farm payer caps each identity's
///   watcher credit at `bond × 2% × active time / year / 1.3` (`tools/farm/watchcap.py`) and pays
///   it through `ColdRewards.payMatched`, which books 50% of it (κ_W 0.5). `bondOf` is the read
///   that policy needs. This contract computes no credit and pays no $p00r.
/// - **Plain ETH only.** No function takes or sends a token, so zZEC, $p00r, stablecoins and
///   yield-bearing tokens can never be bonded. There is no `receive`: ETH sent outside `register`
///   reverts (force-fed ETH sits outside the counters). Burned ETH stays here for good.
/// No owner, no pause, no upgrade. Not audited; local testing only.
contract WatchRegistry is EIP712, ReentrancyGuardTransient {
    enum Status {
        None,
        Active,
        Leaving,
        Slashed,
        Exited
    }

    struct Watcher {
        address owner;
        Status status;
        uint40 since; // registered at
        uint40 leftAt; // `leave` at (0 while active)
    }

    bytes32 public constant REGISTER_TYPEHASH = keccak256("Register(address owner)");
    bytes32 public constant VERDICT_TYPEHASH = keccak256("Verdict(bytes32 statement,bool valid)");
    uint256 public constant EXIT_DELAY = 7 days;
    uint256 public constant CATCHER_BPS = 5_000;
    uint256 public constant BPS = 10_000;
    uint256 public constant PUSH_GAS = 10_000;

    uint256 public immutable BOND;

    mapping(address watchKey => Watcher) internal _watchers;
    mapping(bytes32 c => uint256 blockNumber) public commitBlock;
    mapping(address => uint256) public owed;
    uint256 public totalIn;
    uint256 public totalHeld;
    uint256 public totalToCatchers;
    uint256 public totalBurned;
    uint256 public totalReturned;
    uint256 public totalOwed;

    event Registered(address indexed watchKey, address indexed owner);
    event Leaving(address indexed watchKey);
    event Exited(address indexed watchKey, bool pushed);
    event SlashCommitted(bytes32 indexed c, address indexed catcher);
    event Slashed(address indexed watchKey, address indexed catcher, bytes32 statement, uint256 paid, uint256 burned);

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

    constructor(uint256 bond) EIP712("P00rWatchRegistry", "0.0.11") {
        if (bond == 0) revert BadBond();
        BOND = bond;
    }

    // ------------------------------------------------------------------ bonds

    /// @notice Bond a watch key with exactly `BOND` in ETH. `keySig` is the key's EIP-712
    /// signature over `Register(owner)`. A key registers once, ever.
    function register(address watchKey, bytes calldata keySig) external payable nonReentrant {
        if (msg.value != BOND) revert BadBond();
        if (msg.sender != tx.origin) revert NotEoa();
        if (watchKey == address(0)) revert BadKey();
        if (_watchers[watchKey].status != Status.None) revert Registered_();
        if (!_signed(watchKey, keccak256(abi.encode(REGISTER_TYPEHASH, msg.sender)), keySig)) revert BadKey();
        _watchers[watchKey] =
            Watcher({owner: msg.sender, status: Status.Active, since: uint40(block.timestamp), leftAt: 0});
        totalIn += msg.value;
        totalHeld += msg.value;
        emit Registered(watchKey, msg.sender);
    }

    function leave(address watchKey) external {
        Watcher storage w = _watchers[watchKey];
        if (w.owner != msg.sender) revert NotOwner();
        if (w.status != Status.Active) revert NotActive();
        w.status = Status.Leaving;
        w.leftAt = uint40(block.timestamp);
        emit Leaving(watchKey);
    }

    function exit(address watchKey) external nonReentrant {
        Watcher storage w = _watchers[watchKey];
        if (w.owner != msg.sender) revert NotOwner();
        if (w.status != Status.Leaving) revert NotActive();
        if (block.timestamp < uint256(w.leftAt) + EXIT_DELAY) revert TooEarly();
        w.status = Status.Exited;
        totalHeld -= BOND;
        totalReturned += BOND;
        bool ok = _push(msg.sender, BOND);
        emit Exited(watchKey, ok);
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

    function slashCommitment(address catcher, address watchKey, bytes calldata proof, bytes32 salt)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(catcher, watchKey, keccak256(proof), salt));
    }

    /// @notice Permissionless: verify `proof` against the key's signatures, remove the key, and
    /// pay a committed catcher half the bond; the rest (or all of it, uncommitted) is burned.
    function slash(address watchKey, bytes calldata proof, bytes32 salt) external nonReentrant {
        Watcher storage w = _watchers[watchKey];
        if (w.status != Status.Active && w.status != Status.Leaving) revert NotActive();
        (bool ok, bytes32 statement) = verify(watchKey, proof);
        if (!ok) revert BadProof();
        w.status = Status.Slashed;
        uint256 cb = commitBlock[slashCommitment(msg.sender, watchKey, proof, salt)];
        uint256 paid = cb != 0 && cb < block.number ? (BOND * CATCHER_BPS) / BPS : 0;
        uint256 burned = BOND - paid;
        totalHeld -= BOND;
        totalToCatchers += paid;
        totalBurned += burned;
        emit Slashed(watchKey, msg.sender, statement, paid, burned);
        if (paid != 0) _push(msg.sender, paid);
    }

    /// @notice Whether `proof = abi.encode(statement, sigValid, sigInvalid)` holds two signatures
    /// of `watchKey`'s for one statement with opposite verdicts, and the statement. A proof that
    /// does not decode reverts.
    function verify(address watchKey, bytes calldata proof) public view returns (bool ok, bytes32 statement) {
        if (proof.length < 96) return (false, 0);
        bytes memory sigValid;
        bytes memory sigInvalid;
        (statement, sigValid, sigInvalid) = abi.decode(proof, (bytes32, bytes, bytes));
        ok = _signed(watchKey, keccak256(abi.encode(VERDICT_TYPEHASH, statement, true)), sigValid)
            && _signed(watchKey, keccak256(abi.encode(VERDICT_TYPEHASH, statement, false)), sigInvalid);
    }

    // ------------------------------------------------------------------ views

    /// @notice The farm payer's read for the bond gate (W6a): the bond that backed `watchKey`'s
    /// active time (`BOND` once registered, 0 if never registered or slashed), its status, when
    /// it registered, and when it left (0 while active). The key was active from `since` to
    /// `leftAt` (or now, while active); an exited key's bond still backed that time.
    function bondOf(address watchKey) external view returns (uint256 bond, Status status, uint40 since, uint40 leftAt) {
        Watcher storage w = _watchers[watchKey];
        status = w.status;
        bond = status == Status.None || status == Status.Slashed ? 0 : BOND;
        return (bond, status, w.since, w.leftAt);
    }

    function watcher(address watchKey) external view returns (Watcher memory) {
        return _watchers[watchKey];
    }

    /// @notice The EIP-712 digest a key signs for a struct hash (registrations and verdicts).
    function digest(bytes32 structHash) public view returns (bytes32) {
        return _hashTypedDataV4(structHash);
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
