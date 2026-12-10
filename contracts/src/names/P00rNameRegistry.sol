// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {IEnsOwnerSource} from "./EnsOwnerSource.sol";

/// @notice The read the registry needs from `P00lKeyRegistry`.
interface IP00lKeyPublished {
    function publishedAt(bytes32 addrHash) external view returns (uint64);
}

/// @title P00rNameRegistry: one name, private receivers only (p00rnames v0.2).
/// @notice LOCAL TESTING PROTOTYPE. Design: docs/DESIGN-p00rnames-v0.2.md. A name is a label
/// (`oucan`); every ending in `endings` (`.p00r`, `.poor`, `.pobre`, `.pauvre`, ...) names the same
/// record: endings never enter the hash.
/// @dev
/// - **Key**: `labelhash = keccak256(label)` (ENS's labelhash, so `label.eth`'s node is computable
///   from it). Labels are normalized OFF chain (ENSIP-15); the contract refuses only what is surely
///   not normalized (ASCII upper case, controls, space, '.', DEL, "--" at bytes 3-4, empty, over 63
///   bytes). Safety does not rest on it: a reader normalizes what it is asked before hashing, so a
///   stored label that is not normalized can never be what a lookup finds; in the proof of concept
///   the gate's voucher also attests normalization, so invite slots are not spent on such labels.
/// - **Record**: owner (the index-2 key from the words), expiry, nonce; `p00lAddrHash` (a version-5
///   p00l address published in P00lKeyRegistry, or 0); `evmOptIn` (a public 0x the owner chose to
///   show, or 0); `extHash = keccak256(abi.encode(keccak256(zcashShielded), keccak256(resolverRef)))`
///   with both byte strings emitted in full in `RecordSet` and the block kept in `updatedBlock`, so
///   a reader finds them with one bounded `eth_getLogs`.
/// - **Intents** (EIP-712; anyone submits, the house executor does, so the owner needs no ETH):
///   `Claim`, `Update`, `Renew`, `Transfer` (it clears the payment records; next deploy only),
///   `Release`. A name's nonce grows by one an intent: an
///   intent must carry exactly `nonce + 1` (audit N-01, 2026-12-08: a jump to 2^32 - 1 would lock
///   the label forever), so each signature is used once. Every claim starts a new `generation`;
///   `Update`, `Renew`, `Transfer` and `Release` name it, so an intent signed under one claim
///   never applies after a lapse or a release and a new claim (audit N-04). A release or a lapse
///   keeps both the nonce and the generation.
/// - **Abuse (proof of concept)**: if `gate` is set, a claim (sunrise included, audit N-02) also
///   needs the gate's `Voucher` naming the label, the owner and an invite tag, valid for at most
///   `VOUCHER_TTL` (900 s) from the block that includes it (audit N-05); each tag is used once on
///   chain: one name per invite code. `gate == 0` opens claims (a later stage adds a refundable
///   bond; not built).
/// - **Reserved** labels are fixed at deployment and published (`Reserved` events); only a voucher
///   with `allowReserved` claims one.
/// - **Opt-in sunrise**: until `sunriseEnd`, a label whose `label.eth` has an owner in `ensSource`
///   can be claimed only by `claimSunrise`, with that ENS owner's `Sunrise` signature naming the
///   p00rname owner key and the claim's nonce (so it is used once, audit N-04), and the gate's
///   voucher. Nothing is mapped automatically. `ensSource == 0`: no sunrise. The source is read
///   fail-closed (audit N-03): a revert or a malformed answer refuses the claim (`EnsUnknown`),
///   never reads as "nobody owns it".
/// - **Expiry**: a claim or renewal sets `expires = now + PERIOD`; renewal is open until
///   `expires + GRACE`, after which anyone may claim the label again. Updates, transfers and
///   releases need an unexpired name.
/// - **Endings** are an append-only list; `curator` may add one (0: frozen). It cannot remove one,
///   and an ending changes no record.
/// - Signatures: ECDSA (low-s) for an EOA; for an owner or ENS owner that is a contract (a Safe),
///   its ERC-1271 `isValidSignature` (docs/RESEARCH-names-ens-wei-v0.1.md R2), read at the time of
///   the call only. The gate's voucher stays ECDSA. No owner of the contract, no pause, no upgrade,
///   no ETH. No reverse record is ever written, on any chain (R7).
contract P00rNameRegistry is EIP712 {
    bytes32 public constant CLAIM_TYPEHASH = keccak256(
        "Claim(bytes32 label,address owner,bytes32 p00lAddrHash,bytes32 extHash,address evmOptIn,uint32 nonce,uint64 deadline)"
    );
    bytes32 public constant UPDATE_TYPEHASH = keccak256(
        "Update(bytes32 label,bytes32 p00lAddrHash,bytes32 extHash,address evmOptIn,uint32 generation,uint32 nonce,uint64 deadline)"
    );
    bytes32 public constant RENEW_TYPEHASH = keccak256("Renew(bytes32 label,uint32 generation,uint32 nonce,uint64 deadline)");
    bytes32 public constant TRANSFER_TYPEHASH =
        keccak256("Transfer(bytes32 label,address newOwner,uint32 generation,uint32 nonce,uint64 deadline)");
    bytes32 public constant RELEASE_TYPEHASH = keccak256("Release(bytes32 label,uint32 generation,uint32 nonce,uint64 deadline)");
    bytes32 public constant VOUCHER_TYPEHASH =
        keccak256("Voucher(bytes32 label,address owner,bytes32 inviteTag,bool allowReserved,uint64 deadline)");
    bytes32 public constant SUNRISE_TYPEHASH = keccak256("Sunrise(bytes32 label,address owner,uint32 nonce,uint64 deadline)");

    uint256 public constant PERIOD = 365 days;
    uint256 public constant GRACE = 30 days;
    uint256 public constant MAX_LABEL = 63;
    uint256 public constant MAX_ENDING = 32;
    uint256 public constant MAX_ZCASH = 512;
    uint256 public constant MAX_RESOLVER = 256;
    /// @notice The longest a gate's voucher may hold, from the block that includes it (N-05).
    uint256 public constant VOUCHER_TTL = 900;

    struct Record {
        address owner;
        uint64 expires;
        uint32 nonce;
        bytes32 p00lAddrHash;
        address evmOptIn;
        uint64 updatedBlock;
        /// @dev How many claims this label has had; the owner intents name it (N-04).
        uint32 generation;
        bytes32 extHash;
    }

    /// @notice What a record points at; `zcashShielded` and `resolverRef` are emitted, hashed here.
    struct Fields {
        bytes32 p00lAddrHash;
        bytes zcashShielded;
        bytes resolverRef;
        address evmOptIn;
    }

    /// @notice An owner's signature over one intent.
    struct Auth {
        uint32 nonce;
        uint64 deadline;
        bytes sig;
    }

    /// @notice The gate's signature: this owner may claim this label with this invite tag.
    struct Voucher {
        bytes32 inviteTag;
        bool allowReserved;
        uint64 deadline;
        bytes sig;
    }

    IP00lKeyPublished public immutable keyRegistry;
    address public immutable gate;
    address public immutable curator;
    IEnsOwnerSource public immutable ensSource;
    uint64 public immutable sunriseEnd;

    mapping(bytes32 labelhash => Record) internal _records;
    mapping(bytes32 labelhash => bool) public reserved;
    mapping(bytes32 inviteTag => bool) public inviteUsed;
    mapping(bytes32 endingHash => bool) public isEndingHash;
    string[] internal _endings;

    event Claimed(bytes32 indexed labelhash, string label, address indexed owner, uint64 expires, bool sunrise);
    event RecordSet(
        bytes32 indexed labelhash,
        uint32 nonce,
        bytes32 p00lAddrHash,
        address evmOptIn,
        bytes zcashShielded,
        bytes resolverRef
    );
    event Renewed(bytes32 indexed labelhash, uint64 expires, uint32 nonce);
    event Transferred(bytes32 indexed labelhash, address indexed newOwner, uint32 nonce);
    event Released(bytes32 indexed labelhash, uint32 nonce);
    event EndingAdded(bytes32 indexed endingHash, string ending);
    event ReservedLabel(bytes32 indexed labelhash, string label);

    error BadParams();
    error BadLabel();
    error Expired();
    error StaleNonce();
    error BadSignature();
    error BadVoucher();
    error InviteUsed();
    error Taken();
    error NotActive();
    error IsReserved();
    error ReservedForEns();
    error NotSunrise();
    error NotEnsOwner();
    error KeyNotPublished();
    error NotCurator();
    error TooLong();
    error PastGrace();
    error EnsUnknown();

    constructor(
        IP00lKeyPublished keyRegistry_,
        address gate_,
        address curator_,
        IEnsOwnerSource ensSource_,
        uint64 sunriseDays,
        string[] memory endings_,
        string[] memory reservedLabels
    ) EIP712("p00rtal-p00rnames", "1") {
        if (address(keyRegistry_).code.length == 0) revert BadParams();
        if (address(ensSource_) != address(0) && address(ensSource_).code.length == 0) revert BadParams();
        if (sunriseDays > 365) revert BadParams();
        keyRegistry = keyRegistry_;
        gate = gate_;
        curator = curator_;
        ensSource = ensSource_;
        sunriseEnd = address(ensSource_) == address(0) ? 0 : uint64(block.timestamp + uint256(sunriseDays) * 1 days);
        for (uint256 i; i < endings_.length; ++i) {
            _addEnding(endings_[i]);
        }
        for (uint256 i; i < reservedLabels.length; ++i) {
            bytes32 lh = _labelhash(reservedLabels[i]);
            reserved[lh] = true;
            emit ReservedLabel(lh, reservedLabels[i]);
        }
    }

    // ------------------------------------------------------------------ claims

    /// @notice Claim `label` for `owner`, on `owner`'s `Claim` signature (and the gate's voucher if
    /// a gate is set). Refused during the sunrise if `label.eth` has an owner: use `claimSunrise`.
    function claim(string calldata label, address owner, Fields calldata f, Auth calldata a, Voucher calldata v)
        external
        returns (bytes32 lh)
    {
        lh = _labelhash(label);
        if (inSunrise() && _ensOwner(lh) != address(0)) revert ReservedForEns();
        bool allowReserved = _spendVoucher(lh, owner, v);
        if (reserved[lh] && !allowReserved) revert IsReserved();
        _claim(lh, label, owner, f, a, false);
    }

    /// @notice The opt-in sunrise: claim `label` for `owner` with the signature of the address that
    /// owns `label.eth` in `ensSource` (EIP-712 `Sunrise`, naming the claim's nonce, so it is used
    /// once), `owner`'s own `Claim`, and (if a gate is set) the gate's voucher: one name per invite
    /// holds in the sunrise too (audit N-02, DECISIONS 2026-12-08). Reserved labels stay reserved.
    function claimSunrise(
        string calldata label,
        address owner,
        Fields calldata f,
        Auth calldata a,
        Voucher calldata v,
        uint64 ensDeadline,
        bytes calldata ensSig
    ) external returns (bytes32 lh) {
        if (!inSunrise()) revert NotSunrise();
        lh = _labelhash(label);
        if (reserved[lh]) revert IsReserved();
        if (block.timestamp > ensDeadline) revert Expired();
        address ensOwner = _ensOwner(lh);
        if (ensOwner == address(0)) revert NotEnsOwner();
        bytes32 d = _hashTypedDataV4(keccak256(abi.encode(SUNRISE_TYPEHASH, lh, owner, a.nonce, ensDeadline)));
        if (!_signedBy(d, ensSig, ensOwner)) revert NotEnsOwner();
        _spendVoucher(lh, owner, v);
        _claim(lh, label, owner, f, a, true);
    }

    // ------------------------------------------------------------------ owner intents

    /// @notice Point the name at new receivers (`Update`, signed by the owner).
    function update(bytes32 lh, Fields calldata f, Auth calldata a) external {
        Record storage r = _active(lh);
        bytes32 ext = extHashOf(f.zcashShielded, f.resolverRef);
        bytes32 d = _hashTypedDataV4(
            keccak256(
                abi.encode(UPDATE_TYPEHASH, lh, f.p00lAddrHash, ext, f.evmOptIn, r.generation, a.nonce, a.deadline)
            )
        );
        _auth(r, d, a);
        _set(lh, r, f, ext);
    }

    /// @notice Another year from now (`Renew`), open until `expires + GRACE`.
    function renew(bytes32 lh, Auth calldata a) external {
        Record storage r = _records[lh];
        if (r.owner == address(0)) revert NotActive();
        if (block.timestamp > uint256(r.expires) + GRACE) revert PastGrace();
        bytes32 d = _hashTypedDataV4(keccak256(abi.encode(RENEW_TYPEHASH, lh, r.generation, a.nonce, a.deadline)));
        _auth(r, d, a);
        // forge-lint: disable-next-line(unsafe-typecast) -- timestamps fit 64 bits
        r.expires = uint64(block.timestamp + PERIOD);
        emit Renewed(lh, r.expires, a.nonce);
    }

    /// @notice Move the name to another owner key (`Transfer`). The payment records are cleared
    /// in the same call (the founder's decision of 2026-12-09): a name that changed owner pays
    /// nobody until its new owner sets theirs, so a payer can never pay the previous owner by name.
    /// @dev FOR THE NEXT DEPLOY. The registry live on 84532 (unit names-4e779805) keeps the
    /// records on a transfer; its readers treat records set before the latest `Transferred` as void
    /// (p00r-sdk `resolve`), and its executor clears them in the same intent. The clear here is an
    /// empty `RecordSet` at the transfer's nonce, so a reader comparing nonces sees records set at
    /// the latest intent, and empty.
    function transfer(bytes32 lh, address newOwner, Auth calldata a) external {
        if (newOwner == address(0)) revert BadParams();
        Record storage r = _active(lh);
        bytes32 d = _hashTypedDataV4(
            keccak256(abi.encode(TRANSFER_TYPEHASH, lh, newOwner, r.generation, a.nonce, a.deadline))
        );
        _auth(r, d, a);
        r.owner = newOwner;
        emit Transferred(lh, newOwner, a.nonce);
        _clearRecords(lh, r);
    }

    /// @notice Give the name up (`Release`): the record is cleared, the nonce and the generation
    /// kept (a reset generation would let the next claim's intents match an old one's).
    function release(bytes32 lh, Auth calldata a) external {
        Record storage r = _active(lh);
        bytes32 d = _hashTypedDataV4(keccak256(abi.encode(RELEASE_TYPEHASH, lh, r.generation, a.nonce, a.deadline)));
        _auth(r, d, a);
        (uint32 n, uint32 g) = (r.nonce, r.generation);
        delete _records[lh];
        _records[lh].nonce = n;
        _records[lh].generation = g;
        emit Released(lh, n);
    }

    /// @notice Add an ending (any language), curator only; append-only.
    function addEnding(string calldata ending) external {
        if (msg.sender != curator || curator == address(0)) revert NotCurator();
        _addEnding(ending);
    }

    // ------------------------------------------------------------------ reads

    /// @notice The record, whatever its state (`owner` 0: never claimed or released).
    function recordOf(bytes32 lh) external view returns (Record memory) {
        return _records[lh];
    }

    /// @notice The owner if the name is unexpired, else 0. What a resolver trusts.
    function ownerOf(bytes32 lh) public view returns (address) {
        Record storage r = _records[lh];
        return block.timestamp <= r.expires ? r.owner : address(0);
    }

    /// @notice Whether `label` could be claimed now by `claim` (ignoring vouchers and reserved).
    function available(bytes32 lh) public view returns (bool) {
        Record storage r = _records[lh];
        return r.owner == address(0) || block.timestamp > uint256(r.expires) + GRACE;
    }

    function inSunrise() public view returns (bool) {
        return block.timestamp < sunriseEnd;
    }

    function endings() external view returns (string[] memory) {
        return _endings;
    }

    function labelhashOf(string calldata label) external pure returns (bytes32) {
        return _labelhash(label);
    }

    function extHashOf(bytes calldata zcashShielded, bytes calldata resolverRef) public pure returns (bytes32) {
        if (zcashShielded.length == 0 && resolverRef.length == 0) return bytes32(0);
        return keccak256(abi.encode(keccak256(zcashShielded), keccak256(resolverRef)));
    }

    // forge-lint: disable-next-line(mixed-case-function)
    function DOMAIN_SEPARATOR() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    // ------------------------------------------------------------------ internals

    function _claim(bytes32 lh, string calldata label, address owner, Fields calldata f, Auth calldata a, bool sunrise)
        internal
    {
        if (owner == address(0)) revert BadParams();
        if (!available(lh)) revert Taken();
        Record storage r = _records[lh];
        bytes32 ext = extHashOf(f.zcashShielded, f.resolverRef);
        bytes32 d = _hashTypedDataV4(
            keccak256(abi.encode(CLAIM_TYPEHASH, lh, owner, f.p00lAddrHash, ext, f.evmOptIn, a.nonce, a.deadline))
        );
        if (block.timestamp > a.deadline) revert Expired();
        _checkNonce(r, a);
        if (!_signedBy(d, a.sig, owner)) revert BadSignature();
        r.owner = owner;
        r.nonce = a.nonce;
        ++r.generation;
        // forge-lint: disable-next-line(unsafe-typecast) -- timestamps fit 64 bits
        r.expires = uint64(block.timestamp + PERIOD);
        emit Claimed(lh, label, owner, r.expires, sunrise);
        _set(lh, r, f, ext);
    }

    function _set(bytes32 lh, Record storage r, Fields calldata f, bytes32 ext) internal {
        if (f.zcashShielded.length > MAX_ZCASH || f.resolverRef.length > MAX_RESOLVER) revert TooLong();
        if (f.p00lAddrHash != 0 && keyRegistry.publishedAt(f.p00lAddrHash) == 0) revert KeyNotPublished();
        r.p00lAddrHash = f.p00lAddrHash;
        r.evmOptIn = f.evmOptIn;
        r.extHash = ext;
        // forge-lint: disable-next-line(unsafe-typecast) -- block numbers fit 64 bits
        r.updatedBlock = uint64(block.number);
        emit RecordSet(lh, r.nonce, f.p00lAddrHash, f.evmOptIn, f.zcashShielded, f.resolverRef);
    }

    /// @dev The payment records emptied (no p00l address, no public 0x, no Zcash address, no
    /// resolver reference), announced as an empty `RecordSet` at the record's nonce.
    function _clearRecords(bytes32 lh, Record storage r) internal {
        r.p00lAddrHash = 0;
        r.evmOptIn = address(0);
        r.extHash = 0;
        // forge-lint: disable-next-line(unsafe-typecast) -- block numbers fit 64 bits
        r.updatedBlock = uint64(block.number);
        emit RecordSet(lh, r.nonce, 0, address(0), "", "");
    }

    function _active(bytes32 lh) internal view returns (Record storage r) {
        r = _records[lh];
        if (r.owner == address(0) || block.timestamp > r.expires) revert NotActive();
    }

    function _auth(Record storage r, bytes32 digest, Auth calldata a) internal {
        if (block.timestamp > a.deadline) revert Expired();
        _checkNonce(r, a);
        if (!_signedBy(digest, a.sig, r.owner)) revert BadSignature();
        r.nonce = a.nonce;
    }

    /// @dev N-01: exactly the next nonce, never a jump (a nonce at 2^32 - 1 would lock the label).
    function _checkNonce(Record storage r, Auth calldata a) internal view {
        if (uint256(a.nonce) != uint256(r.nonce) + 1) revert StaleNonce();
    }

    /// @dev The gate's voucher, if a gate is set: unexpired, at most `VOUCHER_TTL` ahead (N-05),
    /// signed by the gate, its invite tag unused; the tag is marked used. Returns `allowReserved`.
    function _spendVoucher(bytes32 lh, address owner, Voucher calldata v) internal returns (bool) {
        if (gate == address(0)) return false;
        if (block.timestamp > v.deadline) revert Expired();
        if (v.deadline > block.timestamp + VOUCHER_TTL) revert BadVoucher();
        if (inviteUsed[v.inviteTag]) revert InviteUsed();
        bytes32 vd =
            _hashTypedDataV4(keccak256(abi.encode(VOUCHER_TYPEHASH, lh, owner, v.inviteTag, v.allowReserved, v.deadline)));
        if (!_ecdsaBy(vd, v.sig, gate)) revert BadVoucher();
        inviteUsed[v.inviteTag] = true;
        return v.allowReserved;
    }

    /// @dev N-03: the ENS source, read fail-closed. A revert, an answer that is not one 32-byte
    /// word, or a word wider than an address refuses with `EnsUnknown`; never "nobody owns it".
    function _ensOwner(bytes32 lh) internal view returns (address) {
        (bool ok, bytes memory ret) = address(ensSource).staticcall(abi.encodeCall(IEnsOwnerSource.ownerOfLabel, (lh)));
        if (!ok || ret.length != 32) revert EnsUnknown();
        uint256 w = abi.decode(ret, (uint256));
        if (w >> 160 != 0) revert EnsUnknown();
        return address(uint160(w));
    }

    /// @dev ECDSA for an EOA; ERC-1271 for a contract (R2). A contract's answer may change with its
    /// signers: it is read now, once.
    function _signedBy(bytes32 digest, bytes calldata sig, address who) internal view returns (bool) {
        if (who == address(0)) return false;
        if (_ecdsaBy(digest, sig, who)) return true;
        return who.code.length != 0 && SignatureChecker.isValidERC1271SignatureNow(who, digest, sig);
    }

    function _ecdsaBy(bytes32 digest, bytes calldata sig, address who) internal pure returns (bool) {
        (address s, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, sig);
        return err == ECDSA.RecoverError.NoError && s == who && who != address(0);
    }

    function _addEnding(string memory ending) internal {
        bytes memory b = bytes(ending);
        if (b.length > MAX_ENDING) revert BadLabel();
        bytes32 h = _labelhashMem(b);
        if (isEndingHash[h]) revert BadParams();
        isEndingHash[h] = true;
        _endings.push(ending);
        emit EndingAdded(h, ending);
    }

    function _labelhash(string memory label) internal pure returns (bytes32) {
        return _labelhashMem(bytes(label));
    }

    /// The cheap filter: refuses what ENSIP-15 normalization surely never outputs.
    function _labelhashMem(bytes memory b) internal pure returns (bytes32) {
        uint256 n = b.length;
        if (n == 0 || n > MAX_LABEL) revert BadLabel();
        for (uint256 i; i < n; ++i) {
            uint8 c = uint8(b[i]);
            // controls and space, '.', ASCII upper case, DEL
            if (c <= 0x20 || c == 0x2e || (c >= 0x41 && c <= 0x5a) || c == 0x7f) revert BadLabel();
        }
        if (n >= 4 && b[2] == "-" && b[3] == "-") revert BadLabel();
        return keccak256(b);
    }
}
