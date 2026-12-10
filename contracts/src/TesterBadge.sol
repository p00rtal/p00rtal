// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ShortString, ShortStrings} from "@openzeppelin/contracts/utils/ShortStrings.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";

/// @title TesterBadge: a non-transferable "p00rtal tester" token for the people who tried a stage.
/// @notice One ERC-721 token per tester, minted free, that can't be sold, moved or approved
/// (ERC-5192: `locked` is always true, and every transfer and approval reverts). It has no value
/// and promises nothing: it only says that a key took part in a stage (`stage`, e.g. "private
/// testnet"), and optionally carries the keccak256 of feedback the tester left (the text stays
/// with the house, off chain).
///
/// - **Signed by the trip key.** A badge is authorised by an EIP-712 `Badge` signature of the key
///   that signed the tester's trip (the tab key or their wallet): `{recipient, feedbackHash,
///   referrer, deadline, nonce}`. Anyone may submit it (the house executor does, so the tester needs no
///   ETH). The recipient may be the signer, but a new address of the tester's own is better: the
///   badge then links the two addresses only through this one record.
/// - **One per signer and one per recipient.** A signer's signatures mint at most one badge between
///   them, whatever their nonces; `nonce` only tells a signer's signatures apart. A recipient holds
///   at most one badge.
/// - **Who invited whom, one level** (the founder's addition of 2026-12-07): `referrer` names an
///   existing badge (0: none), never one of the signer's or the recipient's own. The contract only
///   counts direct referrals (`referralCount`) and records the referrer in `Minted`, in `badge` and
///   in the JSON, for the project's tracking: no levels, no recursion, no payout, nothing moves.
/// - **House keys excluded** (as `TesterRegistry`): a published key can neither sign nor receive.
/// - **Closed at `closeAt`.** No badge is minted from then on; minted badges stay.
/// - **EOA keys only** (`ecrecover`, low-s, no ERC-1271).
/// - Anti-spam beyond this (the signer must have used the bridge, rate limits) is the executor's.
/// - `tokenURI` is an on-chain `data:` JSON document: no image, no IPFS, no off-chain metadata.
/// - No owner, no admin, no upgrade, no ETH.
contract TesterBadge is EIP712 {
    using ShortStrings for ShortString;

    bytes32 public constant BADGE_TYPEHASH =
        keccak256("Badge(address recipient,bytes32 feedbackHash,uint256 referrer,uint64 deadline,uint64 nonce)");

    /// ERC-165 interface ids: ERC-165, ERC-721, ERC-721 metadata, ERC-5192.
    bytes4 private constant _IERC165 = 0x01ffc9a7;
    bytes4 private constant _IERC721 = 0x80ac58cd;
    bytes4 private constant _IERC721_METADATA = 0x5b5e139f;
    bytes4 private constant _IERC5192 = 0xb45a3c0e;

    /// @notice No badge is minted at or after this time (unix seconds).
    uint64 public immutable closeAt;
    /// @notice How many house keys are excluded (the list is fixed at deployment).
    uint256 public immutable excludedCount;
    ShortString private immutable _stage;

    struct Badge {
        address owner;
        uint64 mintedAt; // block timestamp
        address signer;
        uint64 mintedBlock;
        uint32 referrer; // the badge that invited this one (0: none)
        bytes32 feedbackHash;
    }

    mapping(uint256 tokenId => Badge) internal _badges;
    /// @notice The badge `recipient` holds (0: none).
    mapping(address recipient => uint256) public badgeOf;
    /// @notice The badge a signer's signature minted (0: none).
    mapping(address signer => uint256) public badgeBySigner;
    /// @notice Published house keys: they can't sign or receive a badge.
    mapping(address key => bool) public isExcluded;
    /// @notice How many badges named `tokenId` as their referrer (direct referrals only).
    mapping(uint256 tokenId => uint256) public referralCount;
    /// @notice Badges minted so far; token ids are 1 to `totalSupply`.
    uint256 public totalSupply;

    event Minted(
        uint256 indexed tokenId,
        address indexed recipient,
        address indexed signer,
        bytes32 feedbackHash,
        uint256 referrer
    );
    /// ERC-721.
    event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
    /// ERC-5192: emitted once at mint; there is never an `Unlocked`.
    event Locked(uint256 tokenId);
    event ExcludedKey(address indexed key);

    error BadParams();
    error Closed();
    error Expired();
    error BadSignature();
    error Excluded();
    error SignerHasBadge();
    error RecipientHasBadge();
    error NoSuchBadge();
    /// The referrer is no minted badge, or is the signer's or the recipient's own.
    error BadReferrer();
    /// Every transfer and approval: the badge can't be moved.
    error NonTransferable();

    /// @param stage_ the stage's name as the badge shows it ("private testnet"): 1 to 31 bytes of
    /// printable ASCII without `"` or `\`, so the JSON needs no escaping.
    constructor(string memory stage_, uint64 closeAt_, address[] memory excluded_) EIP712("p00rtal-tester-badge", "1") {
        if (closeAt_ <= block.timestamp) revert BadParams();
        bytes memory s = bytes(stage_);
        if (s.length == 0 || s.length > 31) revert BadParams();
        for (uint256 i; i < s.length; ++i) {
            bytes1 c = s[i];
            if (c < 0x20 || c > 0x7e || c == '"' || c == "\\") revert BadParams();
        }
        _stage = ShortStrings.toShortString(stage_);
        closeAt = closeAt_;
        for (uint256 i; i < excluded_.length; ++i) {
            if (excluded_[i] == address(0)) revert BadParams();
            isExcluded[excluded_[i]] = true;
            emit ExcludedKey(excluded_[i]);
        }
        excludedCount = excluded_.length;
    }

    // ------------------------------------------------------------------ minting

    /// @notice Mint the badge `sig` authorises (EIP-712 `Badge`, signed by the trip key) to
    /// `recipient`. Callable by anyone until `closeAt`.
    function mint(
        address recipient,
        bytes32 feedbackHash,
        uint256 referrer,
        uint64 deadline,
        uint64 nonce,
        bytes calldata sig
    ) external returns (uint256 tokenId) {
        if (block.timestamp >= closeAt) revert Closed();
        if (block.timestamp > deadline) revert Expired();
        if (recipient == address(0)) revert BadParams();
        (address signer, ECDSA.RecoverError err,) =
            ECDSA.tryRecover(badgeDigest(recipient, feedbackHash, referrer, deadline, nonce), sig);
        if (err != ECDSA.RecoverError.NoError) revert BadSignature();
        if (isExcluded[signer] || isExcluded[recipient]) revert Excluded();
        if (badgeBySigner[signer] != 0) revert SignerHasBadge();
        if (badgeOf[recipient] != 0) revert RecipientHasBadge();
        if (referrer != 0) {
            // Ids are 1 to totalSupply (< 2^32 in practice; refused beyond, never truncated).
            if (referrer > totalSupply || referrer > type(uint32).max) revert BadReferrer();
            Badge storage r = _badges[referrer];
            // Unreachable while one badge per signer and per recipient holds; kept as the rule.
            if (r.signer == signer || r.owner == recipient) revert BadReferrer();
            ++referralCount[referrer];
        }
        tokenId = ++totalSupply;
        _badges[tokenId] = Badge({
            owner: recipient,
            // forge-lint: disable-next-line(unsafe-typecast) -- block time and number fit 64 bits
            mintedAt: uint64(block.timestamp),
            signer: signer,
            // forge-lint: disable-next-line(unsafe-typecast)
            mintedBlock: uint64(block.number),
            // forge-lint: disable-next-line(unsafe-typecast) -- bounded to uint32 above
            referrer: uint32(referrer),
            feedbackHash: feedbackHash
        });
        badgeOf[recipient] = tokenId;
        badgeBySigner[signer] = tokenId;
        emit Transfer(address(0), recipient, tokenId);
        emit Locked(tokenId);
        emit Minted(tokenId, recipient, signer, feedbackHash, referrer);
    }

    /// @notice The EIP-712 digest the trip key signs (bound to this chain id and this contract).
    function badgeDigest(address recipient, bytes32 feedbackHash, uint256 referrer, uint64 deadline, uint64 nonce)
        public
        view
        returns (bytes32)
    {
        return
            _hashTypedDataV4(keccak256(abi.encode(BADGE_TYPEHASH, recipient, feedbackHash, referrer, deadline, nonce)));
    }

    // forge-lint: disable-next-line(mixed-case-function) -- the conventional EIP-712 getter name
    function DOMAIN_SEPARATOR() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    function closed() external view returns (bool) {
        return block.timestamp >= closeAt;
    }

    /// @notice The stage the badges are for ("private testnet").
    function stage() external view returns (string memory) {
        return _stage.toString();
    }

    /// @notice A badge's record: who holds it, whose signature minted it, when, the badge that
    /// invited it, and the feedback hash.
    function badge(uint256 tokenId) external view returns (Badge memory) {
        return _existing(tokenId);
    }

    // ------------------------------------------------------------------ ERC-721 (read side)

    function name() external pure returns (string memory) {
        return "p00rtal tester badge";
    }

    function symbol() external pure returns (string memory) {
        return "P00RTALTESTER";
    }

    function balanceOf(address owner) external view returns (uint256) {
        if (owner == address(0)) revert BadParams();
        return badgeOf[owner] == 0 ? 0 : 1;
    }

    function ownerOf(uint256 tokenId) external view returns (address) {
        return _existing(tokenId).owner;
    }

    function getApproved(uint256 tokenId) external view returns (address) {
        _existing(tokenId);
        return address(0);
    }

    function isApprovedForAll(address, address) external pure returns (bool) {
        return false;
    }

    /// @notice ERC-5192: every badge is locked for good.
    function locked(uint256 tokenId) external view returns (bool) {
        _existing(tokenId);
        return true;
    }

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == _IERC165 || id == _IERC721 || id == _IERC721_METADATA || id == _IERC5192;
    }

    /// @notice `data:application/json;base64,` of `{"name","description","attributes"}`: the
    /// stage, the mint date and block, the inviting badge and the feedback hash if any. No image.
    function tokenURI(uint256 tokenId) external view returns (string memory) {
        Badge memory b = _existing(tokenId);
        string memory st = _stage.toString();
        bytes memory attrs = abi.encodePacked(
            '[{"trait_type":"stage","value":"',
            st,
            '"},{"trait_type":"minted","value":"',
            _date(b.mintedAt),
            '"},{"trait_type":"block","display_type":"number","value":',
            Strings.toString(b.mintedBlock),
            "}"
        );
        if (b.referrer != 0) {
            attrs =
                abi.encodePacked(attrs, ',{"trait_type":"invited by","value":"#', Strings.toString(b.referrer), '"}');
        }
        if (b.feedbackHash != bytes32(0)) {
            attrs = abi.encodePacked(
                attrs,
                ',{"trait_type":"feedback hash","value":"',
                Strings.toHexString(uint256(b.feedbackHash), 32),
                '"}'
            );
        }
        bytes memory json = abi.encodePacked(
            '{"name":"p00rtal tester #',
            Strings.toString(tokenId),
            '","description":"A p00rtal tester badge (',
            st,
            "). It can't be sold or moved and has no value. Nothing is promised.\",\"attributes\":",
            attrs,
            "]}"
        );
        return string.concat("data:application/json;base64,", Base64.encode(json));
    }

    // ------------------------------------------------------------------ ERC-721 (write side): refused

    function transferFrom(address, address, uint256) external pure {
        revert NonTransferable();
    }

    function safeTransferFrom(address, address, uint256) external pure {
        revert NonTransferable();
    }

    function safeTransferFrom(address, address, uint256, bytes calldata) external pure {
        revert NonTransferable();
    }

    function approve(address, uint256) external pure {
        revert NonTransferable();
    }

    function setApprovalForAll(address, bool) external pure {
        revert NonTransferable();
    }

    // ------------------------------------------------------------------ internals

    function _existing(uint256 tokenId) internal view returns (Badge memory b) {
        b = _badges[tokenId];
        if (b.owner == address(0)) revert NoSuchBadge();
    }

    /// `YYYY-MM-DD` (UTC) of a unix time (H. Hinnant's days-to-civil).
    function _date(uint256 t) internal pure returns (string memory) {
        uint256 z = t / 86400 + 719468;
        uint256 era = z / 146097;
        uint256 doe = z - era * 146097;
        uint256 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        uint256 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        uint256 mp = (5 * doy + 2) / 153;
        uint256 d = doy - (153 * mp + 2) / 5 + 1;
        uint256 m = mp < 10 ? mp + 3 : mp - 9;
        uint256 y = yoe + era * 400 + (m <= 2 ? 1 : 0);
        return string.concat(Strings.toString(y), "-", _two(m), "-", _two(d));
    }

    function _two(uint256 n) internal pure returns (string memory) {
        return n < 10 ? string.concat("0", Strings.toString(n)) : Strings.toString(n);
    }
}
