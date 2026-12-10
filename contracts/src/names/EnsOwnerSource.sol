// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title IEnsOwnerSource: who owns `label.eth`, for the p00rnames sunrise.
/// @notice `P00rNameRegistry` asks one question during its opt-in sunrise window: which address
/// controls `label.eth` (`labelhash = keccak256(label)`, ENS's labelhash). 0 means nobody, and the
/// label is then not reserved; a source that cannot tell reverts, and the registry then refuses the
/// claim (`EnsUnknown`, audit N-03). The registry never maps an ENS name to a p00rname
/// by itself: the owner claims it with a signature (docs/DESIGN-p00rnames-v0.2.md §4).
interface IEnsOwnerSource {
    function ownerOfLabel(bytes32 labelhash) external view returns (address);
}

/// @title EnsOwnerStandIn: a fixed list standing in for ENS where ENS does not live.
/// @notice LOCAL TESTING AND PRIVATE TESTNET ONLY. ENS ownership can be read on chain only where
/// the ENS registry is (Ethereum and Sepolia); on Base Sepolia (84532) the registry runs its
/// sunrise against this stand-in: a list of (labelhash, owner) pairs fixed at deployment, no admin,
/// nothing to change later. It proves the flow, not anyone's ENS ownership.
contract EnsOwnerStandIn is IEnsOwnerSource {
    mapping(bytes32 labelhash => address) internal _owner;

    error BadParams();

    constructor(bytes32[] memory labelhashes, address[] memory owners) {
        if (labelhashes.length != owners.length) revert BadParams();
        for (uint256 i; i < owners.length; ++i) {
            _owner[labelhashes[i]] = owners[i];
        }
    }

    function ownerOfLabel(bytes32 labelhash) external view returns (address) {
        return _owner[labelhash];
    }
}

/// @notice The reads `EnsV2OwnerSource` makes of ENSv2's ETH Registry (a Permissioned Registry,
/// ERC-1155 "singleton"). Functions take "any id"; p00rnames always passes `uint256(labelhash)` and
/// never stores a token id (they change with roles). TO VERIFY against the deployed contract before use
/// (docs/RESEARCH-names-ens-wei-v0.1.md §4 and §10): the exact signature of `getStatus`, and whether a
/// name in its 28-day grace period reads as `REGISTERED` (the source asks `ownerOf` as well, which ENS
/// documents as 0 for an expired id).
interface IEnsV2Registry {
    /// AVAILABLE (0), RESERVED (1), REGISTERED (2); an expired name is AVAILABLE.
    function getStatus(uint256 anyId) external view returns (uint8);
    /// 0 for an expired or stale id.
    function ownerOf(uint256 anyId) external view returns (address);
}

/// @notice ERC-721 `ownerOf`, as the v1 Base Registrar (reverts from expiry), the v1 Name Wrapper
/// (ERC-1155 `ownerOf`, 0 after expiry and grace) and `.wei`'s `NameNFT` answer it.
interface IOwnerOf {
    function ownerOf(uint256 id) external view returns (address);
}

/// @notice `.wei`'s expiry reads (`NameNFT`, mainnet only; RESEARCH-names-ens-wei §2).
interface IWeiExpiry {
    function isExpired(uint256 id) external view returns (bool);
    function inGracePeriod(uint256 id) external view returns (bool);
}

/// @title EnsV2OwnerSource: who owns `label.eth`, ENSv2 first, then the v1 registrant.
/// @notice For the public-testnet stage (Sepolia, where ENS is; docs/RESEARCH-names-ens-wei-v0.1.md
/// R1, R4). The v1 registry alone is "no longer in use" on Sepolia and answers the controller, not the
/// registrant, so it is not read:
/// 1. ENSv2's ETH Registry by labelhash: `REGISTERED` → its `ownerOf` (0 once expired); `AVAILABLE`
///    → 0 (an expired name is AVAILABLE).
/// 2. `RESERVED` (a v1 name pre-migrated, not yet opted in) → the v1 Base Registrar's
///    `ownerOf(uint256(labelhash))`, the registrant; it reverts from the moment the name expires, grace
///    included, which reads as 0. If the registrant is the Name Wrapper, the wrapper's
///    `ownerOf(uint256(node))`.
/// So a name in its grace period counts as **not owned** (R4): a lapsed holder cannot claim, and the
/// label is not held back for one. Ownership is read at claim time only.
/// **Fail closed** (audit N-03, 2026-12-08): every read is a low-level `staticcall` whose answer must
/// be one 32-byte word in range. A `getStatus` that reverts or answers anything but 0, 1 or 2, an
/// ETH Registry `ownerOf` or Name Wrapper `ownerOf` that reverts or is malformed, a `RESERVED` name
/// with no Base Registrar configured: the source reverts `EnsUnknown`, and the registry refuses the
/// claim (`EnsUnknown`) instead of reading "nobody owns it". The one revert read as 0 is the v1 Base
/// Registrar's `ownerOf`, which reverts by design from the moment a name expires (R4).
/// Addresses are constructor arguments, none written here. ENS's deployments page for Sepolia lists
/// (copied in the research doc §1.5, **not verified on chain**; `cast code` and one `getStatus` /
/// `ownerOf` call against a name we register ourselves before any deploy):
/// ETHRegistry `0xd4ebcbbdf463c9c45784603db0ddd499bc44a8b4`, Base Registrar
/// `0x57f1887a8bf19b14fc0df6fd9b2acc9af147ea85`, Name Wrapper `0x0635513f179D50A207757E05759CbD106d7dFcE8`.
contract EnsV2OwnerSource is IEnsOwnerSource {
    bytes32 public constant ETH_NODE = 0x93cdeb708b7545dc668eb9280176169d1c33cfd8ed6f04690a0bcc88a93fc4ae;
    uint8 internal constant RESERVED = 1;
    uint8 internal constant REGISTERED = 2;

    IEnsV2Registry public immutable ethRegistry;
    IOwnerOf public immutable baseRegistrar;
    address public immutable wrapper;

    error BadParams();
    error EnsUnknown();

    constructor(IEnsV2Registry ethRegistry_, IOwnerOf baseRegistrar_, address wrapper_) {
        if (address(ethRegistry_).code.length == 0) revert BadParams();
        if (address(baseRegistrar_) != address(0) && address(baseRegistrar_).code.length == 0) revert BadParams();
        if (wrapper_ != address(0) && wrapper_.code.length == 0) revert BadParams();
        ethRegistry = ethRegistry_;
        baseRegistrar = baseRegistrar_;
        wrapper = wrapper_;
    }

    function ownerOfLabel(bytes32 labelhash) external view returns (address) {
        uint256 id = uint256(labelhash);
        (bool ok, uint256 status) = _word(address(ethRegistry), abi.encodeCall(IEnsV2Registry.getStatus, (id)));
        if (!ok || status > REGISTERED) revert EnsUnknown();
        if (status == REGISTERED) return _ownerStrict(address(ethRegistry), id);
        if (status != RESERVED) return address(0);
        if (address(baseRegistrar) == address(0)) revert EnsUnknown();
        // The v1 Base Registrar reverts from expiry (grace included): that revert means "not owned".
        (bool live, uint256 w) = _word(address(baseRegistrar), abi.encodeCall(IOwnerOf.ownerOf, (id)));
        if (!live) return address(0);
        if (w >> 160 != 0) revert EnsUnknown();
        address o = address(uint160(w));
        if (o != address(0) && o == wrapper) {
            o = _ownerStrict(wrapper, uint256(keccak256(abi.encodePacked(ETH_NODE, labelhash))));
        }
        return o;
    }

    /// @dev `ownerOf(id)`; a revert or a malformed answer is `EnsUnknown`.
    function _ownerStrict(address c, uint256 id) internal view returns (address) {
        (bool ok, uint256 w) = _word(c, abi.encodeCall(IOwnerOf.ownerOf, (id)));
        if (!ok || w >> 160 != 0) revert EnsUnknown();
        return address(uint160(w));
    }

    /// @dev One `staticcall`: `ok` only if it succeeded and answered exactly one 32-byte word. A
    /// malformed answer is a clean false here, never a decoding revert.
    function _word(address c, bytes memory data) internal view returns (bool ok, uint256 w) {
        bytes memory ret;
        (ok, ret) = c.staticcall(data);
        if (!ok || ret.length != 32) return (false, 0);
        w = abi.decode(ret, (uint256));
    }
}

/// @title WeiOwnerSource: who owns `label.wei` (WNS `NameNFT`). MAINNET ONLY, a later stage.
/// @notice `NameNFT.ownerOf` keeps the last owner of an expired name until it is registered again, so
/// the owner is 0 when `isExpired(id)` or `inGracePeriod(id)` (R4, R5;
/// docs/RESEARCH-names-ens-wei-v0.1.md §2). `id = uint256(keccak256(WEI_NODE ‖ labelhash))`, EIP-137's
/// namehash of `label.wei`. The `NameNFT` address is a constructor argument (the research doc's copy
/// of the project's page, `0x0000000000696760E15f265e828DB644A0c242EB`, checked with `cast` in an
/// earlier research record; re-check before use).
contract WeiOwnerSource is IEnsOwnerSource {
    bytes32 public constant WEI_NODE = 0xa82820059d5df798546bcc2985157a77c3eef25eba9ba01899927333efacbd6f;
    address public immutable nameNft;

    error BadParams();

    constructor(address nameNft_) {
        if (nameNft_.code.length == 0) revert BadParams();
        nameNft = nameNft_;
    }

    function ownerOfLabel(bytes32 labelhash) external view returns (address o) {
        uint256 id = uint256(keccak256(abi.encodePacked(WEI_NODE, labelhash)));
        try IWeiExpiry(nameNft).isExpired(id) returns (bool e) {
            if (e) return address(0);
        } catch {
            return address(0);
        }
        try IWeiExpiry(nameNft).inGracePeriod(id) returns (bool g) {
            if (g) return address(0);
        } catch {
            return address(0);
        }
        try IOwnerOf(nameNft).ownerOf(id) returns (address a) {
            o = a;
        } catch {
            o = address(0);
        }
    }
}
