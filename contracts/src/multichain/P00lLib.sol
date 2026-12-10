// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {R3Lib} from "../registry/R3Lib.sol";

/// @notice The root message of a route (DESIGN-multichain-p00ls-v0.1 §3.2, "the carried root"): the
/// source outbox's route tree after `leafCount` exits, with its cumulative burns. Roots are
/// cumulative: a later message covers every earlier leaf, so a lost one is covered by the next.
/// - `dstAssetIds[i]`: the destination p00l's id of the source p00l's i-th asset, derived on chain
///   by the source outbox from the destination token (§2.3; audit R1-03), 0 for a slot the source
///   does not list.
/// - `burnedOut[i]`: Σ exit values `v` of asset i into this route (what backs the route notes).
/// - `feesOut[i]`: Σ carry fees of asset i into this route (burned on the source too, minted to the
///   carriers on the destination, §3.10).
/// - `pusher`: who called the outbox's `push` (paid all the carry fees on path (i), 10 % on path (ii)).
/// - `forwarder`: 0 from the outbox; set by the Sepolia hub to whoever forwards an L2 → L1 message
///   (paid 90 % on path (ii)).
struct RootMsg {
    uint256 srcChainId;
    address srcOutbox;
    uint256 destChainId;
    address destPool;
    uint256 root;
    uint64 leafCount;
    uint32[4] dstAssetIds;
    uint128[4] burnedOut;
    uint128[4] feesOut;
    address pusher;
    address forwarder;
}

/// @notice The destination side of a route (`P00lInbox`).
interface IP00lInbox {
    function receiveRoot(RootMsg calldata m) external;
}

/// @notice The Sepolia hub's L2 → L1 receiver (`P00lHubL1`).
interface IP00lHub {
    function receiveFromL2(RootMsg calldata m) external;
}

/// @notice What an outbox on an L2 takes from the hub: the L1 switch's state, pushed over path (i).
interface IP00lOutboxPause {
    function receivePause(bool paused, uint64 seq) external;
}

/// @notice What the outbox and the inbox need from the p00l (`PrivatePoolV2X`).
interface IP00lPool {
    function hasher() external view returns (address);
    function outbox() external view returns (address);
    function inbox() external view returns (address);
    function assetIds() external view returns (uint32[4] memory);
    function assetToken(uint256 assetId) external view returns (address);
    function recordForeignRoot(uint8 route, uint256 root, uint64 leafCount) external;
    function creditInbound(uint256 assetId, uint256 amount) external;
}

/// @notice The multichain test asset (`MultichainTestAsset`).
interface IMultichainAsset {
    function mint(address to, uint256 amount) external;
    function burn(uint256 amount) external;
    function minter() external view returns (address);
}

/// @notice OP Stack L2 → L1: `L2ToL1MessagePasser` (0x4200…0016 on every OP Stack chain).
interface IL2ToL1MessagePasser {
    function initiateWithdrawal(address target, uint256 gasLimit, bytes calldata data) external payable;
}

/// @notice OP Stack L1 side: during `finalizeWithdrawalTransaction` the portal is the caller and
/// `l2Sender()` names the L2 account that initiated the withdrawal.
interface IOptimismPortalL2Sender {
    function l2Sender() external view returns (address);
}

/// @notice Arbitrum L2 → L1: `ArbSys` at 0x64.
interface IArbSys {
    function sendTxToL1(address destination, bytes calldata data) external payable returns (uint256);
}

/// @notice Arbitrum L1 side: `Outbox.executeTransaction` calls through the bridge; the bridge's
/// `activeOutbox()` answers `l2ToL1Sender()` during the call.
interface IArbBridge {
    function activeOutbox() external view returns (address);
}

interface IArbOutbox {
    function l2ToL1Sender() external view returns (address);
}

/// @notice The delayed inbox's bridge getter (used to pin the bridge from the pinned inbox).
interface IArbInboxBridge {
    function bridge() external view returns (address);
}

/// @title P00lLib: shared constants of the multichain p00ls (DESIGN-multichain-p00ls-v0.1)
/// @notice Chain table (the R3 table: Sepolia hub, Base Sepolia, Arbitrum Sepolia; the local-fast
/// ids for tests), the hashed asset id of §2.3, the route tag of §3.2, and the L2 → L1 messengers.
/// Hash-based only (Keccak-256); no signature, no elliptic curve. Not audited; local testing only.
library P00lLib {
    /// @dev BabyBear: 2^31 - 2^27 + 1.
    uint256 internal constant P = 2013265921;

    /// L2 → L1 kinds of an outbox on an L2 (the L1 outbox uses `L1ToL2`'s kinds).
    uint8 internal constant L2_MOCK = 10;
    uint8 internal constant L2_OP = 11;
    uint8 internal constant L2_ARB = 12;

    /// OP Stack's `L2ToL1MessagePasser` predeploy and Arbitrum's `ArbSys` precompile.
    address internal constant OP_L2_TO_L1 = 0x4200000000000000000000000000000000000016;
    address internal constant ARB_SYS = address(0x64);

    /// Pusher's share of a forwarded root's carry fees (path (ii)), basis points (§3.10: 10 % / 90 %).
    uint256 internal constant PUSHER_SHARE_BPS = 1_000;

    /// The test hub: Sepolia, or the local-fast L1.
    function isHub(uint256 id) internal pure returns (bool) {
        return id == R3Lib.SEPOLIA || id == R3Lib.LOCAL_L1;
    }

    /// The test spokes: Base Sepolia, Arbitrum Sepolia, or the local-fast L2s.
    function isSpoke(uint256 id) internal pure returns (bool) {
        return id == R3Lib.BASE_SEPOLIA || id == R3Lib.ARBITRUM_SEPOLIA || id == R3Lib.LOCAL_L2_A
            || id == R3Lib.LOCAL_L2_B;
    }

    /// The three test chains of one profile (public testnet, or local-fast). Mainnet ids never.
    function isTestChain(uint256 id) internal pure returns (bool) {
        return isHub(id) || isSpoke(id);
    }

    /// Whether `a` and `b` are two different chains of the same profile.
    function samePair(uint256 a, uint256 b) internal pure returns (bool) {
        if (a == b) return false;
        bool la = R3Lib.isLocal(a);
        return isTestChain(a) && isTestChain(b) && la == R3Lib.isLocal(b);
    }

    /// The hub of `id`'s profile.
    function hubOf(uint256 id) internal pure returns (uint256) {
        return R3Lib.isLocal(id) ? R3Lib.LOCAL_L1 : R3Lib.SEPOLIA;
    }

    /// §2.3: `1 + keccak(tag, chain, p00l, token) mod (p − 2)`, a field element in [1, p − 2].
    function assetId(uint256 chainId, address pool, address token) internal pure returns (uint32) {
        return uint32(1 + (uint256(keccak256(abi.encode("p00rtal-p00l-asset-v1", chainId, pool, token))) % (P - 2)));
    }

    /// §3.2: lane 1 of a route note's rho, nonzero, so `rho_x = [leafIndex, routeTag, 0, …]` never
    /// equals a deposit's `[leafIndex, 0, …]`.
    function routeTag(uint256 srcChainId, address srcOutbox, uint256 destChainId, address destPool)
        internal
        pure
        returns (uint256)
    {
        return 1 + (uint256(keccak256(abi.encode("p00rtal-route-v1", srcChainId, srcOutbox, destChainId, destPool))) % (P - 1));
    }

    /// keccak of a root message with its `forwarder` cleared (what the hub records on arrival).
    function msgHash(RootMsg memory m) internal pure returns (bytes32) {
        address f = m.forwarder;
        m.forwarder = address(0);
        bytes32 h = keccak256(abi.encode(m));
        m.forwarder = f;
        return h;
    }
}
