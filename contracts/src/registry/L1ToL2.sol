// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {R3Lib} from "./R3Lib.sol";
import {R3MockMessenger} from "./R3MockMessenger.sol";
import {IOptimismPortal, IArbInbox, IR3MockMessenger} from "./interfaces/IR3.sol";

/// @title L1ToL2: the one L1 → L2 message adapter of the registry, the relay and A+
/// @notice DECISIONS 2026-12-06 D1: both L2s learn Ethereum's state by a push through each
/// rollup's own L1 → L2 messenger. This library is the only code that calls a messenger, shared by
/// `ZZecRegistryL1` and `CheckpointRelay`, so the send paths and their value rules are audited once
/// (SPEC-registry-r3-v0.1 §2.2 item 3). On the L2 the receiver checks `R3Lib.aliasOf(l1Sender)`.
/// - **OP_PORTAL** (Base): `depositTransaction(to, 0, gasLimit, false, data)`, no ETH. The portal
///   aliases a contract sender on the L2.
/// - **ARB_INBOX** (Arbitrum): `createRetryableTicket` with exactly
///   `maxSubmissionCost + gasLimit × maxFeePerGas` of ETH, refunds to `refund`. The inbox aliases a
///   contract sender on the L2, and a refund address that has code on L1 (re-read 2026-12-06 from
///   Arbitrum's "L1 to L2 messaging" docs, EIP-7702-delegated EOAs aliased too); a ticket whose
///   auto-redeem fails or is not attempted (a `maxFeePerGas` under the L2 base fee) stays
///   redeemable by anyone for one week (`ArbRetryableTx.getLifetime()` 604,800 s on 421614).
/// - **MOCK** (local-fast only): `R3MockMessenger.send`, which emits; a harness delivers it on the
///   destination as the aliased sender.
/// The caller never holds ETH: the value is checked to the wei and forwarded in the same call.
/// Not audited; local testing and the R3 pilot on the public test chains only.
library L1ToL2 {
    uint8 internal constant MOCK = 0;
    uint8 internal constant OP_PORTAL = 1;
    uint8 internal constant ARB_INBOX = 2;

    error BadValue();
    error BadParams();

    /// Whether `kind` may serve `destChainId` from this chain: MOCK on the local-fast L1 only,
    /// OP_PORTAL to Base and Base Sepolia only, ARB_INBOX to Arbitrum and Arbitrum Sepolia only.
    function checkKind(uint8 kind, uint256 destChainId) internal view {
        if (kind == MOCK) {
            if (block.chainid != R3Lib.LOCAL_L1) revert BadParams();
        } else if (kind == OP_PORTAL) {
            if (!R3Lib.isOpStack(destChainId)) revert BadParams();
        } else if (kind == ARB_INBOX) {
            if (!R3Lib.isArbitrum(destChainId)) revert BadParams();
        } else {
            revert BadParams();
        }
    }

    /// The public messengers, pinned for the public testnet only (spec §6.2 step 9; the R3 pilot,
    /// infra/r3-pilot/messengers-sepolia.json): each address is the one the rollup's own docs list
    /// AND was read on chain (code present, EIP-1967 implementation and admin slots, `version()` or a
    /// known getter) on 2026-12-06. The code hash is the PROXY's runtime code, which is what
    /// `messenger.codehash` returns; a proxy's code is generic (Arbitrum's inbox and bridge proxies
    /// share one hash), so the address is pinned with it. The implementation behind each proxy is the
    /// rollup's to upgrade: the route then trusts the rollup's upgrade keys, as the canonical bridged
    /// token does (spec §4.1, "a rollup changes its portal").
    /// - Base Sepolia's `OptimismPortal` proxy on Sepolia (docs.base.org, "Base contracts",
    ///   Ethereum Testnet (Sepolia) table; `version()` "6.0.0", `systemConfig().l2ChainId()` 84532).
    address internal constant BASE_SEPOLIA_PORTAL = 0x49f53e41452C74589E85cA1677426Ba426459e85;
    bytes32 internal constant BASE_SEPOLIA_PORTAL_CODEHASH =
        0xfa8c9db6c6cab7108dea276f4cd09d575674eb0852c0fa3187e59e98ef977998;
    /// - Arbitrum Sepolia's delayed `Inbox` proxy on Sepolia (docs.arbitrum.io, "Contract addresses",
    ///   Cross-chain messaging, Arbitrum Sepolia; `bridge()` 0x38f9…33a9, whose `rollup()` is the
    ///   docs' 0x042B…0Cf4 and `allowedDelayedInboxes(inbox)` true).
    address internal constant ARB_SEPOLIA_INBOX = 0xaAe29B0366299461418F5324a79Afc425BE5ae21;
    bytes32 internal constant ARB_SEPOLIA_INBOX_CODEHASH =
        0x8736329b580cfc0c0c39ee6700515e0bc51652afb614640db9e34a5d784933e8;

    /// The messenger code hash pinned for `kind` from `srcChainId` (the caller's `block.chainid`) to
    /// `destChainId` at `messenger`, or 0 (refused). Pure: it reads nothing (the I-R10 source scan).
    /// The local mock's is its own runtime code; the public ones exist only from Sepolia, to Base
    /// Sepolia through its portal and to Arbitrum Sepolia through its inbox, at the pinned address.
    /// Mainnet routes stay unpinned (refused) until they are pinned the same way before mainnet.
    function pinnedCodeHash(uint8 kind, uint256 srcChainId, uint256 destChainId, address messenger)
        internal
        pure
        returns (bytes32)
    {
        if (kind == MOCK) return keccak256(type(R3MockMessenger).runtimeCode);
        if (srcChainId == R3Lib.SEPOLIA) {
            if (kind == OP_PORTAL && destChainId == R3Lib.BASE_SEPOLIA && messenger == BASE_SEPOLIA_PORTAL) {
                return BASE_SEPOLIA_PORTAL_CODEHASH;
            }
            if (kind == ARB_INBOX && destChainId == R3Lib.ARBITRUM_SEPOLIA && messenger == ARB_SEPOLIA_INBOX) {
                return ARB_SEPOLIA_INBOX_CODEHASH;
            }
        }
        return bytes32(0);
    }

    /// The ETH a send of `kind` must carry: 0 for a deposit and the mock; for a retryable exactly
    /// what the ticket can spend.
    function checkValue(uint8 kind, uint64 gasLimit, uint256 maxSubmissionCost, uint256 maxFeePerGas)
        internal
        view
    {
        if (kind == ARB_INBOX) {
            if (msg.value != maxSubmissionCost + uint256(gasLimit) * maxFeePerGas) revert BadValue();
        } else if (msg.value != 0) {
            revert BadValue();
        }
    }

    /// Send `data` to `to` on `destChainId` through `messenger` of `kind`. `checkValue` first.
    function send(
        uint8 kind,
        address messenger,
        uint256 destChainId,
        address to,
        uint64 gasLimit,
        uint256 maxSubmissionCost,
        uint256 maxFeePerGas,
        address refund,
        bytes memory data
    ) internal {
        if (kind == OP_PORTAL) {
            IOptimismPortal(messenger).depositTransaction(to, 0, gasLimit, false, data);
        } else if (kind == ARB_INBOX) {
            IArbInbox(messenger).createRetryableTicket{value: msg.value}(
                to, 0, maxSubmissionCost, refund, refund, gasLimit, maxFeePerGas, data
            );
        } else {
            IR3MockMessenger(messenger).send(destChainId, to, data);
        }
    }
}
