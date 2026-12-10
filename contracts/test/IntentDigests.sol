// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {P00rtalEscrow} from "../src/P00rtalEscrow.sol";
import {P00rtalEscrowBase} from "../src/P00rtalEscrowBase.sol";
import {P00rtalEscrowExt2} from "../src/P00rtalEscrowExt2.sol";

/// The EIP-712 digests of the escrow's gasless intents, built from the type strings alone (as a
/// wallet's `eth_signTypedData_v4` does), so the tests also check the contract's type hashes.
/// v0.11's type freeze, domain "0.0.11" (§2.3.9): `Order` gains `agent`, `OpenIntent` carries a
/// `PremiumSchedule`, every intent ends with the envelope below, and `ReleaseUnserved` is new.
library IntentDigests {
    string internal constant ENV =
        "uint256 maxFee,address executor,uint256 nonce,uint256 deadline,uint64 openAfter,address integrator,uint16 integratorBps,uint8 ethZatRung";
    string internal constant ORDER =
        "Order(uint8 direction,address locker,address taker,uint256 amount,uint256 minFill,bytes32 recvRoot,uint64 expiry,uint256 nonce,address agent)";
    string internal constant SCHEDULE = "PremiumSchedule(uint16 startBps,uint16 endBps,uint32 duration)";

    function orderTypehash() internal pure returns (bytes32) {
        return keccak256(bytes(ORDER));
    }

    function openTypehash() internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("OpenIntent(Order order,PremiumSchedule premium,", ENV, ")", ORDER, SCHEDULE));
    }

    function reserveTypehash() internal pure returns (bytes32) {
        return keccak256(
            abi.encodePacked("ReserveIntent(bytes32 orderId,uint256 amount,address beneficiary,uint16 premiumBps,", ENV, ")")
        );
    }

    function withdrawTypehash() internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("WithdrawIntent(address owner,address to,uint256 amount,", ENV, ")"));
    }

    function claimTypehash() internal pure returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "ClaimIntent(uint256 fillId,uint64 checkpointId,uint8 lane,bytes32 paymentTag,bytes32 dataHash,", ENV, ")"
            )
        );
    }

    function _typed(P00rtalEscrow e, bytes32 structHash) private view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", P00rtalEscrowExt2(address(e)).domainSeparator(), structHash));
    }

    function _env(P00rtalEscrowBase.Intent memory i) private pure returns (bytes memory) {
        return abi.encode(
            i.maxFee, i.executor, i.nonce, i.deadline, i.openAfter, i.integrator, i.integratorBps, i.ethZatRung
        );
    }

    function orderHash(P00rtalEscrowBase.Order memory o) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                orderTypehash(),
                o.direction,
                o.locker,
                o.taker,
                o.amount,
                o.minFill,
                o.recvRoot,
                o.expiry,
                o.nonce,
                o.agent
            )
        );
    }

    function fixedSchedule(uint256 bps) internal pure returns (P00rtalEscrowBase.PremiumSchedule memory) {
        // forge-lint: disable-next-line(unsafe-typecast)
        return P00rtalEscrowBase.PremiumSchedule(uint16(bps), uint16(bps), 0);
    }

    function open(
        P00rtalEscrow e,
        P00rtalEscrowBase.Order memory o,
        P00rtalEscrowBase.PremiumSchedule memory p,
        P00rtalEscrowBase.Intent memory i
    ) internal view returns (bytes32) {
        bytes32 ph = keccak256(abi.encode(keccak256(bytes(SCHEDULE)), p.startBps, p.endBps, p.duration));
        return _typed(e, keccak256(bytes.concat(abi.encode(openTypehash(), orderHash(o), ph), _env(i))));
    }

    /// A fixed premium of `bps` (the v0.10 call shape).
    function open(P00rtalEscrow e, P00rtalEscrowBase.Order memory o, uint16 bps, P00rtalEscrowBase.Intent memory i)
        internal
        view
        returns (bytes32)
    {
        return open(e, o, fixedSchedule(bps), i);
    }

    function reserve(P00rtalEscrow e, P00rtalEscrowBase.ReserveIntent memory r, P00rtalEscrowBase.Intent memory i)
        internal
        view
        returns (bytes32)
    {
        return _typed(
            e,
            keccak256(
                bytes.concat(abi.encode(reserveTypehash(), r.orderId, r.amount, r.beneficiary, r.premiumBps), _env(i))
            )
        );
    }

    function withdraw(P00rtalEscrow e, P00rtalEscrowBase.WithdrawIntent memory w, P00rtalEscrowBase.Intent memory i)
        internal
        view
        returns (bytes32)
    {
        return _typed(e, keccak256(bytes.concat(abi.encode(withdrawTypehash(), w.owner, w.to, w.amount), _env(i))));
    }

    function claim(P00rtalEscrow e, P00rtalEscrowBase.ClaimIntent memory c, P00rtalEscrowBase.Intent memory i)
        internal
        view
        returns (bytes32)
    {
        return _typed(
            e,
            keccak256(
                bytes.concat(
                    abi.encode(claimTypehash(), c.fillId, c.checkpointId, c.lane, c.paymentTag, c.dataHash), _env(i)
                )
            )
        );
    }

    function releaseUnserved(P00rtalEscrow e, uint256 fillId, uint256 nonce, uint256 deadline)
        internal
        view
        returns (bytes32)
    {
        return _typed(
            e,
            keccak256(
                abi.encode(
                    keccak256("ReleaseUnserved(uint256 fillId,uint256 nonce,uint256 deadline)"), fillId, nonce, deadline
                )
            )
        );
    }

    /// v0.10's open digest (domain "0.0.8", the old types) for the same order: it must not verify.
    function legacyOpen(P00rtalEscrow e, P00rtalEscrowBase.Order memory o, uint16 bps, P00rtalEscrowBase.Intent memory i)
        internal
        view
        returns (bytes32)
    {
        bytes32 oh = keccak256(
            abi.encode(
                keccak256(
                    "Order(uint8 direction,address locker,address taker,uint256 amount,uint256 minFill,bytes32 recvRoot,uint64 expiry,uint256 nonce)"
                ),
                o.direction,
                o.locker,
                o.taker,
                o.amount,
                o.minFill,
                o.recvRoot,
                o.expiry,
                o.nonce
            )
        );
        bytes32 sh = keccak256(
            abi.encode(
                keccak256(
                    "OpenIntent(Order order,uint16 premiumBps,uint256 maxFee,address executor,uint256 nonce,uint256 deadline)Order(uint8 direction,address locker,address taker,uint256 amount,uint256 minFill,bytes32 recvRoot,uint64 expiry,uint256 nonce)"
                ),
                oh,
                bps,
                i.maxFee,
                i.executor,
                i.nonce,
                i.deadline
            )
        );
        bytes32 ds = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("p00rtal-escrow"),
                keccak256("0.0.8"),
                block.chainid,
                address(e)
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", ds, sh));
    }
}
