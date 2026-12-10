// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {ZZEC} from "../../src/ZZEC.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {ZZecL2} from "../../src/registry/ZZecL2.sol";
import {ZZecRegistryL1} from "../../src/registry/ZZecRegistryL1.sol";
import {ZZecRegistryL2} from "../../src/registry/ZZecRegistryL2.sol";
import {R3MockMessenger} from "../../src/registry/R3MockMessenger.sol";
import {IZZecL2} from "../../src/registry/interfaces/IR3.sol";
import {MockEntrySwitch} from "./R3Mocks.sol";

/// Off-chain helpers shared by the registry's tests: the Merkle paths a relayer computes from the
/// `Sent` logs, and the mock messenger's queue read from `MockMessage` logs.
library R3Paths {
    /// The 24 siblings of leaf `index` in the tree of `leaves[0 .. count)`.
    function path(bytes32[] storage leaves, uint256 count, uint256 index) internal view returns (bytes32[24] memory p) {
        bytes32[] memory level = new bytes32[](count);
        for (uint256 i; i < count; ++i) {
            level[i] = leaves[i];
        }
        bytes32 z;
        uint256 n = count;
        uint256 idx = index;
        for (uint256 k; k < 24; ++k) {
            uint256 sib = idx ^ 1;
            p[k] = sib < n ? level[sib] : z;
            uint256 m = (n + 1) / 2;
            bytes32[] memory up = new bytes32[](m);
            for (uint256 i; i < m; ++i) {
                bytes32 l = level[2 * i];
                bytes32 r = 2 * i + 1 < n ? level[2 * i + 1] : z;
                up[i] = R3Lib.node(l, r);
            }
            level = up;
            n = m;
            idx >>= 1;
            z = R3Lib.node(z, z);
        }
    }

    /// The root of `leaves[0 .. count)`, built level by level (no branch).
    function rootOf(bytes32[] storage leaves, uint256 count) internal view returns (bytes32) {
        bytes32[24] memory p = path(leaves, count, 0);
        bytes32 n = count == 0 ? bytes32(0) : leaves[0];
        for (uint256 k; k < 24; ++k) {
            n = R3Lib.node(n, p[k]);
        }
        return n;
    }
}

/// One L1 (the local-fast id 31337) and its two destinations (31338 "A", 3133731 "B") in one EVM:
/// `vm.chainId` switches the chain a call runs on; the mock messenger's message is delivered with
/// `vm.prank(alias(l1))`, so the L2 registry runs its production sender check.
abstract contract R3Base is Test {
    uint256 internal constant L1 = R3Lib.LOCAL_L1;
    uint256 internal constant DA = R3Lib.LOCAL_L2_A;
    uint256 internal constant DB = R3Lib.LOCAL_L2_B;
    uint64 internal constant MIN_TRANSFER = 1_000_000; // 0.01 zZEC (local-fast, public testnet)
    uint64 internal constant FEE = 6_000;
    uint64 internal constant MIN_L2_GAS = 200_000;
    uint64 internal constant EXCL = 3600;
    uint8 internal constant CHAIN = 1;

    ZZEC internal zzec;
    MockEntrySwitch internal sw;
    R3MockMessenger internal messenger;
    ZZecRegistryL1 internal l1;
    ZZecRegistryL2 internal l2a;
    ZZecRegistryL2 internal l2b;
    ZZecL2 internal ta;
    ZZecL2 internal tb;
    uint64 internal openAt;

    mapping(uint256 => R3Lib.Leaf[]) internal sentLeaves;
    mapping(uint256 => bytes32[]) internal sentHashes;

    function _deployAll(uint64 openDelay) internal {
        vm.chainId(L1);
        sw = new MockEntrySwitch();
        zzec = _newZZEC();
        messenger = new R3MockMessenger();
        uint64 n = vm.getNonce(address(this));
        address l1Addr = vm.computeCreateAddress(address(this), n + 4);
        vm.chainId(DA);
        ta = new ZZecL2(vm.computeCreateAddress(address(this), n + 1));
        l2a = _newL2(DA, l1Addr, address(ta));
        vm.chainId(DB);
        tb = new ZZecL2(vm.computeCreateAddress(address(this), n + 3));
        l2b = _newL2(DB, l1Addr, address(tb));
        vm.chainId(L1);
        openAt = uint64(block.timestamp) + openDelay;
        l1 = new ZZecRegistryL1(_config(address(sw), openAt));
        assertEq(address(l1), l1Addr, "predicted L1 registry");
    }

    /// The L1 token (one CREATE from this contract); the A+ suites take `MockBurnMint`'s.
    function _newZZEC() internal virtual returns (ZZEC) {
        return new ZZEC(address(this));
    }

    /// The L2 registry for `dest` (the broken-verifier suite swaps one in).
    function _newL2(uint256 dest, address l1Addr, address token) internal virtual returns (ZZecRegistryL2) {
        dest;
        return new ZZecRegistryL2(L1, l1Addr, IZZecL2(token), EXCL);
    }

    function _route(uint256 dest, address reg, address tok) internal view returns (ZZecRegistryL1.Route memory) {
        return ZZecRegistryL1.Route(dest, reg, tok, ZZecRegistryL1.Kind.MOCK, address(messenger), FEE, MIN_L2_GAS);
    }

    function _config(address switch_, uint64 openAt_) internal view returns (ZZecRegistryL1.Config memory) {
        return ZZecRegistryL1.Config(
            zzec, switch_, _route(DA, address(l2a), address(ta)), _route(DB, address(l2b), address(tb)), MIN_TRANSFER, openAt_
        );
    }

    function _l2(uint256 dest) internal view returns (ZZecRegistryL2) {
        return dest == DA ? l2a : l2b;
    }

    function _tok(uint256 dest) internal view returns (ZZecL2) {
        return dest == DA ? ta : tb;
    }

    function _fund(address who, uint256 amount) internal {
        zzec.mint(who, amount);
        vm.prank(who);
        zzec.approve(address(l1), type(uint256).max);
    }

    /// `send` as `from`, recording the leaf as a relayer would from the `Sent` event.
    function _send(address from, uint256 dest, address to, uint64 amount, uint64 fee)
        internal
        returns (R3Lib.Leaf memory lf)
    {
        uint64 idx = l1.leafCountOf(dest);
        vm.prank(from);
        (uint64 s,) = l1.send(dest, to, amount, fee);
        lf = _leafOf(s, idx, dest, to, amount, fee);
        sentLeaves[dest].push(lf);
        sentHashes[dest].push(R3Lib.leafHash(lf));
    }

    function _leafOf(uint64 s, uint64 idx, uint256 dest, address to, uint64 amount, uint64 fee)
        internal
        view
        returns (R3Lib.Leaf memory)
    {
        return R3Lib.Leaf(s, idx, L1, address(l1), dest, address(_l2(dest)), to, amount, fee);
    }

    /// `push` as `who`; returns the message the mock messenger emitted.
    function _push(address who, uint256 dest, address beneficiary) internal returns (bytes memory data) {
        vm.recordLogs();
        vm.prank(who);
        l1.push(dest, beneficiary, MIN_L2_GAS, 0, 0);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 sig = keccak256("MockMessage(uint256,uint256,address,address,bytes)");
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(messenger) && logs[i].topics[0] == sig) {
                (, data) = abi.decode(logs[i].data, (address, bytes));
            }
        }
        require(data.length > 0, "no message");
    }

    /// Deliver `data` on `dest` as the rollup would: from the aliased L1 registry, on that chain.
    function _deliver(uint256 dest, bytes memory data) internal {
        vm.chainId(dest);
        vm.prank(R3Lib.aliasOf(address(l1)));
        (bool ok, bytes memory ret) = address(_l2(dest)).call(data);
        vm.chainId(L1);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 0x20), mload(ret))
            }
        }
    }

    function _pushDeliver(uint256 dest, address beneficiary) internal returns (uint32 id) {
        _deliver(dest, _push(beneficiary, dest, beneficiary));
        id = _l2(dest).pushCount();
    }

    function _pathFor(uint256 dest, uint32 pushId, uint256 index) internal view returns (bytes32[24] memory) {
        return R3Paths.path(sentHashes[dest], _l2(dest).getPush(pushId).to, index);
    }

    function _mint(address caller, uint256 dest, uint32 pushId, R3Lib.Leaf memory lf) internal {
        bytes32[24] memory p = _pathFor(dest, pushId, lf.leafIndex);
        vm.chainId(dest);
        vm.prank(caller);
        _l2(dest).mint(pushId, lf, p);
        vm.chainId(L1);
    }

    /// The covering push of leaf `index` (the one whose range holds it), 0 if none.
    function _coveringPush(uint256 dest, uint64 index) internal view returns (uint32) {
        ZZecRegistryL2 r = _l2(dest);
        uint32 n = r.pushCount();
        for (uint32 id = 1; id <= n; ++id) {
            ZZecRegistryL2.Push memory p = r.getPush(id);
            if (index >= p.from && index < p.to) return id;
        }
        return 0;
    }
}
