// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {ZZEC} from "../../src/ZZEC.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {ZZecL2} from "../../src/registry/ZZecL2.sol";
import {ZZecRegistryL1} from "../../src/registry/ZZecRegistryL1.sol";
import {ZZecRegistryL2} from "../../src/registry/ZZecRegistryL2.sol";
import {MintDelivery} from "../../src/registry/MintDelivery.sol";
import {IBurnMintView} from "../../src/registry/interfaces/IBurnMintView.sol";
import {DeliveryBase} from "./DeliveryBase.sol";
import {MockBurnMint} from "./LaneMocks.sol";

/// A+ under random mints (Lane P singles and batches, some to other recipients), deliveries of
/// any subset to either L2, fallbacks after deadlines, replays, pushes and L2 mints.
contract DeliveryHandler is DeliveryBase {
    struct It {
        bool batch;
        uint256 id; // claim id or batch id
        uint256 index;
        uint256 amount;
        MintDelivery.Opening o;
        uint8 state; // 0 pending, 1 delivered, 2 released
    }

    It[] internal _items;
    mapping(uint256 => IBurnMintView.MintItem[]) internal _batchItems;
    uint256 public pending; // Σ amounts of items held by MintDelivery
    uint256 public vDouble; // an item moved twice
    uint256 public vMisdirected; // a delivered leaf named anyone but the committed recipient
    uint256 public feesPaid;
    uint256 public calls;
    uint256 public nDelivered;
    uint256 public nReleased;
    address internal constant FEE_TO = address(0xFEE0);
    address internal constant FALLBACK = address(0xFA11);

    constructor() {
        _deployDelivery();
    }

    function _dest(uint256 x) internal pure returns (uint256) {
        return x % 2 == 0 ? DA : DB;
    }

    function _newOpening(uint256 seed, uint256 dest) internal view returns (MintDelivery.Opening memory o) {
        o = MintDelivery.Opening({
            l2ChainId: dest,
            l2Recipient: address(uint160(0xC0DE + seed % 7)),
            fee: uint64(seed % 50_000),
            relayFee: uint64(FEE + seed % 40_000),
            deadline: uint64(block.timestamp + 1 + seed % 2 days),
            l1Fallback: seed % 5 == 0 ? address(0) : FALLBACK,
            salt: bytes32(seed)
        });
    }

    function mintSingle(uint256 seed, uint256 d, uint64 amount) external {
        calls++;
        MintDelivery.Opening memory o = _newOpening(seed, _dest(d));
        amount = uint64(bound(amount, 1, 30e8)); // some under the registry's minimum: fallback only
        uint256 id = bm.mintOne(address(md), amount, md.nonceOf(o));
        _items.push(It(false, id, 0, amount, o, 0));
        pending += amount;
    }

    function mintBatch(uint256 seed, uint256 n) external {
        calls++;
        n = bound(n, 1, 6);
        IBurnMintView.MintItem[] memory its = new IBurnMintView.MintItem[](n);
        MintDelivery.Opening[] memory os = new MintDelivery.Opening[](n);
        for (uint256 i; i < n; ++i) {
            uint256 s = uint256(keccak256(abi.encode(seed, i)));
            os[i] = _newOpening(s, _dest(s >> 8));
            address to = s % 4 == 0 ? address(0xD00D) : address(md); // some items go elsewhere
            its[i] = IBurnMintView.MintItem(to, 1e6 + s % 20e8, md.nonceOf(os[i]), 1, bytes32(0), uint16(i), bytes32(s));
        }
        uint256 b = bm.mintBatch(its);
        for (uint256 i; i < n; ++i) {
            _batchItems[b].push(its[i]);
            if (its[i].recipient == address(md)) {
                _items.push(It(true, b, i, its[i].amount, os[i], 0));
                pending += its[i].amount;
            }
        }
    }

    function deliver(uint256 k) external {
        calls++;
        if (_items.length == 0) return;
        It storage it = _items[k % _items.length];
        uint256 dest = it.o.l2ChainId;
        uint64 seq0 = l1.seq();
        uint64 idx0 = l1.leafCountOf(dest);
        bool ok;
        if (it.batch) {
            uint256[] memory idx = new uint256[](1);
            idx[0] = it.index;
            try md.deliverBatch(dest, it.id, _batchItems[it.id], idx, _oneOp(it.o), FEE_TO) {
                ok = true;
            } catch {}
        } else {
            try md.deliverMints(dest, _one(it.id), _oneOp(it.o), FEE_TO) {
                ok = true;
            } catch {}
        }
        if (!ok) return;
        if (it.state != 0) vDouble++;
        it.state = 1;
        nDelivered++;
        pending -= it.amount;
        feesPaid += it.o.fee;
        _recordDelivered(dest, seq0, idx0, _oneOp(it.o), _one(it.amount));
        R3Lib.Leaf memory lf = sentLeaves[dest][sentLeaves[dest].length - 1];
        if (lf.recipient != it.o.l2Recipient || lf.amount != it.amount - it.o.fee) vMisdirected++;
    }

    function release(uint256 k) external {
        calls++;
        if (_items.length == 0) return;
        It storage it = _items[k % _items.length];
        if (block.timestamp <= it.o.deadline) vm.warp(uint256(it.o.deadline) + 1);
        bool ok;
        vm.prank(FALLBACK);
        if (it.batch) {
            try md.releaseBatchItem(it.id, _batchItems[it.id], it.index, it.o) {
                ok = true;
            } catch {}
        } else {
            try md.releaseMint(it.id, it.o) {
                ok = true;
            } catch {}
        }
        if (!ok) return;
        if (it.state != 0) vDouble++;
        it.state = 2;
        nReleased++;
        pending -= it.amount;
    }

    /// Push the destination's root and mint every covered leaf not yet minted.
    function pushAndMint(uint256 d) external {
        calls++;
        uint256 dest = _dest(d);
        if (l1.leafCountOf(dest) == 0) return;
        uint32 pid = _pushDeliver(dest, address(0xB0B));
        if (pid == 0) return;
        ZZecRegistryL2.Push memory p = _l2(dest).getPush(pid);
        for (uint64 i = p.from; i < p.to; ++i) {
            R3Lib.Leaf memory lf = sentLeaves[dest][i];
            if (!_l2(dest).consumed(lf.seq)) _mint(address(0xB0B), dest, pid, lf);
        }
    }

    function warp(uint256 dt) external {
        calls++;
        vm.warp(block.timestamp + bound(dt, 1, 1 days));
    }

    // ---------------------------------------------------------------- views

    function token() external view returns (ZZEC) {
        return zzec;
    }

    function burnMint() external view returns (MockBurnMint) {
        return bm;
    }

    function delivery() external view returns (MintDelivery) {
        return md;
    }

    function reg() external view returns (ZZecRegistryL1) {
        return l1;
    }

    function l2(uint256 d) external view returns (ZZecRegistryL2) {
        return _l2(d);
    }

    function tok(uint256 d) external view returns (ZZecL2) {
        return _tok(d);
    }

    /// L1 zZEC outside the registry: MintDelivery, the fee taker, the fallback, the other recipient.
    function circL1() external view returns (uint256) {
        return zzec.balanceOf(address(md)) + zzec.balanceOf(FEE_TO) + zzec.balanceOf(FALLBACK)
            + zzec.balanceOf(address(0xD00D));
    }
}

/// Gate L-32's property suite (I1–I4 with Q2): 256 runs × 64 calls (profile r3).
contract DeliveryInvariantsTest is StdInvariant, Test {
    DeliveryHandler internal h;
    uint256 internal constant L1 = R3Lib.LOCAL_L1;
    uint256 internal constant DA = R3Lib.LOCAL_L2_A;
    uint256 internal constant DB = R3Lib.LOCAL_L2_B;

    function setUp() public {
        h = new DeliveryHandler();
        targetContract(address(h));
        bytes4[] memory sel = new bytes4[](6);
        sel[0] = DeliveryHandler.mintSingle.selector;
        sel[1] = DeliveryHandler.mintBatch.selector;
        sel[2] = DeliveryHandler.deliver.selector;
        sel[3] = DeliveryHandler.release.selector;
        sel[4] = DeliveryHandler.pushAndMint.selector;
        sel[5] = DeliveryHandler.warp.selector;
        targetSelector(FuzzSelector(address(h), sel));
    }

    /// One line per run (`out/inv-stats.txt`): what the run exercised.
    function afterInvariant() public {
        vm.writeLine(
            "./out/inv-stats.txt",
            string.concat(
                "Delivery calls=", vm.toString(h.calls()), " delivered=", vm.toString(h.nDelivered()),
                " released=", vm.toString(h.nReleased()), " l2Minted=",
                vm.toString(h.tok(DA).totalSupply() + h.tok(DB).totalSupply()), " pending=", vm.toString(h.pending())
            )
        );
    }

    /// I1: L1 zZEC supply is exactly what BurnMint minted.
    function invariant_I1_supply_equals_minted() public view {
        assertEq(h.token().totalSupply(), h.burnMint().totalMinted());
    }

    /// I2: MintDelivery holds exactly the minted items it has not moved.
    function invariant_I2_delivery_holds_pending_items() public view {
        assertEq(h.token().balanceOf(address(h.delivery())), h.pending());
    }

    /// Each item moves once, and only to its committed recipient with its committed split.
    function invariant_items_move_once_to_their_commitment() public view {
        assertEq(h.vDouble(), 0);
        assertEq(h.vMisdirected(), 0);
        assertEq(h.token().balanceOf(address(0xFEE0)), h.feesPaid());
    }

    /// The three chains: L1 outside the registry + the registry's lock = supply; each L2's supply is
    /// what it minted; the lock = Σ L2 supply + in flight.
    function invariant_supply_across_chains() public view {
        ZZecRegistryL1 r = h.reg();
        assertEq(h.token().totalSupply(), h.circL1() + r.locked());
        uint256 l2s = h.tok(DA).totalSupply() + h.tok(DB).totalSupply();
        assertEq(h.tok(DA).totalSupply(), h.l2(DA).mintedIn(L1));
        assertEq(h.tok(DB).totalSupply(), h.l2(DB).mintedIn(L1));
        uint256 inflight = uint256(r.burnedOut(DA)) - h.l2(DA).mintedIn(L1) + r.burnedOut(DB) - h.l2(DB).mintedIn(L1);
        assertEq(r.locked(), l2s + inflight);
        assertEq(h.token().totalSupply(), h.circL1() + l2s + inflight);
    }
}
