// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {RegistryBase} from "./P00rNameRegistry.t.sol";
import {ReceiverBase} from "./OneTimeReceiver.t.sol";
import {P00rNameRegistry} from "../../src/names/P00rNameRegistry.sol";
import {OneTimeReceiverFactory} from "../../src/names/OneTimeReceiverFactory.sol";

// ====================================================================== registry

contract RegistryHandler is RegistryBase {
    uint256[3] internal ks = [ALICE_K, BOB_K, uint256(0xc4a1)];
    string[6] internal labels = ["oucan", "pobre", "p00rtal", "vitalik", unicode"φτωχός", "zz"];
    uint256 public t;

    uint256 public claims;
    uint256 public sunriseClaims;
    uint256 public tagsSpent;
    uint256 public calls;
    bool public nonceWentDown;
    bool public strangerOwns;
    bool public lapsedClaimFailed;
    uint256 public lapsedClaims;
    uint256 public transfers;
    /// A transfer left a payment record of the previous owner (the next deploy clears them).
    bool public transferKeptRecords;
    // its own tags: `claimWithUsedTag` may spend `_newTag`'s first one before `_newTag` issues it
    uint256 internal lapsedClaimTries;
    mapping(bytes32 => uint32) public ghostNonce;

    constructor() {
        _setUpRegistry(true, true);
        t = block.timestamp;
        ens.set(keccak256("vitalik"), ensOwner);
    }

    function registry() external view returns (P00rNameRegistry) {
        return reg;
    }

    function labelCount() external pure returns (uint256) {
        return 6;
    }

    function labelAt(uint256 i) external view returns (bytes32) {
        return keccak256(bytes(labels[i]));
    }

    function _tick() internal {
        vm.warp(t);
        dl = uint64(t + 1 hours);
        ++calls;
    }

    function _after(bytes32 lh) internal {
        P00rNameRegistry.Record memory r = reg.recordOf(lh);
        if (r.nonce < ghostNonce[lh]) nonceWentDown = true;
        ghostNonce[lh] = r.nonce;
        if (r.owner != address(0) && r.owner != alice && r.owner != bob && r.owner != vm.addr(ks[2])) {
            strangerOwns = true;
        }
    }

    function claim(uint256 who, uint256 li) external {
        _tick();
        uint256 k = ks[who % 3];
        string memory label = labels[li % 6];
        bytes32 lh = keccak256(bytes(label));
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Auth memory a = _claimAuth(k, label, f, reg.recordOf(lh).nonce + 1);
        P00rNameRegistry.Voucher memory v = _voucher(label, vm.addr(k), _newTag(), false);
        try reg.claim(label, vm.addr(k), f, a, v) {
            ++claims;
            ++tagsSpent;
        } catch {}
        _after(lh);
    }

    function claimWithUsedTag(uint256 who, uint256 li) external {
        _tick();
        uint256 k = ks[who % 3];
        string memory label = labels[li % 6];
        bytes32 lh = keccak256(bytes(label));
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Auth memory a = _claimAuth(k, label, f, reg.recordOf(lh).nonce + 1);
        // a tag already spent (the first one), replayed
        P00rNameRegistry.Voucher memory v =
            _voucher(label, vm.addr(k), keccak256(abi.encode("invite", uint256(1))), false);
        try reg.claim(label, vm.addr(k), f, a, v) {
            ++claims;
            ++tagsSpent;
        } catch {}
        _after(lh);
    }

    function claimSunrise(uint256 who) external {
        _tick();
        uint256 k = ks[who % 3];
        bytes32 lh = keccak256("vitalik");
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Auth memory a = _claimAuth(k, "vitalik", f, reg.recordOf(lh).nonce + 1);
        bytes memory es = _sunriseSig("vitalik", vm.addr(k));
        P00rNameRegistry.Voucher memory v = _voucher("vitalik", vm.addr(k), _newTag(), false);
        try reg.claimSunrise("vitalik", vm.addr(k), f, a, v, dl, es) {
            ++claims;
            ++sunriseClaims;
            ++tagsSpent;
        } catch {}
        _after(lh);
    }

    function renew(uint256 who, uint256 li) external {
        _tick();
        bytes32 lh = keccak256(bytes(labels[li % 6]));
        try reg.renew(lh, _renewAuth(ks[who % 3], lh, reg.recordOf(lh).nonce + 1)) {} catch {}
        _after(lh);
    }

    function update(uint256 who, uint256 li) external {
        _tick();
        bytes32 lh = keccak256(bytes(labels[li % 6]));
        P00rNameRegistry.Fields memory f = _fields(0);
        f.resolverRef = abi.encode(t);
        try reg.update(lh, f, _updateAuth(ks[who % 3], lh, f, reg.recordOf(lh).nonce + 1)) {} catch {}
        _after(lh);
    }

    function transfer(uint256 who, uint256 to, uint256 li) external {
        _tick();
        bytes32 lh = keccak256(bytes(labels[li % 6]));
        address dst = vm.addr(ks[to % 3]);
        try reg.transfer(lh, dst, _transferAuth(ks[who % 3], lh, dst, reg.recordOf(lh).nonce + 1)) {
            ++transfers;
            P00rNameRegistry.Record memory r = reg.recordOf(lh);
            if (r.p00lAddrHash != 0 || r.evmOptIn != address(0) || r.extHash != 0 || r.updatedBlock != block.number) {
                transferKeptRecords = true;
            }
        } catch {}
        _after(lh);
    }

    function release(uint256 who, uint256 li) external {
        _tick();
        bytes32 lh = keccak256(bytes(labels[li % 6]));
        try reg.release(lh, _releaseAuth(ks[who % 3], lh, reg.recordOf(lh).nonce + 1)) {} catch {}
        _after(lh);
    }

    function replayStale(uint256 li) external {
        _tick();
        bytes32 lh = keccak256(bytes(labels[li % 6]));
        uint32 n = reg.recordOf(lh).nonce;
        // the owner's own signature at the current nonce: always stale
        address o = reg.recordOf(lh).owner;
        for (uint256 i; i < 3; ++i) {
            if (vm.addr(ks[i]) == o) {
                try reg.renew(lh, _renewAuth(ks[i], lh, n)) {} catch {}
            }
        }
        _after(lh);
    }

    /// Audit N-01: after any sequence of intents, once a label passes its grace a correctly
    /// signed claim (the record's next nonce, a fresh voucher) succeeds, unless reserved or held
    /// for an ENS owner during the sunrise.
    function lapseAndClaim(uint256 li) external {
        string memory label = labels[li % 6];
        bytes32 lh = keccak256(bytes(label));
        P00rNameRegistry.Record memory r = reg.recordOf(lh);
        if (r.owner != address(0) && t <= uint256(r.expires) + reg.GRACE()) t = uint256(r.expires) + reg.GRACE() + 1;
        _tick();
        if (reg.reserved(lh) || (reg.inSunrise() && ens.ownerOfLabel(lh) != address(0))) {
            _after(lh);
            return;
        }
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Auth memory a = _claimAuth(ks[2], label, f, r.nonce + 1);
        P00rNameRegistry.Voucher memory v = _voucher(label, vm.addr(ks[2]), keccak256(abi.encode("lapse", ++lapsedClaimTries)), false);
        try reg.claim(label, vm.addr(ks[2]), f, a, v) {
            ++claims;
            ++tagsSpent;
            ++lapsedClaims;
        } catch {
            lapsedClaimFailed = true;
        }
        _after(lh);
    }

    function warp(uint256 dt) external {
        t += bound(dt, 1, 200 days);
        _tick();
    }
}

contract P00rNameRegistryInvariants is Test {
    RegistryHandler internal h;
    P00rNameRegistry internal reg;

    function setUp() public {
        h = new RegistryHandler();
        reg = h.registry();
        targetContract(address(h));
    }

    /// One invite tag per claim, sunrise claims included (audit N-02).
    function invariant_oneNamePerInvite() public view {
        assertEq(h.claims(), h.tagsSpent());
    }

    /// Audit N-01: a lapsed label can always be claimed again; a nonce grows by one a call at
    /// most, so it never nears 2^32 - 1; the generation counts claims, so never passes the nonce.
    function invariant_noLabelLocksOut() public view {
        assertFalse(h.lapsedClaimFailed());
        for (uint256 i; i < h.labelCount(); ++i) {
            P00rNameRegistry.Record memory r = reg.recordOf(h.labelAt(i));
            assertLe(r.nonce, h.calls());
            assertLe(r.generation, r.nonce);
        }
    }

    /// A reserved label is never owned without a voucher that allows it (the handler never asks).
    function invariant_reservedStaysReserved() public view {
        assertEq(reg.recordOf(keccak256("p00rtal")).owner, address(0));
    }

    /// Nonces only grow; only keys that signed ever own.
    function invariant_noncesAndOwners() public view {
        assertFalse(h.nonceWentDown());
        assertFalse(h.strangerOwns());
    }

    /// A transfer clears the payment records (2026-12-09, next deploy): a name that changed owner
    /// never pays the previous owner.
    function invariant_transferClearsRecords() public view {
        assertFalse(h.transferKeptRecords());
    }

    /// No expiry beyond one period ahead; an owned record always has an expiry.
    function invariant_expiryBounded() public view {
        for (uint256 i; i < h.labelCount(); ++i) {
            P00rNameRegistry.Record memory r = reg.recordOf(h.labelAt(i));
            assertLe(r.expires, h.t() + reg.PERIOD());
            if (r.owner != address(0)) assertGt(r.expires, 0);
            else assertEq(r.expires, 0);
        }
    }

    function afterInvariant() public view {
        console2.log("registry: calls", h.calls(), "claims", h.claims());
        console2.log("registry: sunrise claims", h.sunriseClaims(), "claims after a lapse", h.lapsedClaims());
        console2.log("registry: transfers", h.transfers());
    }
}

// ====================================================================== one-time receivers

contract ReceiverHandler is ReceiverBase {
    OneTimeReceiverFactory.Receiver[4] internal rs;
    address[4] public recvs;
    address[3] public sweepers;
    address public to;
    uint256 public usdIn;
    uint256 public ethIn;
    uint256 public sweeps;
    uint256 public ethSweeps;
    uint256 public recoveries;
    uint64 internal nonce;
    bool public wrongNote;

    constructor() {
        _setUpReceivers();
        for (uint256 i; i < 4; ++i) {
            rs[i] = _recv(100 + i, uint16(i * 30));
            recvs[i] = fac.addressOf(rs[i]);
        }
        sweepers = [makeAddr("s0"), makeAddr("s1"), makeAddr("s2")];
        to = makeAddr("recovery destination");
    }

    function factory() external view returns (OneTimeReceiverFactory) {
        return fac;
    }

    function tokens() external view returns (address, address, address) {
        return (address(usd), address(weth), address(pool));
    }

    function payUsd(uint256 i, uint256 amt) external {
        amt = bound(amt, 1, 1e9);
        usd.mint(recvs[i % 4], amt);
        usdIn += amt;
    }

    function payEth(uint256 i, uint256 amt) external {
        amt = bound(amt, 1, 3 ether);
        vm.deal(address(this), amt);
        payable(recvs[i % 4]).transfer(amt);
        ethIn += amt;
    }

    function sweepUsd(uint256 i, uint256 s) external {
        i %= 4;
        // prefer a receiver that holds something
        for (uint256 j; j < 4 && usd.balanceOf(recvs[i]) < MIN_USD * 2; ++j) {
            i = (i + 1) % 4;
        }
        uint256 leaf = pool.size();
        uint256 bal = usd.balanceOf(recvs[i]);
        vm.prank(sweepers[s % 3]);
        try fac.sweep(rs[i], 1, ct) returns (uint256 c, uint256, uint256 fee) {
            ++sweeps;
            if (c != _cm(1, bal - fee, rs[i].p, leaf)) wrongNote = true;
        } catch {}
    }

    function sweepEth(uint256 i, uint256 s) external {
        i %= 4;
        for (uint256 j; j < 4 && recvs[i].balance + fac.heldEth(recvs[i]) < MIN_ETH * 2; ++j) {
            i = (i + 1) % 4;
        }
        vm.prank(sweepers[s % 3]);
        try fac.sweep(rs[i], 2, ct) {
            ++ethSweeps;
        } catch {}
    }

    /// A hostile sweeper substitutes its own recipient part: never moves the owner's funds.
    function hostileSweep(uint256 i, uint256 p) external {
        i %= 4;
        OneTimeReceiverFactory.Receiver memory evil = _recv(100 + i, uint16(i * 30));
        evil.p = _digest(p);
        uint256 before = usd.balanceOf(recvs[i]);
        try fac.sweep(evil, 1, ct) {} catch {}
        if (usd.balanceOf(recvs[i]) != before) wrongNote = true;
    }

    function recoverUsd(uint256 i, uint256 gate) external {
        // rarer than sweeps, so balances build up and get swept
        if (gate % 5 != 0) return;
        i %= 4;
        ++nonce;
        dl = uint64(block.timestamp + 1 hours);
        bytes memory sig = _recoverSig(fac, REC_K, recvs[i], address(usd), to, nonce);
        try fac.recover(rs[i], address(usd), to, nonce, dl, sig) {
            ++recoveries;
        } catch {}
    }
}

contract OneTimeReceiverInvariants is Test {
    ReceiverHandler internal h;
    OneTimeReceiverFactory internal fac;

    function setUp() public {
        h = new ReceiverHandler();
        fac = h.factory();
        targetContract(address(h));
    }

    /// Every unit paid is in the p00l, with a sweeper (fees), at its address or recovered.
    function invariant_usdConserved() public view {
        (address usd,, address pool) = h.tokens();
        uint256 sum = _bal(usd, pool) + _bal(usd, h.to());
        for (uint256 i; i < 3; ++i) {
            sum += _bal(usd, h.sweepers(i));
        }
        for (uint256 i; i < 4; ++i) {
            sum += _bal(usd, h.recvs(i));
        }
        assertEq(sum, h.usdIn());
    }

    /// ETH paid is at its address, held, in the p00l as WETH, with sweepers, or recovered.
    function invariant_ethConserved() public view {
        (, address weth, address pool) = h.tokens();
        uint256 sum = _bal(weth, pool) + address(fac).balance + h.to().balance;
        for (uint256 i; i < 3; ++i) {
            sum += _bal(weth, h.sweepers(i));
        }
        for (uint256 i; i < 4; ++i) {
            sum += h.recvs(i).balance;
        }
        assertEq(sum, h.ethIn());
    }

    /// The factory keeps no tokens; its ETH is exactly what it holds for receivers.
    function invariant_factoryHoldsOnlyHeldEth() public view {
        (address usd, address weth,) = h.tokens();
        assertEq(_bal(usd, address(fac)), 0);
        assertEq(_bal(weth, address(fac)), 0);
        uint256 held;
        for (uint256 i; i < 4; ++i) {
            held += fac.heldEth(h.recvs(i));
            assertEq(h.recvs(i).code.length, 0);
        }
        assertEq(address(fac).balance, held);
    }

    /// Every sweep made the owner's note; no hostile sweep moved anything.
    function invariant_rightNote() public view {
        assertFalse(h.wrongNote());
    }

    function afterInvariant() public view {
        console2.log("receivers: sweeps", h.sweeps(), "eth sweeps", h.ethSweeps());
        console2.log("receivers: recoveries", h.recoveries());
    }

    function _bal(address token, address who) internal view returns (uint256 b) {
        (bool ok, bytes memory out) = token.staticcall(abi.encodeWithSignature("balanceOf(address)", who));
        require(ok);
        b = abi.decode(out, (uint256));
    }
}
