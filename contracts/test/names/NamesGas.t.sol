// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {console2} from "forge-std/Test.sol";
import {RegistryBase} from "./P00rNameRegistry.t.sol";
import {ReceiverBase} from "./OneTimeReceiver.t.sol";
import {P00rNameRegistry} from "../../src/names/P00rNameRegistry.sol";
import {OneTimeReceiverFactory} from "../../src/names/OneTimeReceiverFactory.sol";

/// Gas of each action, one call per test so `forge test --isolate --gas-report` gives each a cold,
/// separate transaction. Each test also logs the call's calldata gas (16 a nonzero byte, 4 a zero).
abstract contract CalldataGas {
    function _cd(bytes memory data) internal pure returns (uint256 g) {
        for (uint256 i; i < data.length; ++i) {
            g += data[i] == 0 ? 4 : 16;
        }
    }
}

/// An Orchard-only unified address is about 106 characters (Bech32m); the record emits it.
contract NamesGasClaim is RegistryBase, CalldataGas {
    P00rNameRegistry.Fields internal f;
    P00rNameRegistry.Auth internal a;
    P00rNameRegistry.Voucher internal v;

    function setUp() public {
        _setUpRegistry(true, true);
        f.p00lAddrHash = aliceKey;
        f.zcashShielded = new bytes(106);
        for (uint256 i; i < 106; ++i) {
            f.zcashShielded[i] = "q";
        }
        a = _claimAuth(ALICE_K, "oucan", f, 1);
        v = _voucher("oucan", alice, keccak256("tag"), false);
    }

    function test_gas_claim() public {
        console2.log("claim calldata gas", _cd(abi.encodeCall(reg.claim, ("oucan", alice, f, a, v))));
        reg.claim("oucan", alice, f, a, v);
    }
}

contract NamesGasOwner is RegistryBase, CalldataGas {
    bytes32 internal lh;
    P00rNameRegistry.Fields internal f;

    function setUp() public {
        _setUpRegistry(true, true);
        lh = _claim(ALICE_K, "oucan");
        f.p00lAddrHash = aliceKey;
        f.zcashShielded = new bytes(106);
        for (uint256 i; i < 106; ++i) {
            f.zcashShielded[i] = "w";
        }
    }

    function test_gas_update() public {
        P00rNameRegistry.Auth memory x = _updateAuth(ALICE_K, lh, f, 2);
        console2.log("update calldata gas", _cd(abi.encodeCall(reg.update, (lh, f, x))));
        reg.update(lh, f, x);
    }

    function test_gas_renew() public {
        P00rNameRegistry.Auth memory x = _renewAuth(ALICE_K, lh, 2);
        console2.log("renew calldata gas", _cd(abi.encodeCall(reg.renew, (lh, x))));
        reg.renew(lh, x);
    }

    function test_gas_transfer() public {
        P00rNameRegistry.Auth memory x = _transferAuth(ALICE_K, lh, bob, 2);
        console2.log("transfer calldata gas", _cd(abi.encodeCall(reg.transfer, (lh, bob, x))));
        reg.transfer(lh, bob, x);
    }
}

contract NamesGasSweep is ReceiverBase, CalldataGas {
    OneTimeReceiverFactory.Receiver internal r;
    OneTimeReceiverFactory.Receiver internal re;
    address internal recv;
    address internal recvE;

    function setUp() public {
        _setUpReceivers();
        // a few earlier deposits, so the sweep is not the p00l's first
        usd.mint(address(this), 10e6);
        usd.approve(address(pool), type(uint256).max);
        for (uint256 i; i < 3; ++i) {
            pool.deposit(1, 1e6, _digest(500 + i), ct);
        }
        r = _recv(1, 30);
        recv = fac.addressOf(r);
        usd.mint(recv, 250e6);
        re = _recv(2, 30);
        recvE = fac.addressOf(re);
        vm.deal(recvE, 0.4 ether);
    }

    function test_gas_sweepErc20() public {
        console2.log("sweep calldata gas", _cd(abi.encodeCall(fac.sweep, (r, uint32(1), ct))));
        vm.prank(sweeper);
        fac.sweep(r, 1, ct);
    }

    function test_gas_sweepEth() public {
        vm.prank(sweeper);
        fac.sweep(re, 2, ct);
    }

    function test_gas_recover() public {
        address to = makeAddr("to");
        bytes memory sig = _recoverSig(fac, REC_K, recv, address(usd), to, 1);
        console2.log("recover calldata gas", _cd(abi.encodeCall(fac.recover, (r, address(usd), to, 1, dl, sig))));
        fac.recover(r, address(usd), to, 1, dl, sig);
    }

    function test_gas_directDeposit() public {
        usd.mint(address(this), 250e6);
        pool.deposit(1, 250e6, _digest(9), ct);
    }
}
