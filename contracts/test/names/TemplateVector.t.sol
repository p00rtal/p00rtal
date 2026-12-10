// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {ReceiverBase} from "./OneTimeReceiver.t.sol";
import {OneTimeReceiverFactory} from "../../src/names/OneTimeReceiverFactory.sol";

/// The wallet's template-note rule against the chain (an internal record §6.3): the
/// vector `vectors/template-v1.json` is written by crates/p00r-pool-wasm/src/tests_template.rs, whose
/// owner session finds the note in the `Deposited` event below. Here: a real sweep of that receiver
/// into the p00l produces exactly the commitment the wallet recomputed (asset and amount from the
/// event, P and rho from the template note).
contract TemplateVectorTest is ReceiverBase {
    function setUp() public {
        _setUpReceivers();
    }

    function test_templateVector_sweepMatchesTheWallet() public {
        string memory j = vm.readFile("test/names/vectors/template-v1.json");
        bytes memory c = vm.parseJsonBytes(j, ".ciphertext");
        uint256 p = vm.parseJsonUint(j, ".p");
        uint256 asset = vm.parseJsonUint(j, ".asset");
        uint256 paid = vm.parseJsonUint(j, ".paid");
        uint256 fee = vm.parseJsonUint(j, ".feeBps");
        uint256 net = vm.parseJsonUint(j, ".net");
        uint256 leaf = vm.parseJsonUint(j, ".leaf");
        uint256 cm = vm.parseJsonUint(j, ".commitment");
        assertEq(c.length, CT_LEN);
        assertEq(keccak256(c), vm.parseJsonBytes32(j, ".ctHash"));
        assertEq(asset, 1, "pUSD, the base's asset 1");
        assertEq(net, paid - paid * fee / 10_000);
        OneTimeReceiverFactory.Receiver memory r = OneTimeReceiverFactory.Receiver({
            chainId: block.chainid,
            pool: address(pool),
            p: p,
            ctHash: keccak256(c),
            recovery: recKey,
            // forge-lint: disable-next-line(unsafe-typecast) -- at most 100
            feeBps: uint16(fee)
        });
        address recv = fac.addressOf(r);
        usd.mint(payer, paid);
        vm.prank(payer);
        usd.transfer(recv, paid);
        assertEq(pool.size(), leaf);
        vm.prank(sweeper);
        (uint256 got, uint256 l, uint256 f) = fac.sweep(r, uint32(asset), c);
        assertEq(l, leaf);
        assertEq(f, paid - net);
        assertEq(got, cm, "the wallet's recomputed commitment");
        assertEq(_cm(asset, net, p, leaf), cm);
    }
}
